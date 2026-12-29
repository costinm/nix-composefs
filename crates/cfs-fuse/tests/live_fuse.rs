use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use cfs_fuse::ReadOnlyMmap;
use cfs_sig::sign::sign_ed25519_digest;
use cfs_sig::verify::public_key_id;
use composefs::erofs::writer::{
    mkfs_erofs_with_options, ErofsOptions, RedirectMode, ValidatedFileSystem,
};
use composefs::generic_tree::{Directory, Inode, Leaf, LeafContent, LeafId, Stat};
use composefs::tree::{FileSystem, RegularFile};
use ed25519_dalek::SigningKey;
use fs_verity::{compute_verity, digest_to_object_pathname, FsVerityHashValue, Sha256HashValue};
use rand::rngs::OsRng;
use rustix::fs::getxattr;
use rustix::io::{fcntl_setfd, FdFlags};
use rustix::pipe::pipe;
use rustix::process::{getegid, geteuid};

fn cfs_fuse_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_cfs-fuse"))
}

fn can_mount_fuse() -> bool {
    Path::new("/dev/fuse").exists()
        && Command::new("fusermount3")
            .arg("-V")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
}

struct MountGuard {
    mountpoint: PathBuf,
    child: Option<Child>,
}

impl MountGuard {
    fn unmount_and_wait(&mut self) {
        let status = Command::new(cfs_fuse_bin())
            .args(["umount", "--"])
            .arg(&self.mountpoint)
            .status()
            .expect("running cfs-fuse umount");
        assert!(status.success(), "cfs-fuse umount failed: {status}");
        if let Some(mut c) = self.child.take() {
            let st = c.wait().expect("waiting for cfs-fuse child");
            assert!(st.success(), "cfs-fuse mount process exited non-zero: {st}");
        }
    }
}

impl Drop for MountGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = Command::new("fusermount3")
                .args(["-u", "-z", "--"])
                .arg(&self.mountpoint)
                .status();
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn spawn_and_wait_ready(mut cmd: Command, mountpoint: &Path) -> MountGuard {
    let (rd, wr) = pipe().unwrap();
    fcntl_setfd(&wr, FdFlags::empty()).unwrap();
    cmd.arg("--ready-fd").arg(wr.as_raw_fd().to_string());
    cmd.stderr(Stdio::inherit());
    let child = cmd.spawn().expect("spawning cfs-fuse mount");
    drop(wr);

    let mut rd_file = File::from(rd);
    let mut buf = [0u8; 32];
    let n = rd_file.read(&mut buf).expect("waiting for ready pipe");
    let msg = String::from_utf8_lossy(&buf[..n]);
    assert!(msg.starts_with("ready"), "expected ready signal, got {msg:?}");

    MountGuard {
        mountpoint: mountpoint.to_path_buf(),
        child: Some(child),
    }
}

fn make_stat(mode: u32, xattrs: &[(&[u8], &[u8])]) -> Stat {
    let mut map = BTreeMap::new();
    for (k, v) in xattrs {
        map.insert(Box::from(OsStr::from_bytes(k)), Box::from(*v));
    }
    Stat {
        st_mode: mode,
        st_uid: 0,
        st_gid: 0,
        st_mtim_sec: 1_700_000_000,
        st_mtim_nsec: 0,
        xattrs: map,
    }
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| ((i.wrapping_mul(29).wrapping_add(i >> 7).wrapping_add(seed as usize)) & 0xff) as u8)
        .collect()
}

fn write_cas_obj(cas: &Path, data: &[u8]) -> (Sha256HashValue, PathBuf) {
    let dig = compute_verity::<Sha256HashValue>(data);
    let rel = digest_to_object_pathname(&dig.clone().into());
    let path = cas.join("objects").join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, data).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).unwrap();
    (dig, path)
}

#[test]
fn live_fuse_cas_prebuild_tamper_trace_and_native() {
    if !can_mount_fuse() {
        eprintln!("skipping live FUSE test: /dev/fuse or fusermount3 unavailable");
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let cas = tmp.path().join("cas");
    fs::create_dir_all(cas.join("objects")).unwrap();
    fs::create_dir_all(cas.join("images/refs")).unwrap();
    fs::create_dir_all(cas.join("trust")).unwrap();

    // Create test payloads.
    let inline_data = b"hello inline!\n".to_vec();
    let small_ext = pattern(1200, 0x12);
    let good_multi = pattern(130 * 4096 + 55, 0x34);
    let victim_multi = pattern(9 * 4096 + 11, 0x56);

    let (small_d, _) = write_cas_obj(&cas, &small_ext);
    let (good_d, _) = write_cas_obj(&cas, &good_multi);
    let (victim_d, victim_obj_path) = write_cas_obj(&cas, &victim_multi);

    // Build CAS image.
    let mut root = Directory::new(make_stat(0o755, &[]));
    let mut sub = Directory::new(make_stat(0o755, &[]));
    let mut leaves = Vec::new();
    let id_inl = LeafId(leaves.len());
    leaves.push(Leaf {
        stat: make_stat(0o644, &[(b"user.cfs_test", b"verified-xattr")]),
        content: LeafContent::Regular(RegularFile::Inline(inline_data.clone().into())),
    });
    let id_small = LeafId(leaves.len());
    leaves.push(Leaf {
        stat: make_stat(0o644, &[]),
        content: LeafContent::Regular(RegularFile::External(small_d, small_ext.len() as u64)),
    });
    let id_good = LeafId(leaves.len());
    leaves.push(Leaf {
        stat: make_stat(0o644, &[]),
        content: LeafContent::Regular(RegularFile::External(good_d, good_multi.len() as u64)),
    });
    let id_victim = LeafId(leaves.len());
    leaves.push(Leaf {
        stat: make_stat(0o644, &[]),
        content: LeafContent::Regular(RegularFile::External(victim_d, victim_multi.len() as u64)),
    });
    let id_sym = LeafId(leaves.len());
    leaves.push(Leaf {
        stat: make_stat(0o777, &[]),
        content: LeafContent::Symlink(Box::from(OsStr::new("sub/inline.txt"))),
    });
    let id_wo = LeafId(leaves.len());
    leaves.push(Leaf {
        stat: make_stat(0o600, &[]),
        content: LeafContent::CharacterDevice(0),
    });
    let id_sparse = LeafId(leaves.len());
    leaves.push(Leaf {
        stat: make_stat(0o644, &[]),
        content: LeafContent::Regular(RegularFile::Sparse(8192)),
    });

    sub.insert(OsStr::new("inline.txt"), Inode::leaf(id_inl));
    sub.insert(OsStr::new("small.bin"), Inode::leaf(id_small));
    root.insert(OsStr::new("sub"), Inode::Directory(Box::new(sub)));
    root.insert(OsStr::new("good_a.bin"), Inode::leaf(id_good));
    root.insert(OsStr::new("good_b.bin"), Inode::leaf(id_good));
    root.insert(OsStr::new("victim.bin"), Inode::leaf(id_victim));
    root.insert(OsStr::new("link"), Inode::leaf(id_sym));
    root.insert(OsStr::new("sparse.bin"), Inode::leaf(id_sparse));
    root.insert(OsStr::new("ff"), Inode::leaf(id_wo));

    let validated = ValidatedFileSystem::new(FileSystem { root, leaves }).unwrap();
    let img_bytes =
        mkfs_erofs_with_options(&validated, &ErofsOptions::composefs(RedirectMode::Cas)).to_vec();
    let img_digest = compute_verity::<Sha256HashValue>(&img_bytes);
    let img_hex = img_digest.to_hex();
    let img_path = cas.join("images").join(&img_hex);
    fs::write(&img_path, &img_bytes).unwrap();
    std::os::unix::fs::symlink(format!("../{img_hex}"), cas.join("images/refs/demo.cfs")).unwrap();

    // Sign with Ed25519 and trust key in `<cas>/trust/<kid>`.
    let sk = SigningKey::generate(&mut OsRng);
    let pk_raw = sk.verifying_key().to_bytes();
    let kid = public_key_id(&pk_raw);
    let sig = sign_ed25519_digest(&img_digest.into(), &sk);
    fs::write(cas.join("trust").join(&kid), pk_raw).unwrap();
    fs::write(
        cas.join("images/refs").join(format!("demo.cfs.{kid}.sig")),
        sig,
    )
    .unwrap();

    // 1. Pre-build .sverity via CLI.
    let prebuilt_path = tmp.path().join("prebuilt.sverity");
    let st = Command::new(cfs_fuse_bin())
        .env("CFS_CAS", &cas)
        .args(["build-verity", "demo", "-o"])
        .arg(&prebuilt_path)
        .status()
        .unwrap();
    assert!(st.success());
    let prebuilt_bytes = fs::read(&prebuilt_path).unwrap();

    // 2. Mount cold (no cached .sverity in CAS) -> auto-creates identical pack!
    let mp = tmp.path().join("mnt");
    fs::create_dir_all(&mp).unwrap();
    let stats_path = tmp.path().join("stats.json");
    let trace_path = tmp.path().join("trace.ndjson");
    let prefetch_path = tmp.path().join("prefetch.txt");

    let mut cmd = Command::new(cfs_fuse_bin());
    cmd.env("CFS_CAS", &cas)
        .args(["mount", "demo"])
        .arg(&mp)
        .args(["--verify", "--trust-dir"])
        .arg(cas.join("trust"))
        .arg("--stats-out")
        .arg(&stats_path)
        .arg("--trace")
        .arg(&trace_path)
        .arg("--trace-blocks")
        .arg("--prefetch-out")
        .arg(&prefetch_path);

    let mut guard = spawn_and_wait_ready(cmd, &mp);

    // Check auto-built .sverity matches prebuilt byte-for-byte!
    let auto_pack = cas.join("cache/soft-verity").join(format!("{img_hex}.sverity"));
    assert!(auto_pack.is_file());
    assert_eq!(fs::read(&auto_pack).unwrap(), prebuilt_bytes);

    // Root listing hides whiteout stub "ff".
    let mut names: Vec<String> = fs::read_dir(&mp)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec!["good_a.bin", "good_b.bin", "link", "sparse.bin", "sub", "victim.bin"]
    );
    assert!(!mp.join("ff").exists());

    // Hardlink ino/nlink + squashed euid/egid.
    let m_a = fs::metadata(mp.join("good_a.bin")).unwrap();
    let m_b = fs::metadata(mp.join("good_b.bin")).unwrap();
    assert_eq!(m_a.ino(), m_b.ino());
    assert_eq!(m_a.nlink(), 2);
    assert_eq!(m_a.uid(), geteuid().as_raw());
    assert_eq!(m_a.gid(), getegid().as_raw());

    // Symlink target.
    assert_eq!(
        fs::read_link(mp.join("link")).unwrap(),
        PathBuf::from("sub/inline.txt")
    );

    // User xattr visible.
    let mut xbuf = [0u8; 64];
    let xlen = getxattr(mp.join("sub/inline.txt"), "user.cfs_test", &mut xbuf).unwrap();
    assert_eq!(&xbuf[..xlen], b"verified-xattr");

    // Read files in deterministic order and verify contents.
    assert_eq!(fs::read(mp.join("sub/inline.txt")).unwrap(), inline_data);
    assert_eq!(fs::read(mp.join("sub/small.bin")).unwrap(), small_ext);
    assert_eq!(fs::read(mp.join("good_a.bin")).unwrap(), good_multi);
    assert_eq!(fs::read(mp.join("sparse.bin")).unwrap(), vec![0u8; 8192]);

    // Client-side mmap read on mounted file!
    {
        let f = File::open(mp.join("good_b.bin")).unwrap();
        let mapped = ReadOnlyMmap::from_file(f.as_fd(), good_multi.len(), false).unwrap();
        assert_eq!(mapped.as_slice(), good_multi.as_slice());
    }

    // Write attempts fail with EROFS.
    let wr_err = OpenOptions::new()
        .write(true)
        .open(mp.join("sub/inline.txt"))
        .unwrap_err();
    assert_eq!(wr_err.raw_os_error(), Some(rustix::io::Errno::ROFS.raw_os_error()));
    let ul_err = fs::remove_file(mp.join("sub/inline.txt")).unwrap_err();
    assert_eq!(ul_err.raw_os_error(), Some(rustix::io::Errno::ROFS.raw_os_error()));

    // Tamper 1 byte in unopened victim.bin backing CAS object -> reading returns EIO!
    fs::set_permissions(&victim_obj_path, fs::Permissions::from_mode(0o644)).unwrap();
    let mut tampered = fs::read(&victim_obj_path).unwrap();
    tampered[4096 + 13] ^= 0x55;
    fs::write(&victim_obj_path, &tampered).unwrap();
    fs::set_permissions(&victim_obj_path, fs::Permissions::from_mode(0o444)).unwrap();

    let victim_err = fs::read(mp.join("victim.bin")).unwrap_err();
    assert_eq!(
        victim_err.raw_os_error(),
        Some(rustix::io::Errno::IO.raw_os_error()),
        "expected EIO on tampered backing file, got {victim_err:?}"
    );

    guard.unmount_and_wait();

    // Check stats, trace, and prefetch outputs.
    let stats_json = fs::read_to_string(&stats_path).unwrap();
    let verify_errors: u64 = stats_json
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("\"data_verify_errors\":")
                .map(|rest| rest.trim().trim_end_matches(',').parse::<u64>().unwrap())
        })
        .expect("missing data_verify_errors in stats.json");
    assert!(verify_errors >= 1, "expected data_verify_errors >= 1:\n{stats_json}");
    assert!(stats_json.contains("\"unique_files_opened\": "), "{stats_json}");

    let trace = fs::read_to_string(&trace_path).unwrap();
    assert!(trace.contains("\"op\":\"open\""), "{trace}");
    assert!(trace.contains("\"op\":\"read\""), "{trace}");
    assert!(trace.contains("/sub/inline.txt"), "{trace}");
    assert!(trace.contains("/good_a.bin"), "{trace}");

    let prefetch = fs::read_to_string(&prefetch_path).unwrap();
    let pf_lines: Vec<&str> = prefetch.lines().collect();
    assert!(pf_lines.len() >= 4, "unexpected prefetch: {prefetch}");
    assert!(pf_lines[0].ends_with(" /sub/inline.txt"), "{prefetch}");
    assert!(pf_lines[1].ends_with(" /sub/small.bin"), "{prefetch}");
    assert!(pf_lines[2].ends_with(" /good_a.bin"), "{prefetch}");

    // 3. Warm remount reusing prebuilt .sverity with --no-mmap!
    let mut cmd2 = Command::new(cfs_fuse_bin());
    cmd2.env("CFS_CAS", &cas)
        .args(["mount", "demo"])
        .arg(&mp)
        .args(["--verify", "--trust-dir"])
        .arg(cas.join("trust"))
        .arg("--verity-file")
        .arg(&prebuilt_path)
        .arg("--no-mmap");
    let mut guard2 = spawn_and_wait_ready(cmd2, &mp);
    assert_eq!(fs::read(mp.join("good_a.bin")).unwrap(), good_multi);
    guard2.unmount_and_wait();

    // 4. Native-redirect image mount test.
    let native_dir = cas.join("native/natapp");
    fs::create_dir_all(native_dir.join("bin")).unwrap();
    let nat_payload = pattern(5000, 0x77);
    fs::write(native_dir.join("bin/tool"), &nat_payload).unwrap();
    let nat_digest = compute_verity::<Sha256HashValue>(&nat_payload);
    let mut nroot = Directory::new(make_stat(0o755, &[]));
    let mut nbin = Directory::new(make_stat(0o755, &[]));
    nbin.insert(OsStr::new("tool"), Inode::leaf(LeafId(0)));
    nroot.insert(OsStr::new("bin"), Inode::Directory(Box::new(nbin)));
    let nval = ValidatedFileSystem::new(FileSystem {
        root: nroot,
        leaves: vec![Leaf {
            stat: make_stat(0o755, &[]),
            content: LeafContent::Regular(RegularFile::External(
                nat_digest,
                nat_payload.len() as u64,
            )),
        }],
    })
    .unwrap();
    let nbytes =
        mkfs_erofs_with_options(&nval, &ErofsOptions::composefs(RedirectMode::Native)).to_vec();
    let ndig = compute_verity::<Sha256HashValue>(&nbytes).to_hex();
    fs::write(cas.join("images").join(&ndig), &nbytes).unwrap();
    std::os::unix::fs::symlink(format!("../{ndig}"), cas.join("images/refs/natapp.cfs")).unwrap();

    let mut cmd3 = Command::new(cfs_fuse_bin());
    cmd3.env("CFS_CAS", &cas)
        .args(["mount", "natapp"])
        .arg(&mp)
        .arg("--unverified");
    let mut guard3 = spawn_and_wait_ready(cmd3, &mp);
    assert_eq!(fs::read(mp.join("bin/tool")).unwrap(), nat_payload);
    guard3.unmount_and_wait();
}
