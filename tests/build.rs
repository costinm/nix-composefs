//! Build a Nix32-named closure into a composefs digest store and image ref tree.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use nix_composefs::build::{build, build_source_dir, BuildMode, BuildOptions};
use nix_composefs::store::{read_completion, StorePath};

fn write(path: &Path, content: &[u8]) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

#[test]
fn build_populates_repository_from_nix32_completion() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let store = root.join("store");
    let entry = "g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-demo";
    write(&store.join(entry).join("bin/app"), &[0x7c; 4096]);
    std::os::unix::fs::symlink("app", store.join(entry).join("bin/link")).unwrap();
    let singleton = "h2w7hy3qh2w7hy3qh2w7hy3qh2w7hy3q-generated-file";
    write(&store.join(singleton), &[0x2a; 4096]);

    let completion = root.join("completion.txt");
    std::fs::write(
        &completion,
        format!("/nix/store/{entry}\n/nix/store/{singleton}\n"),
    )
    .unwrap();
    let paths = read_completion(&completion).unwrap();
    assert_eq!(
        paths,
        vec![
            StorePath::parse(entry).unwrap(),
            StorePath::parse(singleton).unwrap()
        ]
    );

    let cas = root.join("repository");
    let image = "system.cfs";
    let report = build(
        &paths,
        &BuildOptions {
            store: store.clone(),
            cas: cas.clone(),
            image: image.into(),
            threads: 1,
            mode: BuildMode::Copy,
            native_redirects: false,
            verify_existing: false,
            ..Default::default()
        },
    )
    .unwrap();

    assert_eq!(report.entries, 2);
    assert!(!cas.join("meta.json").exists());
    assert!(cas.join("images/refs/system.cfs").is_symlink());
    assert!(cas.join("images/refs/system.cfs").exists());
    assert!(
        std::fs::read_dir(cas.join("objects"))
            .unwrap()
            .next()
            .is_some(),
        "repository object store is populated"
    );

    // Nested ref name works cleanly; meta.json is ignored even if present with unknown algorithm.
    std::fs::write(
        cas.join("meta.json"),
        r#"{"version":1,"algorithm":"ignored-legacy-meta"}"#,
    )
    .unwrap();
    let nested = build(
        &paths,
        &BuildOptions {
            store: store.clone(),
            cas: cas.clone(),
            image: "slots/101.cfs".into(),
            threads: 1,
            mode: BuildMode::Copy,
            native_redirects: false,
            verify_existing: false,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(nested.entries, 2);
    assert!(cas.join("images/refs/slots/101.cfs").exists());

    // Operator visibility CLI commands (`cfs ls`, `cfs info`, `cfs diff`) and rejection of dropped legacy flags.
    let nix_cfs = env!("CARGO_BIN_EXE_nix-cfs");
    let cfs = env!("CARGO_BIN_EXE_cfs");
    let ls_out = Command::new(cfs)
        .env("CFS_CAS", &cas)
        .args(["ls", "--json"])
        .output()
        .unwrap();
    assert!(ls_out.status.success(), "{}", String::from_utf8_lossy(&ls_out.stderr));
    let ls_s = String::from_utf8_lossy(&ls_out.stdout);
    assert!(ls_s.contains("system.cfs"), "{ls_s}");
    assert!(ls_s.contains("slots/101.cfs"), "{ls_s}");

    let info_out = Command::new(cfs)
        .env("CFS_CAS", &cas)
        .args(["info", "system", "--json"])
        .output()
        .unwrap();
    assert!(info_out.status.success(), "{}", String::from_utf8_lossy(&info_out.stderr));
    let info_s = String::from_utf8_lossy(&info_out.stdout);
    assert!(info_s.contains("\"ref\":\"system.cfs\""), "{info_s}");
    assert!(info_s.contains("\"missing_count\":0"), "{info_s}");

    let diff_out = Command::new(cfs)
        .env("CFS_CAS", &cas)
        .args(["diff", "system.cfs", "slots/101.cfs"])
        .output()
        .unwrap();
    assert!(diff_out.status.success(), "{}", String::from_utf8_lossy(&diff_out.stderr));
    let diff_s = String::from_utf8_lossy(&diff_out.stdout);
    assert!(diff_s.contains("- /home/system"), "{diff_s}");
    assert!(diff_s.contains("+ /home/101"), "{diff_s}");

    // Delete one backing payload object and verify `cfs info` reports missing_count=1.
    let mut removed_one = false;
    for shard in std::fs::read_dir(cas.join("objects")).unwrap() {
        let shard = shard.unwrap().path();
        if !shard.is_dir() {
            continue;
        }
        for entry in std::fs::read_dir(shard).unwrap() {
            let p = entry.unwrap().path();
            if std::fs::read(&p).ok().as_deref() == Some(&[0x7c; 4096][..]) {
                let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644));
                std::fs::remove_file(&p).unwrap();
                removed_one = true;
                break;
            }
        }
        if removed_one {
            break;
        }
    }
    assert!(removed_one);
    let info_missing = Command::new(cfs)
        .env("CFS_CAS", &cas)
        .args(["info", "system.cfs", "--json"])
        .output()
        .unwrap();
    assert!(info_missing.status.success());
    let miss_s = String::from_utf8_lossy(&info_missing.stdout);
    assert!(miss_s.contains("\"missing_count\":1"), "{miss_s}");

    for bad_args in [
        vec!["--gc"],
        vec!["--repo", "/tmp/unused", "gc"],
        vec!["--cas", cas.to_str().unwrap(), "ls"],
        vec!["--image", "foo", "--source", "/tmp"],
        vec!["build", "--source", "/tmp", "--image", "foo"],
        vec!["build", "--in-place", "--image", "foo"],
        vec!["build", "--direct", "--image", "foo"],
        vec!["build", "--verify-existing", "--image", "foo"],
        vec!["build", "--threads", "2", "--image", "foo"],
        vec!["build", "--sign-key", "/tmp/k", "--image", "foo"],
        vec!["build", "--versioned", "--image", "foo"],
        vec!["import", "/tmp"],
        vec!["pack", "app"],
        vec!["ls"],
        vec!["init"],
        vec!["export", "app", "/tmp/dest"],
        vec!["gc"],
        vec!["info", "app"],
        vec!["diff", "a", "b"],
        vec!["checkout", "--opt", "app"],
        vec!["checkout", "--import", "app"],
        vec!["checkout", "--load-db", "app"],
        vec!["checkout", "--print-db", "app"],
        vec!["checkout", "app", "/tmp/dest"],
    ] {
        assert!(
            !Command::new(nix_cfs).args(&bad_args).output().unwrap().status.success(),
            "legacy/moved nix-cfs CLI invocation {bad_args:?} should be rejected"
        );
    }

    for bad_cfs in [
        vec!["import", "--copy", "/tmp"],
        vec!["import", "--direct", "/tmp"],
        vec!["import", "--verify-existing", "/tmp"],
        vec!["import", "--threads", "2", "/tmp"],
        vec!["import", "--sign-key", "/tmp/k", "/tmp"],
        vec!["import", "--versioned", "/tmp"],
        vec!["pack", "--copy", "app"],
        vec!["pack", "--direct", "app"],
        vec!["pack", "--verify-existing", "app"],
        vec!["pack", "--threads", "2", "app"],
        vec!["pack", "--sign-key", "/tmp/k", "app"],
        vec!["pack", "--versioned", "app"],
        vec!["pack", "--opt", "app"],
        vec!["pack", "--no-opt", "app"],
        vec!["checkout", "--opt", "app"],
        vec!["checkout", "--prune", "app"],
        vec!["checkout", "--name", "app", "app"],
        vec!["checkout", "--copy", "app"],
        vec!["init", "--sign-keys", "/tmp/keys"],
        vec!["ls", "a", "b"],
    ] {
        assert!(
            !Command::new(cfs).args(&bad_cfs).output().unwrap().status.success(),
            "legacy/removed cfs CLI invocation {bad_cfs:?} should be rejected"
        );
    }
}

fn find_object_of_size(cas: &Path, expected_size: u64) -> PathBuf {
    for shard in std::fs::read_dir(cas.join("objects")).unwrap() {
        let shard = shard.unwrap().path();
        if !shard.is_dir() {
            continue;
        }
        for entry in std::fs::read_dir(shard).unwrap() {
            let path = entry.unwrap().path();
            if let Ok(st) = std::fs::symlink_metadata(&path) {
                if st.is_file() && st.len() == expected_size {
                    return path;
                }
            }
        }
    }
    panic!("no CAS object of size {expected_size} found in {cas:?}");
}

#[test]
fn incremental_build_skips_rehashing_readonly_objects_unless_verify_existing() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let src = root.join("src");
    let cas = root.join("cas");

    write(&src.join("bin/payload.bin"), &[0x5a; 8192]);
    write(&src.join("bin/payload2.bin"), &[0x6b; 12288]);

    let base_opts = BuildOptions {
        store: "/nix/store".into(),
        cas: cas.clone(),
        image: "fast.cfs".into(),
        threads: 1,
        mode: BuildMode::Copy,
        native_redirects: false,
        verify_existing: false,
        ..Default::default()
    };
    let first = build_source_dir(&src, &base_opts).unwrap();
    assert_eq!(first.objects_added, 2);

    let obj_path = find_object_of_size(&cas, 12288);
    assert_eq!(
        std::fs::metadata(&obj_path).unwrap().permissions().mode() & 0o777,
        0o444
    );

    let has_verity = fs_verity::measure_verity_opt::<nix_composefs::Sha256HashValue>(
        std::fs::File::open(&obj_path).unwrap(),
    )
    .unwrap()
    .is_some();

    if has_verity {
        // When kernel fs-verity is supported, objects are sealed at creation and
        // verified in O(1) via FS_IOC_MEASURE_VERITY on incremental builds.
        let fast = build_source_dir(&src, &base_opts).unwrap();
        assert_eq!(fast.objects_added, 0);
        assert_eq!(fast.objects_reused, 2);
        assert_eq!(fast.verity_already_enabled, 2);

        // Replacing the sealed object with unsealed corrupted bytes (mode 0444)
        // causes VerityMissing, which must be hash-checked and rejected rather than sealed.
        std::fs::remove_file(&obj_path).unwrap();
        std::fs::write(&obj_path, [0x1b; 12288]).unwrap();
        std::fs::set_permissions(&obj_path, std::fs::Permissions::from_mode(0o444)).unwrap();

        for verify_existing in [false, true] {
            let err = build_source_dir(
                &src,
                &BuildOptions {
                    verify_existing,
                    ..base_opts.clone()
                },
            )
            .unwrap_err();
            assert!(
                format!("{err:#}").contains("digest mismatch"),
                "expected digest mismatch with verify_existing={verify_existing}, got: {err:#}"
            );
        }
    } else {
        // Without kernel fs-verity, same-size corruption kept at mode 0444 is
        // trusted on default incremental build and caught when verify_existing=true.
        std::fs::set_permissions(&obj_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::write(&obj_path, [0x1b; 12288]).unwrap();
        std::fs::set_permissions(&obj_path, std::fs::Permissions::from_mode(0o444)).unwrap();

        let fast = build_source_dir(&src, &base_opts).unwrap();
        assert_eq!(fast.objects_added, 0);
        assert_eq!(fast.objects_reused, 2);

        let strict_err = build_source_dir(
            &src,
            &BuildOptions {
                verify_existing: true,
                ..base_opts.clone()
            },
        )
        .unwrap_err();
        assert!(
            format!("{strict_err:#}").contains("digest mismatch"),
            "expected digest mismatch with verify_existing=true, got: {strict_err:#}"
        );

        // Writable mode (0644) must trigger verification even with verify_existing=false.
        std::fs::set_permissions(&obj_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let writable_err = build_source_dir(&src, &base_opts).unwrap_err();
        assert!(
            format!("{writable_err:#}").contains("digest mismatch"),
            "writable object must be re-hashed even when verify_existing=false, got: {writable_err:#}"
        );
    }

    // Wrong size at mode 0444 must be rejected even with verify_existing=false.
    std::fs::remove_file(&obj_path).unwrap();
    std::fs::write(&obj_path, [0x1b; 12287]).unwrap();
    std::fs::set_permissions(&obj_path, std::fs::Permissions::from_mode(0o444)).unwrap();
    let size_err = build_source_dir(&src, &base_opts).unwrap_err();
    assert!(
        format!("{size_err:#}").contains("size mismatch"),
        "expected size mismatch, got: {size_err:#}"
    );

    // Symlink in objects/ must be rejected even with verify_existing=false.
    std::fs::remove_file(&obj_path).unwrap();
    std::os::unix::fs::symlink(src.join("bin/payload.bin"), &obj_path).unwrap();
    let symlink_err = build_source_dir(&src, &base_opts).unwrap_err();
    assert!(
        format!("{symlink_err:#}").contains("not a regular file"),
        "expected symlink rejection, got: {symlink_err:#}"
    );
}

#[test]
fn build_closure_emits_docker_aligned_container_rootfs_with_inline_etc() {
    use composefs::erofs::reader::erofs_to_filesystem;
    use composefs::fsverity::Sha256HashValue;
    use composefs::generic_tree::{Inode, LeafContent};
    use nix_composefs::build::build_closure;
    use std::ffi::OsStr;

    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let store = root.join("store");
    let cas = root.join("cas");

    let app = "a1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-myapp-1.0";
    let bash = "b2w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-bash-interactive-5.3";
    let coreutils = "c3w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-coreutils-9.7";
    let cacert = "d4w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-nss-cacert-3.100";

    write(&store.join(app).join("bin/myapp"), &[0x55; 4096]);
    write(&store.join(app).join("etc/myapp.conf"), b"mode=prod\n");
    write(&store.join(bash).join("bin/sh"), &[0x66; 4096]);
    write(&store.join(coreutils).join("bin/env"), &[0x77; 4096]);
    write(
        &store.join(cacert).join("etc/ssl/certs/ca-bundle.crt"),
        &[0x88; 4096],
    );

    let top_sp = StorePath::parse(app).unwrap();
    let completion = vec![
        top_sp.clone(),
        StorePath::parse(bash).unwrap(),
        StorePath::parse(coreutils).unwrap(),
        StorePath::parse(cacert).unwrap(),
    ];

    let report = build_closure(
        &completion,
        Some(&top_sp),
        &BuildOptions {
            store,
            cas: cas.clone(),
            image: "profiles/myapp.cfs".into(),
            threads: 1,
            mode: BuildMode::Copy,
            native_redirects: false,
            verify_existing: false,
            ..Default::default()
        },
    )
    .unwrap();

    // Exact 4 external payloads (synthetic /etc/* must be inline, creating 0 extra CAS objects).
    assert_eq!(report.entries, 4);
    assert_eq!(report.unique_objects, 4);

    let erofs = std::fs::read(cas.join("images/refs/profiles/myapp.cfs")).unwrap();
    let fs = erofs_to_filesystem::<Sha256HashValue>(&erofs).unwrap();

    // /nix/store contains all closure entries.
    let store_dir = fs.root.get_directory(OsStr::new("nix/store")).unwrap();
    for entry in [app, bash, coreutils, cacert] {
        assert!(
            store_dir.entries().any(|(n, _)| n == OsStr::new(entry)),
            "missing {entry}"
        );
    }

    // Standard container mountpoint directories & permissions.
    assert!(fs.root.get_directory(OsStr::new("home/myapp")).is_ok());
    assert!(fs.root.get_directory(OsStr::new("home/app")).is_err());
    assert!(fs.root.get_directory(OsStr::new("dev")).is_ok());
    assert!(fs.root.get_directory(OsStr::new("proc")).is_ok());
    assert!(fs.root.get_directory(OsStr::new("sys")).is_ok());
    assert!(fs.root.get_directory(OsStr::new("run")).is_ok());
    assert!(fs.root.get_directory(OsStr::new("mnt")).is_ok());
    assert_eq!(
        fs.root.get_directory(OsStr::new("tmp")).unwrap().stat.st_mode & 0o7777,
        0o1777
    );
    assert_eq!(
        fs.root.get_directory(OsStr::new("var/tmp")).unwrap().stat.st_mode & 0o7777,
        0o1777
    );

    let read_symlink = |dir: &str, name: &str| -> String {
        let d = fs.root.get_directory(OsStr::new(dir)).unwrap();
        let Some((_, Inode::Leaf(id, _))) = d.entries().find(|(n, _)| *n == OsStr::new(name)) else {
            panic!("expected symlink at {dir}/{name}");
        };
        let LeafContent::Symlink(target) = &fs.leaves[id.0].content else {
            panic!("expected symlink leaf at {dir}/{name}");
        };
        target.to_str().unwrap().to_owned()
    };

    assert_eq!(
        read_symlink("opt", "myapp"),
        format!("/nix/store/{app}")
    );
    assert_eq!(
        read_symlink("nix/var/nix/profiles", "default"),
        format!("/nix/store/{app}")
    );
    assert_eq!(
        read_symlink("bin", "myapp"),
        format!("/nix/store/{app}/bin/myapp")
    );
    assert_eq!(
        read_symlink("etc", "myapp.conf"),
        format!("/nix/store/{app}/etc/myapp.conf")
    );
    assert_eq!(
        read_symlink("bin", "sh"),
        format!("/nix/store/{bash}/bin/sh")
    );
    assert_eq!(
        read_symlink("usr/bin", "env"),
        format!("/nix/store/{coreutils}/bin/env")
    );
    assert_eq!(
        read_symlink("etc/ssl/certs", "ca-certificates.crt"),
        format!("/nix/store/{cacert}/etc/ssl/certs/ca-bundle.crt")
    );
    assert_eq!(
        read_symlink("etc/ssl/certs", "ca-bundle.crt"),
        format!("/nix/store/{cacert}/etc/ssl/certs/ca-bundle.crt")
    );
    assert_eq!(
        read_symlink("etc/pki/tls/certs", "ca-bundle.crt"),
        format!("/nix/store/{cacert}/etc/ssl/certs/ca-bundle.crt")
    );

    let etc = fs.root.get_directory(OsStr::new("etc")).unwrap();
    for f in ["passwd", "group", "nsswitch.conf", "hosts", "resolv.conf", "machine-id"] {
        let Some((_, Inode::Leaf(id, _))) = etc.entries().find(|(n, _)| *n == OsStr::new(f)) else {
            panic!("expected regular inline file /etc/{f}");
        };
        assert!(
            matches!(fs.leaves[id.0].content, LeafContent::Regular(_)),
            "/etc/{f} must be a regular file"
        );
    }

    // Versioned GitHub/DockerHub-style nested ref strips `-N` suffix for /opt/<stem> and /home/<stem>.
    let versioned_report = build_closure(
        &completion,
        Some(&top_sp),
        &BuildOptions {
            store: root.join("store"),
            cas: cas.clone(),
            image: "costinm/ssh-mesh/ssh-mesh-1.cfs".into(),
            threads: 1,
            mode: BuildMode::Copy,
            native_redirects: false,
            verify_existing: false,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(versioned_report.entries, 4);
    let versioned_erofs =
        std::fs::read(cas.join("images/refs/costinm/ssh-mesh/ssh-mesh-1.cfs")).unwrap();
    let versioned_fs = erofs_to_filesystem::<Sha256HashValue>(&versioned_erofs).unwrap();
    assert!(versioned_fs.root.get_directory(OsStr::new("home/ssh-mesh")).is_ok());
    let opt_dir = versioned_fs.root.get_directory(OsStr::new("opt")).unwrap();
    let Some((_, Inode::Leaf(id, _))) = opt_dir.entries().find(|(n, _)| *n == OsStr::new("ssh-mesh")) else {
        panic!("expected /opt/ssh-mesh symlink");
    };
    assert!(matches!(
        &versioned_fs.leaves[id.0].content,
        LeafContent::Symlink(target) if target.to_str() == Some("/nix/store/a1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-myapp-1.0")
    ));
}

#[test]
fn cfs_mkimage_and_objects_work_without_cas() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let src = root.join("src");
    let store = root.join("objects");
    let empty_store = root.join("empty");
    let out1 = root.join("out/image1.composefs");
    let out2 = root.join("out/image2.composefs");
    let out_no_store = root.join("out/image3.composefs");
    let bad = root.join("bad.composefs");

    std::fs::create_dir_all(src.join("sub")).unwrap();
    std::fs::create_dir_all(&empty_store).unwrap();
    std::fs::write(src.join("small.txt"), b"inline\n").unwrap();
    let large_path = src.join("sub/large.bin");
    std::fs::write(&large_path, vec![0x5a; 8192]).unwrap();
    std::fs::hard_link(&large_path, src.join("hardlink.bin")).unwrap();
    std::os::unix::fs::symlink("sub/large.bin", src.join("link")).unwrap();
    std::fs::write(&bad, b"not an erofs image\n").unwrap();

    // Best-effort user xattr check (ignored on filesystems without xattr support).
    let _ = rustix::fs::setxattr(
        &large_path,
        "user.compat",
        b"composefs fixture",
        rustix::fs::XattrFlags::empty(),
    );

    let cfs_bin = env!("CARGO_BIN_EXE_cfs");
    let run_cfs = |args: &[&str]| {
        Command::new(cfs_bin)
            .env_clear()
            .env("PATH", "/nonexistent")
            .args(args)
            .output()
            .unwrap()
    };

    let res1 = run_cfs(&[
        "mkimage",
        "--mtime",
        "0",
        "--threads",
        "1",
        "--digest-store",
        store.to_str().unwrap(),
        "--print-digest",
        src.to_str().unwrap(),
        out1.to_str().unwrap(),
    ]);
    assert!(
        res1.status.success(),
        "mkimage failed: {}",
        String::from_utf8_lossy(&res1.stderr)
    );
    let digest1 = String::from_utf8(res1.stdout).unwrap().trim().to_owned();
    assert_eq!(digest1.len(), 64);
    assert!(digest1.bytes().all(|b| b.is_ascii_hexdigit()));

    let res2 = run_cfs(&[
        "mkimage",
        "--mtime",
        "0",
        "--threads",
        "1",
        "--digest-store",
        store.to_str().unwrap(),
        "--print-digest",
        src.to_str().unwrap(),
        out2.to_str().unwrap(),
    ]);
    assert!(
        res2.status.success(),
        "second mkimage failed: {}",
        String::from_utf8_lossy(&res2.stderr)
    );
    let digest2 = String::from_utf8(res2.stdout).unwrap().trim().to_owned();
    assert_eq!(digest1, digest2);
    assert_eq!(std::fs::read(&out1).unwrap(), std::fs::read(&out2).unwrap());

    // Without --digest-store: byte-identical image.
    let res3 = run_cfs(&[
        "mkimage",
        "--mtime",
        "0",
        "--threads",
        "1",
        src.to_str().unwrap(),
        out_no_store.to_str().unwrap(),
    ]);
    assert!(
        res3.status.success(),
        "mkimage without store failed: {}",
        String::from_utf8_lossy(&res3.stderr)
    );
    assert_eq!(
        std::fs::read(&out1).unwrap(),
        std::fs::read(&out_no_store).unwrap()
    );

    // cfs objects lists the unique large object, and store contains it at mode 0444.
    let objs = run_cfs(&["objects", out1.to_str().unwrap()]);
    assert!(
        objs.status.success(),
        "cfs objects failed: {}",
        String::from_utf8_lossy(&objs.stderr)
    );
    let listed: Vec<String> = String::from_utf8(objs.stdout)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(listed.len(), 1, "expected 1 external object, got {listed:?}");
    let obj_path = store.join(&listed[0]);
    assert!(obj_path.is_file(), "missing object {obj_path:?}");
    assert_eq!(
        std::fs::metadata(&obj_path).unwrap().permissions().mode() & 0o777,
        0o444
    );

    // --missing against populated store -> empty output.
    let miss_none = run_cfs(&[
        "objects",
        "--missing",
        "--basedir",
        store.to_str().unwrap(),
        out1.to_str().unwrap(),
    ]);
    assert!(miss_none.status.success());
    assert!(miss_none.stdout.is_empty());

    // --missing against empty store -> prints the object.
    let miss_all = run_cfs(&[
        "objects",
        "--missing",
        "--basedir",
        empty_store.to_str().unwrap(),
        out1.to_str().unwrap(),
    ]);
    assert!(miss_all.status.success());
    assert_eq!(
        String::from_utf8(miss_all.stdout)
            .unwrap()
            .lines()
            .collect::<Vec<_>>(),
        listed.iter().map(String::as_str).collect::<Vec<_>>()
    );

    // Corrupt/non-EROFS image rejected.
    let bad_res = run_cfs(&["objects", bad.to_str().unwrap()]);
    assert!(!bad_res.status.success());
}
