//! Integration tests for `cfs pack`, deterministic tree normalization,
//! `detect_opt_links`, and `cfs checkout` (default `$HOME/opt/<app>` and `--pull`).

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use cfs_cas::erofs::{detect_opt_links, OptLinkSpec, OptLinkTarget};

fn cfs() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_cfs"))
}

fn run_cfs(cas: &Path, args: &[&str]) -> Output {
    Command::new(cfs())
        .env("CFS_CAS", cas)
        .args(args)
        .output()
        .expect("spawn cfs")
}

fn assert_ok(out: &Output, label: &str) -> String {
    assert!(
        out.status.success(),
        "{label} failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn write_exec(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, content).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn read_cas_ref_digest(cas: &Path, ref_name: &str) -> String {
    let resolved = std::fs::canonicalize(cas.join("images/refs").join(ref_name)).unwrap();
    let name = resolved.file_name().and_then(|n| n.to_str()).unwrap();
    if name.len() == 64 {
        return name.to_owned();
    }
    let dir = resolved
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .unwrap();
    format!("{dir}{name}")
}

#[test]
fn pack_creates_reproducible_erofs_and_detects_opt_links() {
    let td = tempfile::tempdir().unwrap();
    let cas1 = td.path().join("cas1");
    let cas2 = td.path().join("cas2");

    let s1 = td.path().join("src1");
    let s2 = td.path().join("src2");
    let bin_bytes = vec![0x55u8; 4096];
    let cfg_bytes = b"port=15031\nmode=static\n";
    let asset_bytes = vec![0x22u8; 512];

    write_exec(&s1.join("tool-bin"), &bin_bytes);
    std::fs::write(s1.join("app.toml"), cfg_bytes).unwrap();
    std::fs::create_dir_all(s1.join("share/sub")).unwrap();
    std::fs::write(s1.join("share/sub/data.bin"), &asset_bytes).unwrap();

    write_exec(&s2.join("tool-bin"), &bin_bytes);
    std::fs::set_permissions(&s2.join("tool-bin"), std::fs::Permissions::from_mode(0o750)).unwrap();
    std::fs::write(s2.join("app.toml"), cfg_bytes).unwrap();
    std::fs::create_dir_all(s2.join("share/sub")).unwrap();
    std::fs::write(s2.join("share/sub/data.bin"), &asset_bytes).unwrap();

    let out1 = Command::new(cfs())
        .env("SOURCE_DATE_EPOCH", "1700000000")
        .env("CFS_CAS", &cas1)
        .args([
            "pack",
            "costinm/tools/mytool",
            "--bin",
            &format!("{}:mytool", s1.join("tool-bin").display()),
            "--file",
            &format!("{}:etc/mytool.toml", s1.join("app.toml").display()),
            "--dir",
            &format!("{}:share", s1.join("share").display()),
            "--symlink",
            "bin/tool-alias:mytool",
            "--no-sign",
        ])
        .output()
        .unwrap();
    assert_ok(&out1, "pack cas1");

    let out2 = Command::new(cfs())
        .env("SOURCE_DATE_EPOCH", "1700000000")
        .env("CFS_CAS", &cas2)
        .args([
            "pack",
            "costinm/tools/mytool",
            "--bin",
            &format!("{}:mytool", s2.join("tool-bin").display()),
            "--file",
            &format!("{}:etc/mytool.toml", s2.join("app.toml").display()),
            "--dir",
            &format!("{}:share", s2.join("share").display()),
            "--symlink",
            "bin/tool-alias:mytool",
            "--no-sign",
        ])
        .output()
        .unwrap();
    assert_ok(&out2, "pack cas2");

    let dig1 = read_cas_ref_digest(&cas1, "costinm/tools/mytool.cfs");
    let dig2 = read_cas_ref_digest(&cas2, "costinm/tools/mytool.cfs");
    assert_eq!(dig1, dig2, "normalized pack must be byte-for-byte deterministic");

    let info_out = assert_ok(
        &run_cfs(&cas1, &["info", "--json", "costinm/tools/mytool"]),
        "info --json",
    );
    assert!(
        info_out.contains(r#""opt_links":["mytool (-> /)"]"#),
        "expected opt_links in info json, got: {info_out}"
    );

    let img_bytes = std::fs::read(cas1.join("images/refs/costinm/tools/mytool.cfs")).unwrap();
    assert_eq!(
        detect_opt_links(&img_bytes).unwrap(),
        vec![OptLinkSpec {
            name: "mytool".to_owned(),
            target: OptLinkTarget::MountRoot,
        }]
    );
}

#[test]
fn import_normalize_is_deterministic_across_mtimes_and_modes() {
    let td = tempfile::tempdir().unwrap();
    let cas = td.path().join("cas");
    let d1 = td.path().join("tree1");
    let d2 = td.path().join("tree2");

    std::fs::create_dir_all(d1.join("bin")).unwrap();
    std::fs::create_dir_all(d2.join("bin")).unwrap();
    let payload = vec![0x41u8; 4096];
    std::fs::write(d1.join("bin/prog"), &payload).unwrap();
    std::fs::write(d2.join("bin/prog"), &payload).unwrap();
    std::fs::set_permissions(d1.join("bin/prog"), std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(d2.join("bin/prog"), std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(d1.join("data.txt"), b"hello").unwrap();
    std::fs::write(d2.join("data.txt"), b"hello").unwrap();
    std::fs::set_permissions(d2.join("data.txt"), std::fs::Permissions::from_mode(0o600)).unwrap();

    assert_ok(
        &run_cfs(
            &cas,
            &[
                "import",
                "--image",
                "norm1",
                "--normalize",
                "--mtime",
                "1700000000",
                "--no-sign",
                d1.to_str().unwrap(),
            ],
        ),
        "import norm1",
    );
    assert_ok(
        &run_cfs(
            &cas,
            &[
                "import",
                "--image",
                "norm2",
                "--normalize",
                "--mtime",
                "1700000000",
                "--no-sign",
                d2.to_str().unwrap(),
            ],
        ),
        "import norm2",
    );

    assert_eq!(
        read_cas_ref_digest(&cas, "norm1.cfs"),
        read_cas_ref_digest(&cas, "norm2.cfs")
    );
}

#[test]
fn checkout_defaults_to_home_opt_plain_dir_and_pull_fails_closed() {
    let td = tempfile::tempdir().unwrap();
    let src_cas = td.path().join("src-cas");
    let cas = td.path().join("cas");
    let home = td.path().join("home");
    let custom = td.path().join("custom-out");
    std::fs::create_dir_all(&home).unwrap();

    let bin1 = td.path().join("app-v1");
    let bin2 = td.path().join("app-v2");
    write_exec(&bin1, &vec![0x11u8; 4096]);
    write_exec(&bin2, &vec![0x22u8; 4096]);

    assert_ok(
        &run_cfs(
            &cas,
            &[
                "pack",
                "mycli",
                "--bin",
                &format!("{}:mycli", bin1.display()),
                "--no-sign",
            ],
        ),
        "pack v1",
    );

    // 1-arg `cfs checkout mycli` checks out into `<cas>/checkouts/mycli-<digest8>`
    // and atomically points `$HOME/opt/mycli` at it.
    if rustix::process::geteuid().as_raw() != 0
        && rustix::fs::access("/opt", rustix::fs::Access::WRITE_OK).is_err()
    {
        let cas_abs = cas.canonicalize().unwrap_or_else(|_| cas.clone());
        let out = Command::new(cfs())
            .env("HOME", &home)
            .env("CFS_CAS", &cas)
            .args(["checkout", "mycli"])
            .output()
            .unwrap();
        assert_ok(&out, "cfs checkout mycli -> $HOME/opt/mycli");
        let app_link = home.join("opt/mycli");
        assert!(
            std::fs::symlink_metadata(&app_link)
                .unwrap()
                .file_type()
                .is_symlink(),
            "$HOME/opt/mycli should be a symlink"
        );
        let v1_target = std::fs::read_link(&app_link).unwrap();
        assert_eq!(v1_target.parent(), Some(cas_abs.join("checkouts").as_path()));
        assert!(
            v1_target
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("mycli-"),
            "expected versioned mycli-<digest8> checkout dir, got {v1_target:?}"
        );
        assert!(!home.join("opt/.cfs").exists());
        assert!(!home.join("opt/mycli-stable").exists());
        assert!(
            std::fs::symlink_metadata(app_link.join("bin/mycli"))
                .unwrap()
                .nlink()
                > 1,
            "regular object in versioned checkout should be hardlinked to CAS"
        );
        assert_eq!(
            std::fs::read(app_link.join("bin/mycli")).unwrap(),
            vec![0x11u8; 4096]
        );

        // Re-packing and re-checking out creates a new versioned dir, atomically flips
        // `$HOME/opt/mycli`, and keeps the previous checkout intact until `cfs gc`.
        assert_ok(
            &run_cfs(
                &cas,
                &[
                    "pack",
                    "mycli",
                    "--bin",
                    &format!("{}:mycli", bin2.display()),
                    "--no-sign",
                ],
            ),
            "pack v2",
        );
        let out2 = Command::new(cfs())
            .env("HOME", &home)
            .env("CFS_CAS", &cas)
            .args(["checkout", "mycli"])
            .output()
            .unwrap();
        assert_ok(&out2, "cfs checkout mycli v2");
        let v2_target = std::fs::read_link(&app_link).unwrap();
        assert_ne!(v1_target, v2_target);
        assert!(v1_target.is_dir(), "old versioned checkout should be preserved");
        assert_eq!(
            std::fs::read(app_link.join("bin/mycli")).unwrap(),
            vec![0x22u8; 4096]
        );
        assert_ok(&run_cfs(&cas, &["gc"]), "gc after checkout");
        assert_eq!(
            std::fs::read(v2_target.join("bin/mycli")).unwrap(),
            vec![0x22u8; 4096]
        );
        assert_eq!(
            std::fs::read(v1_target.join("bin/mycli")).unwrap(),
            vec![0x11u8; 4096]
        );

        // Refuse to replace an existing non-symlink directory at `$HOME/opt/mycli`.
        std::fs::remove_file(&app_link).unwrap();
        std::fs::create_dir_all(&app_link).unwrap();
        std::fs::write(app_link.join("keep.txt"), b"keep\n").unwrap();
        let conflict = Command::new(cfs())
            .env("HOME", &home)
            .env("CFS_CAS", &cas)
            .args(["checkout", "mycli"])
            .output()
            .unwrap();
        assert!(!conflict.status.success(), "expected refusal on non-symlink dir");
        assert!(
            String::from_utf8_lossy(&conflict.stderr).contains("non-symlink"),
            "unexpected stderr: {}",
            String::from_utf8_lossy(&conflict.stderr)
        );
        assert_eq!(std::fs::read(app_link.join("keep.txt")).unwrap(), b"keep\n");
    }

    // 2-arg `cfs checkout mycli <DEST>` extracts directly into `<DEST>`.
    assert_ok(
        &run_cfs(&cas, &["checkout", "mycli", custom.to_str().unwrap()]),
        "cfs checkout mycli <DEST>",
    );
    assert!(custom.join("bin/mycli").is_file());

    // Failed `--pull` must fail closed without checking out even a locally cached ref.
    let stale_dest = td.path().join("must-not-exist");
    let failed = Command::new(cfs())
        .env("CFS_CAS", &cas)
        .env("CFS_REMOTE", "tcp://127.0.0.1:1")
        .args(["checkout", "--pull", "mycli"])
        .arg(&stale_dest)
        .output()
        .unwrap();
    assert!(!failed.status.success());
    assert!(!stale_dest.exists());

    // End-to-end `cfs checkout --pull` over a real unix socket served by `cfs serve`.
    assert_ok(
        &run_cfs(
            &src_cas,
            &[
                "pack",
                "remoteapp",
                "--bin",
                &format!("{}:remoteapp", bin2.display()),
                "--no-sign",
            ],
        ),
        "pack remoteapp",
    );
    let sock = td.path().join("serve.sock");
    let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let srv_cas = src_cas.clone();
    let handle = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let fd_in: std::os::fd::OwnedFd = stream.try_clone().unwrap().into();
        let fd_out: std::os::fd::OwnedFd = stream.into();
        let mut child = Command::new(cfs())
            .env("CFS_CAS", &srv_cas)
            .args(["serve", "--unverified"])
            .stdin(std::process::Stdio::from(fd_in))
            .stdout(std::process::Stdio::from(fd_out))
            .spawn()
            .unwrap();
        assert!(child.wait().unwrap().success());
    });
    let pull_cas = td.path().join("pull-cas");
    let pull_dest = td.path().join("pulled-app");
    let pull_out = Command::new(cfs())
        .env("CFS_CAS", &pull_cas)
        .env("CFS_REMOTE", format!("unix://{}", sock.display()))
        .env("CFS_UNVERIFIED", "1")
        .args(["checkout", "--pull", "remoteapp"])
        .arg(&pull_dest)
        .output()
        .unwrap();
    handle.join().unwrap();
    assert_ok(&pull_out, "cfs checkout --pull remoteapp");
    assert_eq!(
        std::fs::read(pull_dest.join("bin/remoteapp")).unwrap(),
        vec![0x22u8; 4096]
    );
}

fn serve_one_unix(sock: &std::path::Path, srv_cas: &std::path::Path) -> std::thread::JoinHandle<()> {
    let listener = std::os::unix::net::UnixListener::bind(sock).unwrap();
    let srv_cas = srv_cas.to_path_buf();
    std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let fd_in: std::os::fd::OwnedFd = stream.try_clone().unwrap().into();
        let fd_out: std::os::fd::OwnedFd = stream.into();
        let mut child = Command::new(cfs())
            .env("CFS_CAS", &srv_cas)
            .args(["serve", "--unverified"])
            .stdin(std::process::Stdio::from(fd_in))
            .stdout(std::process::Stdio::from(fd_out))
            .spawn()
            .unwrap();
        assert!(child.wait().unwrap().success());
    })
}

#[test]
fn cfs_upgrade_refreshes_tracked_symlinks_over_unix_socket() {
    if rustix::process::geteuid().as_raw() == 0
        || rustix::fs::access("/opt", rustix::fs::Access::WRITE_OK).is_ok()
    {
        return;
    }

    let td = tempfile::tempdir().unwrap();
    let src_cas = td.path().join("src-cas");
    let cas = td.path().join("cas");
    let home = td.path().join("home");
    std::fs::create_dir_all(&home).unwrap();

    let bin1 = td.path().join("tool-v1");
    let bin2 = td.path().join("tool-v2");
    write_exec(&bin1, &vec![0x33u8; 4096]);
    write_exec(&bin2, &vec![0x44u8; 4096]);

    assert_ok(
        &run_cfs(
            &src_cas,
            &[
                "pack",
                "toolapp",
                "--bin",
                &format!("{}:toolapp", bin1.display()),
                "--no-sign",
            ],
        ),
        "pack toolapp v1",
    );

    let sock1 = td.path().join("serve1.sock");
    let h1 = serve_one_unix(&sock1, &src_cas);
    let co1 = Command::new(cfs())
        .env("HOME", &home)
        .env("CFS_CAS", &cas)
        .env("CFS_REMOTE", format!("unix://{}", sock1.display()))
        .env("CFS_UNVERIFIED", "1")
        .args(["checkout", "--pull", "toolapp"])
        .output()
        .unwrap();
    h1.join().unwrap();
    assert_ok(&co1, "initial checkout --pull toolapp");
    let link = home.join("opt/toolapp");
    let t1 = std::fs::read_link(&link).unwrap();
    assert_eq!(std::fs::read(link.join("bin/toolapp")).unwrap(), vec![0x33u8; 4096]);

    // Publish v2 and run `cfs upgrade` with no app arguments.
    assert_ok(
        &run_cfs(
            &src_cas,
            &[
                "pack",
                "toolapp",
                "--bin",
                &format!("{}:toolapp", bin2.display()),
                "--no-sign",
            ],
        ),
        "pack toolapp v2",
    );
    let sock2 = td.path().join("serve2.sock");
    let h2 = serve_one_unix(&sock2, &src_cas);
    let up1 = Command::new(cfs())
        .env("HOME", &home)
        .env("CFS_CAS", &cas)
        .env("CFS_REMOTE", format!("unix://{}", sock2.display()))
        .env("CFS_UNVERIFIED", "1")
        .args(["upgrade"])
        .output()
        .unwrap();
    h2.join().unwrap();
    assert_ok(&up1, "cfs upgrade v1 -> v2");
    let t2 = std::fs::read_link(&link).unwrap();
    assert_ne!(t1, t2);
    assert!(t1.is_dir(), "old versioned checkout should stay intact");
    assert_eq!(std::fs::read(link.join("bin/toolapp")).unwrap(), vec![0x44u8; 4096]);
    let up1_out = String::from_utf8_lossy(&up1.stdout);
    assert!(up1_out.contains("->"), "expected upgrade transition, got: {up1_out}");

    // Second `cfs upgrade` is a no-op (`up-to-date`).
    let sock3 = td.path().join("serve3.sock");
    let h3 = serve_one_unix(&sock3, &src_cas);
    let up2 = Command::new(cfs())
        .env("HOME", &home)
        .env("CFS_CAS", &cas)
        .env("CFS_REMOTE", format!("unix://{}", sock3.display()))
        .env("CFS_UNVERIFIED", "1")
        .args(["upgrade"])
        .output()
        .unwrap();
    h3.join().unwrap();
    assert_ok(&up2, "cfs upgrade no-op");
    assert_eq!(std::fs::read_link(&link).unwrap(), t2);
    let up2_out = String::from_utf8_lossy(&up2.stdout);
    assert!(up2_out.contains("up-to-date"), "expected up-to-date, got: {up2_out}");
}
