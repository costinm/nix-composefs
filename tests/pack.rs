//! Integration tests for `nix-cfs pack`, deterministic tree normalization,
//! `detect_opt_links`, and unprivileged `nix-cfs checkout --opt` A/B slots.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use cfs_cas::erofs::{detect_opt_links, OptLinkSpec, OptLinkTarget};

fn nix_cfs() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_nix-cfs"))
}

fn run_nix_cfs(cas: &Path, args: &[&str]) -> Output {
    Command::new(nix_cfs())
        .arg("--cas")
        .arg(cas)
        .args(args)
        .output()
        .expect("spawn nix-cfs")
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

    // Stage two separate trees with differing mtimes, filenames, and extra dirs.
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

    // Sleep slightly or rely on normalized metadata with SOURCE_DATE_EPOCH=1700000000.
    let out1 = Command::new(nix_cfs())
        .env("SOURCE_DATE_EPOCH", "1700000000")
        .args([
            "--cas",
            cas1.to_str().unwrap(),
            "pack",
            "costinm/tools/mytool",
            "--versioned",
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

    let out2 = Command::new(nix_cfs())
        .env("SOURCE_DATE_EPOCH", "1700000000")
        .args([
            "--cas",
            cas2.to_str().unwrap(),
            "pack",
            "costinm/tools/mytool",
            "--versioned",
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

    // Versioned ref + symlink pointer created cleanly, with identical digest across cas1/cas2.
    let ref1 = cas1.join("images/refs/costinm/tools/mytool-1.cfs");
    assert!(ref1.exists(), "expected versioned ref {:?}", ref1);
    let dig1 = read_cas_ref_digest(&cas1, "costinm/tools/mytool.cfs");
    let dig2 = read_cas_ref_digest(&cas2, "costinm/tools/mytool.cfs");
    assert_eq!(dig1, dig2, "normalized pack must be byte-for-byte deterministic");

    // `nix-cfs info --json` reports Option B opt_links.
    let info_out = assert_ok(
        &run_nix_cfs(&cas1, &["info", "--json", "costinm/tools/mytool"]),
        "info --json",
    );
    assert!(
        info_out.contains(r#""opt_links":["mytool (-> /)"]"#),
        "expected opt_links in info json, got: {info_out}"
    );

    // Direct EROFS image inspection via `detect_opt_links`.
    let img_bytes = std::fs::read(cas1.join("images/refs/costinm/tools/mytool.cfs")).unwrap();
    assert_eq!(
        detect_opt_links(&img_bytes).unwrap(),
        vec![OptLinkSpec {
            name: "mytool".to_owned(),
            target: OptLinkTarget::MountRoot,
        }]
    );

    // `--no-opt` omits `opt/` completely.
    assert_ok(
        &run_nix_cfs(
            &cas1,
            &[
                "pack",
                "noopt",
                "--no-opt",
                "--bin",
                &format!("{}:mytool", s1.join("tool-bin").display()),
                "--no-sign",
            ],
        ),
        "pack --no-opt",
    );
    let bytes_noopt = std::fs::read(cas1.join("images/refs/noopt.cfs")).unwrap();
    assert!(detect_opt_links(&bytes_noopt).unwrap().is_empty());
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
        &run_nix_cfs(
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
        &run_nix_cfs(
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
fn checkout_opt_manages_ab_symlinks_pruning_gc_and_protects_real_dirs() {
    let td = tempfile::tempdir().unwrap();
    let cas = td.path().join("cas");
    let opt_dir = td.path().join("home-opt");

    for (ver, byte) in [(1u8, 0x11u8), (2, 0x22), (3, 0x33)] {
        let bin = td.path().join(format!("app-v{ver}"));
        write_exec(&bin, &vec![byte; 4096]);
        assert_ok(
            &run_nix_cfs(
                &cas,
                &[
                    "pack",
                    "mycli",
                    "--versioned",
                    "--bin",
                    &format!("{}:mycli", bin.display()),
                    "--no-sign",
                ],
            ),
            &format!("pack v{ver}"),
        );
    }

    // Checkout v1 into `opt_dir`: creates `<opt_dir>/mycli` -> v1 (no `-stable` yet).
    assert_ok(
        &run_nix_cfs(
            &cas,
            &["checkout", "--opt", "mycli-1", opt_dir.to_str().unwrap()],
        ),
        "checkout --opt v1",
    );
    let active_1 = std::fs::read_link(opt_dir.join("mycli")).unwrap();
    assert!(!opt_dir.join("mycli-stable").exists());
    assert!(
        std::fs::symlink_metadata(opt_dir.join("mycli/bin/mycli"))
            .unwrap()
            .nlink()
            > 1,
        "regular object in $HOME/opt slot should be hardlinked to CAS"
    );

    // Checkout v2: active moves to v2, `-stable` records previous v1.
    assert_ok(
        &run_nix_cfs(
            &cas,
            &["checkout", "--opt", "mycli-2", opt_dir.to_str().unwrap()],
        ),
        "checkout --opt v2",
    );
    let active_2 = std::fs::read_link(opt_dir.join("mycli")).unwrap();
    let stable_2 = std::fs::read_link(opt_dir.join("mycli-stable")).unwrap();
    assert_ne!(active_2, active_1);
    assert_eq!(stable_2, active_1);

    // Checkout v3 with `--prune`: active moves to v3, `-stable` becomes v2, v1 slot dir removed.
    let out_v3 = assert_ok(
        &run_nix_cfs(
            &cas,
            &[
                "checkout",
                "--opt",
                "--prune",
                "mycli-3",
                opt_dir.to_str().unwrap(),
            ],
        ),
        "checkout --opt --prune v3",
    );
    assert!(out_v3.contains("pruned=1"), "expected pruned=1, got: {out_v3}");
    let active_3 = std::fs::read_link(opt_dir.join("mycli")).unwrap();
    let stable_3 = std::fs::read_link(opt_dir.join("mycli-stable")).unwrap();
    assert_ne!(active_3, active_2);
    assert_eq!(stable_3, active_2);
    assert!(
        !opt_dir.join(&active_1).exists(),
        "superseded v1 slot {:?} should be pruned",
        active_1
    );
    assert!(opt_dir.join(&active_3).exists());
    assert!(opt_dir.join(&stable_3).exists());

    // Refuse overwriting a non-symlink real directory at `<opt_dir>/protected`.
    std::fs::create_dir_all(opt_dir.join("protected")).unwrap();
    std::fs::write(opt_dir.join("protected/keep.txt"), b"important").unwrap();
    let blocked = run_nix_cfs(
        &cas,
        &[
            "checkout",
            "--opt",
            "--name",
            "protected",
            "mycli-3",
            opt_dir.to_str().unwrap(),
        ],
    );
    assert!(!blocked.status.success());
    assert_eq!(
        std::fs::read(opt_dir.join("protected/keep.txt")).unwrap(),
        b"important"
    );

    // `--copy` mode works independently (`nlink == 1` possible on copy).
    assert_ok(
        &run_nix_cfs(
            &cas,
            &[
                "checkout",
                "--opt",
                "--copy",
                "--name",
                "copied",
                "mycli-3",
                opt_dir.to_str().unwrap(),
            ],
        ),
        "checkout --opt --copy",
    );
    assert!(opt_dir.join("copied/bin/mycli").exists());

    // `nix-cfs gc` leaves active/hardlinked objects intact.
    assert_ok(&run_nix_cfs(&cas, &["gc"]), "gc after checkout --opt");
    assert_eq!(
        std::fs::read(opt_dir.join("mycli/bin/mycli")).unwrap(),
        vec![0x33u8; 4096]
    );
}
