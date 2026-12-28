//! Integration tests for hardlink checkout, arbitrary source directory builds,
//! GC hardlink preservation, subpath extraction, and Nix DB registration.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

use nix_composefs::build::{build, build_closure, build_source_dir, BuildMode, BuildOptions};
use nix_composefs::checkout::{checkout, export, CheckoutOptions, ExportOptions};
use nix_composefs::gc::{gc, GcOptions};
use nix_composefs::store::StorePath;
use nix_composefs::FsVerityHashValue;

fn write_file_mode(path: &Path, content: &[u8], mode: u32) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn checkout_arbitrary_directory_hardlinks_and_gc_protects() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let src = root.join("src");
    let cas = root.join("cas");
    let dest = root.join("dest");

    // Inline file (<= 64 B), external data file (> 64 B), executable (> 64 B), and symlink.
    let small_data = b"tiny config\n";
    let large_data = vec![0x41u8; 4096];
    let script_data = format!("#!/bin/sh\n# {}\necho ok\n", "x".repeat(128)).into_bytes();

    write_file_mode(&src.join("etc/small.conf"), small_data, 0o644);
    write_file_mode(&src.join("share/blob.bin"), &large_data, 0o644);
    write_file_mode(&src.join("bin/run"), &script_data, 0o755);
    std::os::unix::fs::symlink("../bin/run", src.join("etc/link-to-run")).unwrap();

    let build_report = build_source_dir(
        &src,
        &BuildOptions {
            store: Path::new("/unused").to_path_buf(),
            cas: cas.clone(),
            image: "rootfs.composefs".into(),
            threads: 1,
            mode: BuildMode::Copy,
            native_redirects: false,
            verify_existing: false,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(build_report.image_size > 0);
    assert_eq!(build_report.symlinks, 1);

    let report = checkout(&CheckoutOptions {
        cas: cas.clone(),
        image: "rootfs.composefs".into(),
        dest: dest.clone(),
        subpath: None,
        require_verity: false,
        skip_verity: false,
        register_nix_db: false,
        force: false,
        print_nix_db: false,
        nix_store_prefix: "/nix/store".into(),
    })
    .unwrap();

    assert_eq!(report.hardlinked_files, 2);
    assert_eq!(report.inlined_files, 1);
    assert_eq!(report.symlinks, 1);

    assert_eq!(std::fs::read(dest.join("etc/small.conf")).unwrap(), small_data);
    assert_eq!(std::fs::read(dest.join("share/blob.bin")).unwrap(), large_data);
    assert_eq!(std::fs::read(dest.join("bin/run")).unwrap(), script_data);
    assert_eq!(
        std::fs::read_link(dest.join("etc/link-to-run")).unwrap(),
        Path::new("../bin/run")
    );

    // Permissions have write bits stripped (0444 / 0555).
    assert_eq!(
        std::fs::metadata(dest.join("share/blob.bin")).unwrap().mode() & 0o777,
        0o444
    );
    assert_eq!(
        std::fs::metadata(dest.join("bin/run")).unwrap().mode() & 0o777,
        0o555
    );
    assert_eq!(
        std::fs::metadata(dest.join("etc/small.conf")).unwrap().mode() & 0o777,
        0o444
    );

    // External checked-out files share an inode with `<cas>/objects/xx/<62-hex>` (st_nlink == 2).
    assert_eq!(std::fs::metadata(dest.join("share/blob.bin")).unwrap().nlink(), 2);
    assert_eq!(std::fs::metadata(dest.join("bin/run")).unwrap().nlink(), 2);

    // Remove the EROFS image ref; GC removes only the unreferenced EROFS image object
    // while keeping both hardlinked external objects alive via `st_nlink > 1`.
    std::fs::remove_file(cas.join("images/refs/rootfs.composefs")).unwrap();
    let gc_report = gc(&GcOptions {
        cas: cas.clone(),
        dry_run: false,
    })
    .unwrap();
    assert_eq!(gc_report.objects_reachable, 0);
    assert_eq!(gc_report.objects_hardlinked_kept, 2);
    assert_eq!(gc_report.objects_removed, 1);
}

#[test]
fn checkout_subpath_extracts_single_dir_or_leaf() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let src = root.join("src");
    let cas = root.join("cas");

    write_file_mode(&src.join("pkg-a/lib/data.bin"), &[0x55; 2048], 0o644);
    write_file_mode(&src.join("pkg-a/meta.txt"), b"pkg-a inline", 0o644);
    write_file_mode(&src.join("pkg-b/other.bin"), &[0x66; 2048], 0o644);

    build_source_dir(
        &src,
        &BuildOptions {
            store: Path::new("/unused").to_path_buf(),
            cas: cas.clone(),
            image: "bundle.composefs".into(),
            threads: 1,
            mode: BuildMode::Copy,
            native_redirects: false,
            verify_existing: false,
            ..Default::default()
        },
    )
    .unwrap();

    // Directory subpath checkout.
    let sub_dest = root.join("pkg-a-out");
    let dir_rep = checkout(&CheckoutOptions {
        cas: cas.clone(),
        image: "bundle.composefs".into(),
        dest: sub_dest.clone(),
        subpath: Some("pkg-a".into()),
        require_verity: false,
        skip_verity: false,
        register_nix_db: false,
        force: false,
        print_nix_db: false,
        nix_store_prefix: "/nix/store".into(),
    })
    .unwrap();
    assert_eq!(dir_rep.hardlinked_files, 1);
    assert_eq!(dir_rep.inlined_files, 1);
    assert_eq!(
        std::fs::metadata(sub_dest.join("lib/data.bin")).unwrap().nlink(),
        2
    );
    assert!(!sub_dest.join("pkg-b").exists());

    // Single-file leaf subpath checkout into an existing directory.
    let file_dir = root.join("single-dir");
    std::fs::create_dir_all(&file_dir).unwrap();
    let leaf_rep = checkout(&CheckoutOptions {
        cas,
        image: "bundle.composefs".into(),
        dest: file_dir.clone(),
        subpath: Some("pkg-b/other.bin".into()),
        require_verity: false,
        skip_verity: false,
        register_nix_db: false,
        force: false,
        print_nix_db: false,
        nix_store_prefix: "/nix/store".into(),
    })
    .unwrap();
    assert_eq!(leaf_rep.hardlinked_files, 1);
    assert_eq!(
        std::fs::metadata(file_dir.join("other.bin")).unwrap().nlink(),
        2
    );
}

#[test]
fn checkout_nix_closure_generates_exact_nar_registration_and_loads_nix_db() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let src_store = root.join("src-store");
    let cas = root.join("cas");

    // 1. Canonical Nix-verified NAR vector (`g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-demo` with `hi` = "hello\n").
    let demo = "g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-demo";
    write_file_mode(&src_store.join(demo).join("hi"), b"hello\n", 0o644);

    // 2. Dependent external package (`dep` and `app` referencing `dep` inside > 64B script & symlink).
    let dep = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-dep";
    let app = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-app";
    write_file_mode(
        &src_store.join(dep).join("bin/tool"),
        format!("#!/bin/sh\necho {}\n", "d".repeat(120)).as_bytes(),
        0o755,
    );
    write_file_mode(
        &src_store.join(app).join("bin/wrapper"),
        format!("#!/bin/sh\nexec /nix/store/{dep}/bin/tool {}\n", "w".repeat(100)).as_bytes(),
        0o755,
    );
    std::os::unix::fs::symlink(
        format!("/nix/store/{dep}/bin/tool"),
        src_store.join(app).join("bin/tool-link"),
    )
    .unwrap();

    let completion = [
        StorePath::parse(app).unwrap(),
        StorePath::parse(demo).unwrap(),
        StorePath::parse(dep).unwrap(),
    ];
    build(
        &completion,
        &BuildOptions {
            store: src_store.clone(),
            cas: cas.clone(),
            image: "nix-closure.cfs".into(),
            threads: 1,
            mode: BuildMode::Copy,
            native_redirects: false,
            verify_existing: false,
            ..Default::default()
        },
    )
    .unwrap();

    // Materialize into an isolated local Nix root (`<nix_root>/nix/store`).
    let nix_root = root.join("nix-root");
    let dest_store = nix_root.join("nix/store");
    let report = checkout(&CheckoutOptions {
        cas: cas.clone(),
        image: "nix-closure.cfs".into(),
        dest: dest_store.clone(),
        subpath: None,
        require_verity: false,
        skip_verity: false,
        register_nix_db: false,
        force: false,
        print_nix_db: true,
        nix_store_prefix: "/nix/store".into(),
    })
    .unwrap();

    assert_eq!(report.nix_registered_paths, 3);
    assert_eq!(report.hardlinked_files, 2);
    assert_eq!(report.inlined_files, 1);
    assert_eq!(report.symlinks, 1);

    // Check golden NAR hash/size for `demo` ("hello\n" in `hi` -> sha256 6a43da..., size 288).
    let expected_demo_block = format!(
        "/nix/store/{demo}\n6a43da6ae68d8ca36f9e4542772d6a48dc22f50a2b59dd53f2a18629122eff51\n288\n\n0\n"
    );
    assert!(
        report.registration.contains(&expected_demo_block),
        "expected exact NAR registration block for {demo}, got:\n{}",
        report.registration
    );

    // Verify topological order: `dep` must appear before `app`, and `app` must reference `dep`.
    let dep_pos = report
        .registration
        .find(&format!("/nix/store/{dep}\n"))
        .unwrap();
    let app_pos = report
        .registration
        .find(&format!("/nix/store/{app}\n"))
        .unwrap();
    assert!(
        dep_pos < app_pos,
        "dep must precede app in registration:\n{}",
        report.registration
    );
    let app_tail = &report.registration[app_pos..];
    assert!(
        app_tail.contains(&format!("1\n/nix/store/{dep}\n")),
        "app must list reference to dep:\n{}",
        app_tail
    );

    // External checked-out store binaries remain hardlinked to CAS.
    assert_eq!(
        std::fs::metadata(dest_store.join(app).join("bin/wrapper"))
            .unwrap()
            .nlink(),
        2
    );
    assert_eq!(
        std::fs::metadata(dest_store.join(dep).join("bin/tool"))
            .unwrap()
            .nlink(),
        2
    );

    // When `nix-store` is available on PATH (dev/host runs; skipped inside pure nix build sandbox),
    // test the full `nix-cfs checkout` CLI flow plus `nix-store --verify-path` and `-qR`.
    if Command::new("nix-store").arg("--version").output().is_ok() {
        let cli_root = root.join("cli-nix-root");
        let cli_store = cli_root.join("nix/store");
        let nix_cfg = format!("store = local?root={}", cli_root.display());

        let cli_out = Command::new(env!("CARGO_BIN_EXE_nix-cfs"))
            .env("CFS_CAS", &cas)
            .args(["checkout", "nix-closure.cfs"])
            .env("NIX_CONFIG", &nix_cfg)
            .output()
            .unwrap();
        assert!(
            cli_out.status.success(),
            "nix-cfs checkout failed: {}",
            String::from_utf8_lossy(&cli_out.stderr)
        );
        let stdout = String::from_utf8_lossy(&cli_out.stdout);
        assert!(stdout.contains("nix_db=3"), "unexpected stdout: {stdout}");

        let verify_out = Command::new("nix-store")
            .args([
                "--verify-path",
                &format!("/nix/store/{demo}"),
                &format!("/nix/store/{dep}"),
                &format!("/nix/store/{app}"),
            ])
            .env("NIX_CONFIG", &nix_cfg)
            .output()
            .unwrap();
        assert!(
            verify_out.status.success(),
            "nix-store --verify-path failed: {}",
            String::from_utf8_lossy(&verify_out.stderr)
        );

        let qr_out = Command::new("nix-store")
            .args(["-qR", &format!("/nix/store/{app}")])
            .env("NIX_CONFIG", &nix_cfg)
            .output()
            .unwrap();
        assert!(
            qr_out.status.success(),
            "nix-store -qR failed: {}",
            String::from_utf8_lossy(&qr_out.stderr)
        );
        let qr_str = String::from_utf8_lossy(&qr_out.stdout);
        assert!(qr_str.contains(&format!("/nix/store/{dep}")));
        assert!(qr_str.contains(&format!("/nix/store/{app}")));

        // Verify nix-store --load-db did NOT break hardlinks on the store objects!
        // Note: both `dest_store` and `cli_store` are hardlinked to `cas/objects`, so nlink >= 3.
        assert_eq!(
            std::fs::metadata(cli_store.join(app).join("bin/wrapper"))
                .unwrap()
                .nlink(),
            3
        );

        // Incremental re-checkout skips all 3 already-valid store paths without re-registering.
        let rerun_out = Command::new(env!("CARGO_BIN_EXE_nix-cfs"))
            .env("CFS_CAS", &cas)
            .args(["checkout", "nix-closure.cfs"])
            .env("NIX_CONFIG", &nix_cfg)
            .output()
            .unwrap();
        assert!(
            rerun_out.status.success(),
            "incremental nix-cfs checkout failed: {}",
            String::from_utf8_lossy(&rerun_out.stderr)
        );
        let rerun_stdout = String::from_utf8_lossy(&rerun_out.stdout);
        assert!(rerun_stdout.contains("nix_db=0"), "unexpected stdout: {rerun_stdout}");
        assert!(
            rerun_stdout.contains("skipped_valid=3"),
            "unexpected stdout: {rerun_stdout}"
        );

        // Add a new store path referencing already-valid `dep`; only `app2` is registered,
        // while its dependency reference to skipped `dep` is still preserved.
        let app2 = "cccccccccccccccccccccccccccccccc-app2";
        write_file_mode(
            &src_store.join(app2).join("bin/wrapper2"),
            format!("#!/bin/sh\nexec /nix/store/{dep}/bin/tool {}\n", "z".repeat(100)).as_bytes(),
            0o755,
        );
        let v2_completion = [
            StorePath::parse(demo).unwrap(),
            StorePath::parse(dep).unwrap(),
            StorePath::parse(app).unwrap(),
            StorePath::parse(app2).unwrap(),
        ];
        build(
            &v2_completion,
            &BuildOptions {
                store: src_store.clone(),
                cas: cas.clone(),
                image: "nix-closure-v2.cfs".into(),
                threads: 1,
                mode: BuildMode::Copy,
                native_redirects: false,
                verify_existing: false,
                ..Default::default()
            },
        )
        .unwrap();

        let inc_out = Command::new(env!("CARGO_BIN_EXE_nix-cfs"))
            .env("CFS_CAS", &cas)
            .args(["checkout", "nix-closure-v2.cfs"])
            .env("NIX_CONFIG", &nix_cfg)
            .output()
            .unwrap();
        assert!(
            inc_out.status.success(),
            "incremental v2 nix-cfs checkout failed: {}",
            String::from_utf8_lossy(&inc_out.stderr)
        );
        let inc_stdout = String::from_utf8_lossy(&inc_out.stdout);
        assert!(inc_stdout.contains("nix_db=1"), "unexpected stdout: {inc_stdout}");
        assert!(inc_stdout.contains("skipped_valid=3"), "unexpected stdout: {inc_stdout}");

        let verify_app2 = Command::new("nix-store")
            .args(["--verify-path", &format!("/nix/store/{app2}")])
            .env("NIX_CONFIG", &nix_cfg)
            .output()
            .unwrap();
        assert!(
            verify_app2.status.success(),
            "nix-store --verify-path app2 failed: {}",
            String::from_utf8_lossy(&verify_app2.stderr)
        );
        let qr_app2 = Command::new("nix-store")
            .args(["-qR", &format!("/nix/store/{app2}")])
            .env("NIX_CONFIG", &nix_cfg)
            .output()
            .unwrap();
        assert!(qr_app2.status.success());
        let qr_app2_str = String::from_utf8_lossy(&qr_app2.stdout);
        assert!(
            qr_app2_str.contains(&format!("/nix/store/{dep}")),
            "app2 closure missing dep reference:\n{qr_app2_str}"
        );

        // `--force` bypasses valid-path skipping and registers all paths again.
        let force_out = Command::new(env!("CARGO_BIN_EXE_nix-cfs"))
            .env("CFS_CAS", &cas)
            .args(["checkout", "nix-closure.cfs", "--force"])
            .env("NIX_CONFIG", &nix_cfg)
            .output()
            .unwrap();
        assert!(
            force_out.status.success(),
            "forced nix-cfs checkout failed: {}",
            String::from_utf8_lossy(&force_out.stderr)
        );
        let force_stdout = String::from_utf8_lossy(&force_out.stdout);
        assert!(force_stdout.contains("nix_db=3"), "unexpected stdout: {force_stdout}");
        assert!(
            !force_stdout.contains("skipped_valid="),
            "unexpected stdout: {force_stdout}"
        );
    }
}

#[test]
fn import_directory_tree_creates_mountable_composefs_and_verity_objects() {
    // Prefer `CARGO_TARGET_DIR` (btrfs on this host) when writable outside Nix's `/build`
    // sandbox so real kernel fs-verity is exercised; fall back to `tempfile::tempdir()`.
    let td = std::env::var_os("CARGO_TARGET_DIR")
        .map(std::path::PathBuf::from)
        .filter(|p| !p.starts_with("/build") && p.is_dir())
        .and_then(|p| tempfile::tempdir_in(p).ok())
        .unwrap_or_else(|| tempfile::tempdir().unwrap());

    let root = td.path();
    let src = root.join("my-tree");
    let cas = root.join("cas");

    let script = format!("#!/bin/sh\n# {}\necho hi\n", "a".repeat(120));
    write_file_mode(&src.join("etc/inline.txt"), b"inline cfg\n", 0o644);
    write_file_mode(&src.join("share/blob.dat"), &[0x7eu8; 4096], 0o644);
    write_file_mode(&src.join("bin/app1"), script.as_bytes(), 0o755);
    std::fs::hard_link(src.join("bin/app1"), src.join("bin/app2")).unwrap();
    std::fs::set_permissions(
        src.join("etc"),
        std::fs::Permissions::from_mode(0o750),
    )
    .unwrap();
    std::os::unix::fs::symlink("../bin/app1", src.join("etc/link")).unwrap();

    // Run `CFS_CAS=<cas> cfs import <dir>/my-tree` (default ref: `my-tree.cfs`).
    let out = Command::new(env!("CARGO_BIN_EXE_cfs"))
        .env("CFS_CAS", &cas)
        .args(["import", src.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "cfs import failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let img_ref = cas.join("images/refs/my-tree.cfs");
    assert!(img_ref.is_symlink() && img_ref.exists());

    // Every object under `cas/objects/xx/<62-hex>` is linked read-only (`0444`).
    let mut obj_count = 0usize;
    let mut verity_count = 0usize;
    for dir_entry in std::fs::read_dir(cas.join("objects")).unwrap() {
        let dir_entry = dir_entry.unwrap();
        if !dir_entry.file_type().unwrap().is_dir() {
            continue;
        }
        for file_entry in std::fs::read_dir(dir_entry.path()).unwrap() {
            let file_entry = file_entry.unwrap();
            let path = file_entry.path();
            let mode = std::fs::metadata(&path).unwrap().mode() & 0o777;
            assert_eq!(mode, 0o444, "object {:?} mode should be 0444, got {:o}", path, mode);
            if let Ok(Some(_)) =
                fs_verity::measure_verity_opt::<nix_composefs::Sha256HashValue>(
                    std::fs::File::open(&path).unwrap(),
                )
            {
                verity_count += 1;
            }
            obj_count += 1;
        }
    }
    // app1/app2 deduplicated + blob.dat + EROFS image object = 3 objects.
    assert_eq!(obj_count, 3);
    let any_verity = verity_count > 0;
    if any_verity {
        assert_eq!(
            verity_count, obj_count,
            "import should enable kernel fs-verity on every CAS object when supported"
        );
    }

    if Command::new("fsck.erofs").arg("--version").output().is_ok() {
        let fsck = Command::new("fsck.erofs")
            .arg(&img_ref)
            .output()
            .unwrap();
        assert!(
            fsck.status.success(),
            "fsck.erofs failed: {}",
            String::from_utf8_lossy(&fsck.stderr)
        );
    }

    if Command::new("composefs-info").arg("--help").output().is_ok() {
        let missing = Command::new("composefs-info")
            .args([
                &format!("--basedir={}", cas.join("objects").display()),
                "missing-objects",
                img_ref.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            missing.status.success(),
            "composefs-info missing-objects failed: {}",
            String::from_utf8_lossy(&missing.stderr)
        );
        assert!(
            missing.stdout.is_empty(),
            "unexpected missing objects: {}",
            String::from_utf8_lossy(&missing.stdout)
        );

        let dump = Command::new("composefs-info")
            .args(["dump", img_ref.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(dump.status.success());
        let dump_str = String::from_utf8_lossy(&dump.stdout);
        let script_len = script.len();
        assert!(
            dump_str.contains(&format!("/bin/app1 {script_len} 100755 ")),
            "{}",
            dump_str
        );
        assert!(
            dump_str.contains(&format!("/bin/app2 {script_len} @100755 "))
                && dump_str.contains(" /bin/app1 "),
            "{}",
            dump_str
        );
        assert!(dump_str.contains("/etc/inline.txt 11 100644 "), "{}", dump_str);
        assert!(dump_str.contains("/etc/link 11 120777 "), "{}", dump_str);
    }

    // Round-trip checkout back into a fresh directory (enforcing fs-verity if kernel enabled it).
    let roundtrip = root.join("roundtrip");
    let ck = checkout(&CheckoutOptions {
        cas: cas.clone(),
        image: "my-tree.cfs".into(),
        dest: roundtrip.clone(),
        subpath: None,
        require_verity: any_verity,
        skip_verity: false,
        register_nix_db: false,
        force: false,
        print_nix_db: false,
        nix_store_prefix: "/nix/store".into(),
    })
    .unwrap();
    assert_eq!(ck.hardlinked_files, 3);
    assert_eq!(ck.inlined_files, 1);
    assert_eq!(ck.symlinks, 1);
    if any_verity {
        assert_eq!(ck.verity_enabled, 3);
    }
    assert_eq!(std::fs::read(roundtrip.join("etc/inline.txt")).unwrap(), b"inline cfg\n");
    assert_eq!(std::fs::read(roundtrip.join("share/blob.dat")).unwrap(), &[0x7eu8; 4096]);
    assert_eq!(std::fs::metadata(roundtrip.join("bin/app1")).unwrap().mode() & 0o777, 0o555);
    assert_eq!(std::fs::metadata(roundtrip.join("share/blob.dat")).unwrap().mode() & 0o777, 0o444);
    assert_eq!(
        std::fs::read_link(roundtrip.join("etc/link")).unwrap(),
        Path::new("../bin/app1")
    );
}

#[test]
fn checkout_preserves_existing_dest_root_mode() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let src = root.join("src");
    let cas = root.join("cas");
    let dest = root.join("store");

    write_file_mode(&src.join("file.txt"), b"hello", 0o644);
    build_source_dir(
        &src,
        &BuildOptions {
            store: Path::new("/unused").to_path_buf(),
            cas: cas.clone(),
            image: "mode-test.cfs".into(),
            threads: 1,
            mode: BuildMode::Copy,
            native_redirects: false,
            verify_existing: false,
            ..Default::default()
        },
    )
    .unwrap();

    std::fs::create_dir_all(&dest).unwrap();
    std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o1775)).unwrap();

    checkout(&CheckoutOptions {
        cas,
        image: "mode-test.cfs".into(),
        dest: dest.clone(),
        subpath: None,
        require_verity: false,
        skip_verity: false,
        register_nix_db: false,
        force: false,
        print_nix_db: false,
        nix_store_prefix: "/nix/store".into(),
    })
    .unwrap();

    assert_eq!(std::fs::metadata(&dest).unwrap().mode() & 0o7777, 0o1775);
}

#[test]
fn checkout_single_arg_defaults_to_store_and_auto_import() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let store_src = root.join("src-store");
    let cas = root.join("cas");
    let checkout_store = root.join("checkout-store");
    let custom_dir = root.join("custom-dir");
    let mock_bin = root.join("bin");
    let args_log = root.join("nix-store-args.log");
    let stdin_log = root.join("nix-store-stdin.log");

    let entry = format!("{}-demo", "a".repeat(32));
    let src_pkg = store_src.join(&entry);
    write_file_mode(&src_pkg.join("bin/demo"), b"#!/bin/sh\necho demo\n", 0o755);

    std::fs::create_dir_all(&mock_bin).unwrap();
    let shim = mock_bin.join("nix-store");
    std::fs::write(
        &shim,
        r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> "$MOCK_NIX_ARGS_LOG"
case "$*" in
  *--load-db*) cat >> "$MOCK_NIX_STDIN_LOG" ;;
  *) exit 1 ;;
esac
"#,
    )
    .unwrap();
    std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();

    build(&[StorePath::parse(&entry).unwrap()], &BuildOptions {
        store: store_src.clone(),
        cas: cas.clone(),
        image: "demo.cfs".into(),
        threads: 1,
        mode: BuildMode::Copy,
        native_redirects: false,
        verify_existing: false,
        ..Default::default()
    })
    .unwrap();

    let path_env = match std::env::var_os("PATH") {
        Some(orig) => format!("{}:{}", mock_bin.display(), orig.to_string_lossy()),
        None => mock_bin.display().to_string(),
    };

    // 1. Single-arg `nix-cfs checkout <IMAGE>`: defaults DEST to `--store` and auto-imports DB.
    let single = Command::new(env!("CARGO_BIN_EXE_nix-cfs"))
        .env("CFS_CAS", &cas)
        .args([
            "checkout",
            "--store",
            checkout_store.to_str().unwrap(),
            "demo",
        ])
        .env("PATH", &path_env)
        .env("NIX_CONFIG", "")
        .env("MOCK_NIX_ARGS_LOG", &args_log)
        .env("MOCK_NIX_STDIN_LOG", &stdin_log)
        .output()
        .unwrap();
    assert!(
        single.status.success(),
        "single-arg checkout failed: {}",
        String::from_utf8_lossy(&single.stderr)
    );
    assert!(checkout_store.join(&entry).join("bin/demo").exists());
    let recorded_args = std::fs::read_to_string(&args_log).unwrap();
    assert!(
        recorded_args.contains("--store local --load-db"),
        "expected `--store local --load-db`, got: {recorded_args}"
    );
    let recorded_stdin = std::fs::read_to_string(&stdin_log).unwrap();
    assert!(
        recorded_stdin.contains(&format!("{}/{entry}", checkout_store.display())),
        "expected registered store path in stdin, got: {recorded_stdin}"
    );

    // 2. Single-arg with `--no-import`: materializes into `--store`, skips DB import.
    std::fs::remove_dir_all(&checkout_store).unwrap();
    std::fs::remove_file(&args_log).unwrap();
    std::fs::remove_file(&stdin_log).unwrap();
    let no_import = Command::new(env!("CARGO_BIN_EXE_nix-cfs"))
        .env("CFS_CAS", &cas)
        .args([
            "checkout",
            "--store",
            checkout_store.to_str().unwrap(),
            "--no-import",
            "demo",
        ])
        .env("PATH", &path_env)
        .env("NIX_CONFIG", "")
        .env("MOCK_NIX_ARGS_LOG", &args_log)
        .env("MOCK_NIX_STDIN_LOG", &stdin_log)
        .output()
        .unwrap();
    assert!(
        no_import.status.success(),
        "--no-import checkout failed: {}",
        String::from_utf8_lossy(&no_import.stderr)
    );
    assert!(checkout_store.join(&entry).join("bin/demo").exists());
    assert!(!args_log.exists(), "nix-store should not run with --no-import");

    // 3. Explicit 2-arg `cfs checkout <IMAGE> <DEST>`: unpacks full container rootfs, skips DB import.
    let custom = Command::new(env!("CARGO_BIN_EXE_cfs"))
        .env("CFS_CAS", &cas)
        .args([
            "checkout",
            "demo",
            custom_dir.to_str().unwrap(),
        ])
        .env("PATH", &path_env)
        .env("NIX_CONFIG", "")
        .env("MOCK_NIX_ARGS_LOG", &args_log)
        .env("MOCK_NIX_STDIN_LOG", &stdin_log)
        .output()
        .unwrap();
    assert!(
        custom.status.success(),
        "two-arg checkout failed: {}",
        String::from_utf8_lossy(&custom.stderr)
    );
    assert!(custom_dir.join("nix/store").join(&entry).join("bin/demo").exists());
    assert_eq!(
        std::fs::read_link(custom_dir.join("bin/demo")).unwrap(),
        Path::new(&format!("/nix/store/{entry}/bin/demo"))
    );
    assert_eq!(
        std::fs::read_link(custom_dir.join("opt/demo")).unwrap(),
        Path::new(&format!("/nix/store/{entry}"))
    );
    assert_eq!(
        std::fs::read_link(custom_dir.join("nix/var/nix/profiles/default")).unwrap(),
        Path::new(&format!("/nix/store/{entry}"))
    );
    assert!(custom_dir.join("home/demo").is_dir());
    assert!(!custom_dir.join("home/app").exists());
    assert_eq!(
        std::fs::metadata(custom_dir.join("var/tmp")).unwrap().mode() & 0o7777,
        0o1777
    );
    assert!(custom_dir.join("etc/passwd").is_file());
    assert!(!args_log.exists(), "nix-store should not run with explicit DEST");
}

#[test]
fn export_cli_creates_independent_rw_copies_and_preserves_cas() {
    let td = std::env::var_os("CARGO_TARGET_DIR")
        .map(std::path::PathBuf::from)
        .filter(|p| !p.starts_with("/build") && p.is_dir())
        .and_then(|p| tempfile::tempdir_in(p).ok())
        .unwrap_or_else(|| tempfile::tempdir().unwrap());

    let root = td.path();
    let src = root.join("src-bundle");
    let cas = root.join("cas");
    let exported = root.join("exported");
    let checked_out = root.join("checked-out");

    let inline_data = b"small inline file\n";
    let blob_data = vec![0x5au8; 8192];
    let script_data = format!("#!/bin/sh\n# {}\necho exported\n", "z".repeat(120)).into_bytes();

    write_file_mode(&src.join("etc/inline.conf"), inline_data, 0o444);
    write_file_mode(&src.join("share/blob1.bin"), &blob_data, 0o444);
    write_file_mode(&src.join("share/blob2.bin"), &blob_data, 0o444);
    write_file_mode(&src.join("bin/run"), &script_data, 0o555);
    std::os::unix::fs::symlink("../bin/run", src.join("etc/run-link")).unwrap();

    let imp = Command::new(env!("CARGO_BIN_EXE_cfs"))
        .env("CFS_CAS", &cas)
        .args(["import", src.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        imp.status.success(),
        "cfs import failed: {}",
        String::from_utf8_lossy(&imp.stderr)
    );

    // `cfs import` skips kernel fs-verity sealing; `export --require-verity` rejects unsealed objects.
    let unsealed_digest =
        composefs::fsverity::compute_verity::<nix_composefs::Sha256HashValue>(&blob_data);
    let unsealed_obj = cas
        .join("objects")
        .join(unsealed_digest.to_object_pathname());
    if let Ok(Some(measured)) =
        fs_verity::measure_verity_opt::<nix_composefs::Sha256HashValue>(
            std::fs::File::open(&unsealed_obj).unwrap(),
        )
    {
        assert_eq!(measured, unsealed_digest);
        std::fs::remove_file(&unsealed_obj).unwrap();
        std::fs::write(&unsealed_obj, &blob_data).unwrap();
        std::fs::set_permissions(&unsealed_obj, std::fs::Permissions::from_mode(0o444)).unwrap();
    }

    // Backing CAS object lacks kernel verity; library `require_verity: true` must fail.
    let req_fail = export(&ExportOptions {
        cas: cas.clone(),
        image: "src-bundle".into(),
        dest: root.join("should-fail"),
        subpath: None,
        require_verity: true,
        skip_verity: false,
    });
    assert!(
        req_fail.is_err(),
        "export with require_verity=true must fail when object lacks kernel fs-verity"
    );

    // Full export produces independent R/W copies (`st_nlink == 1`, `0644`/`0755`, no verity).
    let out = Command::new(env!("CARGO_BIN_EXE_cfs"))
        .env("CFS_CAS", &cas)
        .args([
            "export",
            "src-bundle",
            exported.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "cfs export failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("export:"), "stdout: {stdout}");
    assert!(stdout.contains("copied=3"), "stdout: {stdout}");
    assert!(stdout.contains("inline=1"), "stdout: {stdout}");
    assert!(stdout.contains("symlinks=1"), "stdout: {stdout}");

    assert_eq!(std::fs::read(exported.join("etc/inline.conf")).unwrap(), inline_data);
    assert_eq!(std::fs::read(exported.join("share/blob1.bin")).unwrap(), blob_data);
    assert_eq!(std::fs::read(exported.join("share/blob2.bin")).unwrap(), blob_data);
    assert_eq!(std::fs::read(exported.join("bin/run")).unwrap(), script_data);
    assert_eq!(
        std::fs::read_link(exported.join("etc/run-link")).unwrap(),
        Path::new("../bin/run")
    );

    for (rel, expected_mode) in [
        ("etc/inline.conf", 0o644),
        ("share/blob1.bin", 0o644),
        ("share/blob2.bin", 0o644),
        ("bin/run", 0o755),
    ] {
        let p = exported.join(rel);
        let st = std::fs::metadata(&p).unwrap();
        assert_eq!(st.mode() & 0o777, expected_mode, "{rel}");
        assert_eq!(st.nlink(), 1, "{rel} should not be hardlinked");
        assert!(
            fs_verity::measure_verity_opt::<nix_composefs::Sha256HashValue>(
                std::fs::File::open(&p).unwrap()
            )
            .unwrap()
            .is_none(),
            "exported file {rel} must not have kernel fs-verity enabled"
        );
    }

    let blob_digest = composefs::fsverity::compute_verity::<nix_composefs::Sha256HashValue>(&blob_data);
    let cas_obj = cas.join("objects").join(blob_digest.to_object_pathname());
    let cas_st = std::fs::metadata(&cas_obj).unwrap();
    assert_ne!(
        (cas_st.dev(), cas_st.ino()),
        (
            std::fs::metadata(exported.join("share/blob1.bin")).unwrap().dev(),
            std::fs::metadata(exported.join("share/blob1.bin")).unwrap().ino(),
        )
    );
    assert_ne!(
        std::fs::metadata(exported.join("share/blob1.bin")).unwrap().ino(),
        std::fs::metadata(exported.join("share/blob2.bin")).unwrap().ino(),
        "duplicate exported files must remain independent inodes"
    );

    // Mutate exported files in-place without chmod; CAS objects and `checkout` must stay intact.
    std::fs::write(exported.join("share/blob1.bin"), vec![0x11u8; 8192]).unwrap();
    std::fs::write(exported.join("etc/inline.conf"), b"edited").unwrap();
    assert_eq!(std::fs::read(&cas_obj).unwrap(), blob_data);

    // Subpath exports (directory and single leaf file).
    let sub_dir = root.join("sub-share");
    let sub_dir_out = Command::new(env!("CARGO_BIN_EXE_cfs"))
        .env("CFS_CAS", &cas)
        .args([
            "export",
            "--subpath",
            "share",
            "src-bundle",
            sub_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(sub_dir_out.status.success());
    assert_eq!(std::fs::read(sub_dir.join("blob1.bin")).unwrap(), blob_data);
    assert_eq!(std::fs::metadata(sub_dir.join("blob1.bin")).unwrap().mode() & 0o777, 0o644);

    let sub_file = root.join("single-run");
    let sub_file_out = Command::new(env!("CARGO_BIN_EXE_cfs"))
        .env("CFS_CAS", &cas)
        .args([
            "export",
            "--subpath",
            "bin/run",
            "src-bundle",
            sub_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(sub_file_out.status.success());
    assert_eq!(std::fs::read(&sub_file).unwrap(), script_data);
    assert_eq!(std::fs::metadata(&sub_file).unwrap().mode() & 0o777, 0o755);

    // Run `checkout` (enabling kernel fs-verity if supported), then verify `--require-verity` export.
    let ck = checkout(&CheckoutOptions {
        cas: cas.clone(),
        image: "src-bundle".into(),
        dest: checked_out.clone(),
        subpath: None,
        require_verity: false,
        skip_verity: false,
        register_nix_db: false,
        force: false,
        print_nix_db: false,
        nix_store_prefix: "/nix/store".into(),
    })
    .unwrap();
    assert_eq!(std::fs::metadata(checked_out.join("share/blob1.bin")).unwrap().mode() & 0o777, 0o444);
    assert_eq!(std::fs::metadata(checked_out.join("bin/run")).unwrap().nlink(), 2);

    if ck.verity_enabled > 0 {
        let verified_rw = root.join("verified-rw");
        export(&ExportOptions {
            cas: cas.clone(),
            image: "src-bundle".into(),
            dest: verified_rw.clone(),
            subpath: None,
            require_verity: true,
            skip_verity: false,
        })
        .expect("export with require_verity=true after checkout failed");
        // Even with FICLONE on verity-enabled btrfs CAS objects, exported copies remain R/W and non-verity.
        let p = verified_rw.join("share/blob1.bin");
        assert_eq!(std::fs::metadata(&p).unwrap().mode() & 0o777, 0o644);
        assert_eq!(std::fs::metadata(&p).unwrap().nlink(), 1);
        assert!(
            fs_verity::measure_verity_opt::<nix_composefs::Sha256HashValue>(
                std::fs::File::open(&p).unwrap()
            )
            .unwrap()
            .is_none(),
            "FICLONE from verity CAS object must not mark exported R/W copy with fs-verity"
        );
        std::fs::write(&p, b"rewritten after verity ficlone").unwrap();
    }

    // Cross-FS export (streaming copy fallback + fd rewind after userspace verity verification).
    let shm = Path::new("/dev/shm");
    if shm.is_dir() && std::fs::metadata(shm).unwrap().dev() != std::fs::metadata(root).unwrap().dev()
    {
        if let Ok(shm_td) = tempfile::tempdir_in(shm) {
            let cross_dest = shm_td.path().join("cross-export");
            let cross = Command::new(env!("CARGO_BIN_EXE_cfs"))
                .env("CFS_CAS", &cas)
                .args([
                    "export",
                    "src-bundle",
                    cross_dest.to_str().unwrap(),
                ])
                .output()
                .unwrap();
            assert!(
                cross.status.success(),
                "cross-FS export failed: {}",
                String::from_utf8_lossy(&cross.stderr)
            );
            let cross_stdout = String::from_utf8_lossy(&cross.stdout);
            assert!(cross_stdout.contains("reflinked=0"), "stdout: {cross_stdout}");
            assert_eq!(std::fs::read(cross_dest.join("share/blob1.bin")).unwrap(), blob_data);
            assert_eq!(std::fs::read(cross_dest.join("share/blob2.bin")).unwrap(), blob_data);
            assert_eq!(std::fs::read(cross_dest.join("bin/run")).unwrap(), script_data);
            assert_eq!(std::fs::metadata(cross_dest.join("bin/run")).unwrap().mode() & 0o777, 0o755);
        }
    }
}

#[test]
fn regular_user_skip_verity_hashes_without_kernel_verity() {
    let td = std::env::var_os("CARGO_TARGET_DIR")
        .map(std::path::PathBuf::from)
        .filter(|p| !p.starts_with("/build") && p.is_dir())
        .and_then(|p| tempfile::tempdir_in(p).ok())
        .unwrap_or_else(|| tempfile::tempdir().unwrap());

    let root = td.path();
    let src = root.join("src");
    let cas = root.join("cas");
    let ck_dest = root.join("checked-out");
    let exp_dest = root.join("exported");

    let blob = vec![0x5au8; 8192];
    write_file_mode(&src.join("bin/a"), &blob, 0o755);
    write_file_mode(&src.join("bin/b"), &blob, 0o755);
    write_file_mode(&src.join("etc/inline.txt"), b"ok\n", 0o644);

    let build_rep = build_source_dir(
        &src,
        &BuildOptions {
            store: "/nix/store".into(),
            cas: cas.clone(),
            image: "user-tree.cfs".into(),
            threads: 1,
            mode: BuildMode::Copy,
            native_redirects: false,
            verify_existing: false,
            skip_verity: true,
            normalize: false,
            mtime: None,
        },
    )
    .unwrap();
    assert_eq!(build_rep.verity_enabled, 0);
    assert_eq!(build_rep.unique_objects, 1);

    let mut obj_count = 0usize;
    let mut payload_obj = None;
    for shard in std::fs::read_dir(cas.join("objects")).unwrap() {
        let shard = shard.unwrap().path();
        if !shard.is_dir() {
            continue;
        }
        for entry in std::fs::read_dir(shard).unwrap() {
            let p = entry.unwrap().path();
            obj_count += 1;
            let mode = std::fs::metadata(&p).unwrap().mode() & 0o777;
            assert_eq!(mode, 0o444, "object {:?} should be 0444", p);
            assert!(
                fs_verity::measure_verity_opt::<nix_composefs::Sha256HashValue>(
                    std::fs::File::open(&p).unwrap()
                )
                .unwrap()
                .is_none(),
                "skip_verity must not enable kernel fs-verity on {:?}",
                p
            );
            if std::fs::read(&p).unwrap() == blob {
                payload_obj = Some(p);
            }
        }
    }
    assert_eq!(obj_count, 2); // 1 deduplicated payload + 1 EROFS image
    let payload_obj = payload_obj.expect("payload object present");

    let ck = checkout(&CheckoutOptions {
        cas: cas.clone(),
        image: "user-tree.cfs".into(),
        dest: ck_dest.clone(),
        subpath: None,
        require_verity: false,
        skip_verity: true,
        register_nix_db: false,
        force: false,
        print_nix_db: false,
        nix_store_prefix: "/nix/store".into(),
    })
    .unwrap();
    assert_eq!(ck.verity_enabled, 0);
    assert_eq!(ck.hardlinked_files, 2);
    assert_eq!(ck.inlined_files, 1);
    assert_eq!(std::fs::read(ck_dest.join("bin/a")).unwrap(), blob);
    assert_eq!(std::fs::read(ck_dest.join("etc/inline.txt")).unwrap(), b"ok\n");

    let exp = export(&ExportOptions {
        cas: cas.clone(),
        image: "user-tree.cfs".into(),
        dest: exp_dest.clone(),
        subpath: None,
        require_verity: false,
        skip_verity: true,
    })
    .unwrap();
    assert_eq!(exp.verity_enabled, 0);
    assert_eq!(exp.copied_files, 2);
    assert_eq!(std::fs::read(exp_dest.join("bin/b")).unwrap(), blob);

    // With skip_verity=true, same-size mutation in an existing CAS object is not re-hashed.
    let mut bad = blob.clone();
    bad[0] ^= 0xff;
    std::fs::set_permissions(&payload_obj, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::write(&payload_obj, &bad).unwrap();
    std::fs::set_permissions(&payload_obj, std::fs::Permissions::from_mode(0o444)).unwrap();

    let ck_skip = checkout(&CheckoutOptions {
        cas: cas.clone(),
        image: "user-tree.cfs".into(),
        dest: root.join("ck-skip-hash"),
        subpath: None,
        require_verity: false,
        skip_verity: true,
        register_nix_db: false,
        force: false,
        print_nix_db: false,
        nix_store_prefix: "/nix/store".into(),
    })
    .unwrap();
    assert_eq!(ck_skip.verity_enabled, 0);
    assert_eq!(std::fs::read(root.join("ck-skip-hash/bin/a")).unwrap(), bad);

    let exp_skip = export(&ExportOptions {
        cas: cas.clone(),
        image: "user-tree.cfs".into(),
        dest: root.join("exp-skip-hash"),
        subpath: None,
        require_verity: false,
        skip_verity: true,
    })
    .unwrap();
    assert_eq!(exp_skip.verity_enabled, 0);
    assert_eq!(std::fs::read(root.join("exp-skip-hash/bin/b")).unwrap(), bad);

    // With skip_verity=false, checkout and export still catch the digest mismatch.
    let ck_err = checkout(&CheckoutOptions {
        cas: cas.clone(),
        image: "user-tree.cfs".into(),
        dest: root.join("ck-corrupt"),
        subpath: None,
        require_verity: false,
        skip_verity: false,
        register_nix_db: false,
        force: false,
        print_nix_db: false,
        nix_store_prefix: "/nix/store".into(),
    })
    .unwrap_err();
    let ck_msg = format!("{ck_err:#}");
    assert!(
        ck_msg.contains("digest mismatch") || ck_msg.contains("fs-verity mismatch"),
        "expected mismatch on verified checkout, got: {ck_msg}"
    );

    let exp_err = export(&ExportOptions {
        cas,
        image: "user-tree.cfs".into(),
        dest: root.join("exp-corrupt"),
        subpath: None,
        require_verity: false,
        skip_verity: false,
    })
    .unwrap_err();
    let exp_msg = format!("{exp_err:#}");
    assert!(
        exp_msg.contains("digest mismatch") || exp_msg.contains("fs-verity mismatch"),
        "expected mismatch on verified export, got: {exp_msg}"
    );
}

#[test]
fn nix_cfs_checkout_creates_updates_and_protects_opt_link() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let src_store = root.join("src-store");
    let cas = root.join("cas");
    let cli_root = root.join("cli-nix-root");
    let cli_store = cli_root.join("nix/store");
    let opt_link = cli_root.join("opt/mytool");
    let nix_cfg = format!("store = local?root={}", cli_root.display());

    let dep = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-dep";
    let app_v1 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-mytool-v1";
    let app_v2 = "cccccccccccccccccccccccccccccccc-mytool-v2";
    write_file_mode(
        &src_store.join(dep).join("bin/tool"),
        format!("#!/bin/sh\necho {}\n", "d".repeat(120)).as_bytes(),
        0o755,
    );
    write_file_mode(
        &src_store.join(app_v1).join("bin/mytool"),
        format!("#!/bin/sh\nexec /nix/store/{dep}/bin/tool v1 {}\n", "x".repeat(80)).as_bytes(),
        0o755,
    );
    write_file_mode(
        &src_store.join(app_v2).join("bin/mytool"),
        format!("#!/bin/sh\nexec /nix/store/{dep}/bin/tool v2 {}\n", "y".repeat(80)).as_bytes(),
        0o755,
    );

    let dep_sp = StorePath::parse(dep).unwrap();
    let app_v1_sp = StorePath::parse(app_v1).unwrap();
    let app_v2_sp = StorePath::parse(app_v2).unwrap();

    build_closure(
        &[dep_sp.clone(), app_v1_sp.clone()],
        Some(&app_v1_sp),
        &BuildOptions {
            store: src_store.clone(),
            cas: cas.clone(),
            image: "mytool.cfs".into(),
            threads: 1,
            mode: BuildMode::Copy,
            native_redirects: false,
            verify_existing: false,
            ..Default::default()
        },
    )
    .unwrap();

    let v1_out = Command::new(env!("CARGO_BIN_EXE_nix-cfs"))
        .env("CFS_CAS", &cas)
        .env("NIX_CONFIG", &nix_cfg)
        .args(["checkout", "mytool", "--no-import"])
        .output()
        .unwrap();
    assert!(
        v1_out.status.success(),
        "v1 nix-cfs checkout failed: {}",
        String::from_utf8_lossy(&v1_out.stderr)
    );
    assert!(cli_store.join(app_v1).join("bin/mytool").exists());
    assert!(cli_store.join(dep).join("bin/tool").exists());
    assert_eq!(
        std::fs::read_link(&opt_link).unwrap(),
        Path::new(&format!("/nix/store/{app_v1}"))
    );
    let v1_stdout = String::from_utf8_lossy(&v1_out.stdout);
    assert!(
        v1_stdout.contains("link=") && v1_stdout.contains(&opt_link.to_string_lossy().to_string()),
        "expected opt link in stdout, got: {v1_stdout}"
    );

    build_closure(
        &[dep_sp, app_v2_sp.clone()],
        Some(&app_v2_sp),
        &BuildOptions {
            store: src_store,
            cas: cas.clone(),
            image: "mytool.cfs".into(),
            threads: 1,
            mode: BuildMode::Copy,
            native_redirects: false,
            verify_existing: false,
            ..Default::default()
        },
    )
    .unwrap();

    let v2_out = Command::new(env!("CARGO_BIN_EXE_nix-cfs"))
        .env("CFS_CAS", &cas)
        .env("NIX_CONFIG", &nix_cfg)
        .args(["checkout", "mytool", "--no-import"])
        .output()
        .unwrap();
    assert!(
        v2_out.status.success(),
        "v2 nix-cfs checkout failed: {}",
        String::from_utf8_lossy(&v2_out.stderr)
    );
    assert_eq!(
        std::fs::read_link(&opt_link).unwrap(),
        Path::new(&format!("/nix/store/{app_v2}"))
    );

    if Command::new("nix-store").arg("--version").output().is_ok() {
        let import_out = Command::new(env!("CARGO_BIN_EXE_nix-cfs"))
            .env("CFS_CAS", &cas)
            .env("NIX_CONFIG", &nix_cfg)
            .args(["checkout", "mytool"])
            .output()
            .unwrap();
        assert!(
            import_out.status.success(),
            "import nix-cfs checkout failed: {}",
            String::from_utf8_lossy(&import_out.stderr)
        );

        std::fs::remove_file(&opt_link).unwrap();
        let skip_out = Command::new(env!("CARGO_BIN_EXE_nix-cfs"))
            .env("CFS_CAS", &cas)
            .env("NIX_CONFIG", &nix_cfg)
            .args(["checkout", "mytool"])
            .output()
            .unwrap();
        assert!(
            skip_out.status.success(),
            "skipped-valid nix-cfs checkout failed: {}",
            String::from_utf8_lossy(&skip_out.stderr)
        );
        let skip_stdout = String::from_utf8_lossy(&skip_out.stdout);
        assert!(
            skip_stdout.contains("skipped_valid=2") && skip_stdout.contains("nix_db=0"),
            "unexpected stdout: {skip_stdout}"
        );
        assert_eq!(
            std::fs::read_link(&opt_link).unwrap(),
            Path::new(&format!("/nix/store/{app_v2}"))
        );
    }

    // Refuse to replace a real directory at `<opt_dir>/mytool`.
    std::fs::remove_file(&opt_link).unwrap();
    write_file_mode(&opt_link.join("keep.txt"), b"keep\n", 0o644);
    let conflict = Command::new(env!("CARGO_BIN_EXE_nix-cfs"))
        .env("CFS_CAS", &cas)
        .env("NIX_CONFIG", &nix_cfg)
        .args(["checkout", "mytool", "--no-import"])
        .output()
        .unwrap();
    assert!(!conflict.status.success(), "expected refusal on non-symlink");
    let conflict_stderr = String::from_utf8_lossy(&conflict.stderr);
    assert!(
        conflict_stderr.contains("non-symlink"),
        "expected non-symlink error, got: {conflict_stderr}"
    );
    assert_eq!(std::fs::read(opt_link.join("keep.txt")).unwrap(), b"keep\n");
}
