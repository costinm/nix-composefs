//! Integration tests for `--in-place` CAS linking, deduplication, fs-verity,
//! metadata preservation, concurrency, and GC interaction.

use std::collections::HashSet;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use fs_verity::{measure_verity_opt, FsVerityHashValue, Sha256HashValue};
use nix_composefs::build::{build, build_source_dir, BuildMode, BuildOptions};
use nix_composefs::checkout::{checkout, CheckoutOptions};
use nix_composefs::gc::{gc, GcOptions};
use nix_composefs::store::StorePath;
use rustix::fs::{ioctl_ficlone, utimensat, AtFlags, Timespec, Timestamps, CWD};

fn make_tempdir() -> tempfile::TempDir {
    // Prefer `CARGO_TARGET_DIR` (btrfs on this host) when writable outside Nix's `/build`
    // sandbox so real kernel fs-verity is exercised; fall back to `tempfile::tempdir()`.
    std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .filter(|p| !p.starts_with("/build") && p.is_dir())
        .and_then(|p| tempfile::tempdir_in(p).ok())
        .unwrap_or_else(|| tempfile::tempdir().unwrap())
}

fn write_file_mode(path: &Path, content: &[u8], mode: u32) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn set_dir_mode_and_mtime(dir: &Path, mode: u32, mtime_sec: i64) {
    let ts = Timespec {
        tv_sec: mtime_sec,
        tv_nsec: 0,
    };
    utimensat(
        CWD,
        dir,
        &Timestamps {
            last_access: ts,
            last_modification: ts,
        },
        AtFlags::SYMLINK_NOFOLLOW,
    )
    .unwrap();
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn restore_writable_dirs(root: &Path) {
    if !root.exists() {
        return;
    }
    let _ = std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o755));
    if let Ok(entries) = std::fs::read_dir(root) {
        for entry in entries.flatten() {
            if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                restore_writable_dirs(&entry.path());
            }
        }
    }
}

fn cas_object_path_for(file: &Path, cas: &Path) -> PathBuf {
    let data = std::fs::read(file).unwrap();
    let digest: Sha256HashValue = composefs::fsverity::compute_verity(&data);
    cas.join("objects").join(digest.to_object_pathname())
}

fn image_object_id(cas: &Path, image_ref: &str) -> Sha256HashValue {
    let link = std::fs::read_link(cas.join("images/refs").join(image_ref)).unwrap();
    let hex = link.file_name().unwrap().to_str().unwrap();
    Sha256HashValue::from_hex(hex).unwrap()
}

#[test]
fn build_in_place_nix_closure_dedup_verity_and_gc() {
    let td = make_tempdir();
    let root = td.path();
    let store = root.join("store");
    let cas = root.join("cas");

    let pkg_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-pkg-a";
    let pkg_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-pkg-b";
    let pkg_c = "cccccccccccccccccccccccccccccccc-pkg-c";
    let single = "dddddddddddddddddddddddddddddddd-single";

    let content_a = vec![0x11u8; 4096];
    let content_b = vec![0x22u8; 4096];
    let content_c = vec![0x33u8; 4096];

    write_file_mode(&store.join(pkg_a).join("bin/tool"), &content_a, 0o555);
    std::os::unix::fs::symlink("tool", store.join(pkg_a).join("bin/tool-link")).unwrap();
    write_file_mode(&store.join(pkg_a).join("share/data"), &content_b, 0o444);
    set_dir_mode_and_mtime(&store.join(pkg_a).join("share/data"), 0o444, 10);
    write_file_mode(&store.join(pkg_a).join("etc/small"), b"small inline\n", 0o444);
    set_dir_mode_and_mtime(&store.join(pkg_a).join("share"), 0o555, 1);

    write_file_mode(&store.join(pkg_b).join("share/data-dup"), &content_b, 0o444);
    set_dir_mode_and_mtime(&store.join(pkg_b).join("share/data-dup"), 0o444, 20);
    write_file_mode(&store.join(pkg_b).join("bin/data-exec"), &content_b, 0o555);
    set_dir_mode_and_mtime(&store.join(pkg_b).join("share"), 0o555, 1);

    // pkg-c is NOT in the closure and must remain untouched.
    write_file_mode(&store.join(pkg_c).join("share/untouched"), &content_b, 0o444);

    // Top-level singleton regular file in the store.
    write_file_mode(&store.join(single), &content_c, 0o444);

    let completion = vec![
        StorePath::parse(pkg_a).unwrap(),
        StorePath::parse(pkg_b).unwrap(),
        StorePath::parse(single).unwrap(),
    ];

    let report = build(
        &completion,
        &BuildOptions {
            store: store.clone(),
            cas: cas.clone(),
            image: "closure.composefs".into(),
            threads: 1,
            mode: BuildMode::InPlace,
            native_redirects: false,
            verify_existing: false,
            ..Default::default()
        },
    )
    .unwrap();

    assert_eq!(report.entries, 3);
    assert_eq!(report.unique_objects, 3);
    assert_eq!(report.external_files, 5);
    assert_eq!(report.objects_added, 3);
    assert_eq!(report.in_place_linked, 3);
    assert_eq!(report.duplicates_deduped, 1);
    assert_eq!(report.bytes_deduped, 4096);
    assert_eq!(report.mode_mismatch_kept, 1);

    let obj_b = cas_object_path_for(&store.join(pkg_a).join("share/data"), &cas);
    let st_a = std::fs::metadata(store.join(pkg_a).join("share/data")).unwrap();
    let st_dup = std::fs::metadata(store.join(pkg_b).join("share/data-dup")).unwrap();
    let st_obj_b = std::fs::metadata(&obj_b).unwrap();
    assert_eq!((st_a.dev(), st_a.ino()), (st_obj_b.dev(), st_obj_b.ino()));
    assert_eq!((st_dup.dev(), st_dup.ino()), (st_obj_b.dev(), st_obj_b.ino()));
    assert_eq!(st_obj_b.nlink(), 3);
    assert_eq!(st_obj_b.mode() & 0o777, 0o444);

    // Mode mismatch file keeps its own inode and 0555 permissions without altering obj_b.
    let st_exec = std::fs::metadata(store.join(pkg_b).join("bin/data-exec")).unwrap();
    assert_ne!(st_exec.ino(), st_obj_b.ino());
    assert_eq!(st_exec.mode() & 0o777, 0o555);
    assert_eq!(st_exec.nlink(), 1);
    assert_eq!(
        std::fs::metadata(store.join(pkg_a).join("share/data"))
            .unwrap()
            .mode()
            & 0o777,
        0o444
    );

    // pkg-c outside closure is completely untouched.
    let st_untouched = std::fs::metadata(store.join(pkg_c).join("share/untouched")).unwrap();
    assert_ne!(st_untouched.ino(), st_obj_b.ino());
    assert_eq!(st_untouched.nlink(), 1);
    assert!(
        measure_verity_opt::<Sha256HashValue>(
            std::fs::File::open(store.join(pkg_c).join("share/untouched")).unwrap()
        )
        .unwrap()
        .is_none()
    );

    // 0555 directory mode and mtime=1 preserved on both share dirs.
    for pkg in [pkg_a, pkg_b] {
        let dir_st = std::fs::metadata(store.join(pkg).join("share")).unwrap();
        assert_eq!(dir_st.mode() & 0o777, 0o555);
        assert_eq!(dir_st.mtime(), 1);
    }

    let verity_supported = measure_verity_opt::<Sha256HashValue>(
        std::fs::File::open(store.join(pkg_a).join("bin/tool")).unwrap(),
    )
    .unwrap()
    .is_some();
    println!(
        "in_place test verity_supported={} verity_enabled={}",
        verity_supported, report.verity_enabled
    );
    if verity_supported {
        assert!(report.verity_enabled >= 3);
        for p in [
            store.join(pkg_a).join("bin/tool"),
            store.join(pkg_a).join("share/data"),
            store.join(pkg_b).join("share/data-dup"),
            store.join(pkg_b).join("bin/data-exec"),
            store.join(single),
        ] {
            assert!(
                measure_verity_opt::<Sha256HashValue>(std::fs::File::open(&p).unwrap())
                    .unwrap()
                    .is_some(),
                "expected fs-verity enabled on {:?}",
                p
            );
        }
    }

    let img_ref = cas.join("images/refs/closure.composefs");
    let first_img_id = image_object_id(&cas, "closure.composefs");
    if Command::new("fsck.erofs").arg("--version").output().is_ok() {
        let fsck = Command::new("fsck.erofs").arg(&img_ref).output().unwrap();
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
            missing.status.success() && missing.stdout.is_empty(),
            "composefs-info missing-objects failed: stdout={} stderr={}",
            String::from_utf8_lossy(&missing.stdout),
            String::from_utf8_lossy(&missing.stderr)
        );
    }

    // Incremental second run: zero new objects, zero deduplications.
    let second = build(
        &completion,
        &BuildOptions {
            store: store.clone(),
            cas: cas.clone(),
            image: "closure.composefs".into(),
            threads: 4,
            mode: BuildMode::InPlace,
            native_redirects: false,
            verify_existing: false,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(second.objects_added, 0);
    assert_eq!(second.in_place_linked, 0);
    assert_eq!(second.duplicates_deduped, 0);
    if verity_supported {
        assert!(second.verity_already_enabled >= 3);
    }

    // Unanchor EROFS image: GC keeps all 3 hardlinked objects via st_nlink > 1 and
    // removes both the first image (whose mtime differed before dedup) and the second image.
    let img_id = image_object_id(&cas, "closure.composefs");
    assert_ne!(first_img_id, img_id);
    std::fs::remove_file(&img_ref).unwrap();
    let gc1 = gc(&GcOptions {
        cas: cas.clone(),
        dry_run: false,
    })
    .unwrap();
    assert_eq!(gc1.objects_hardlinked_kept, 3);
    assert_eq!(gc1.objects_removed, 2);
    assert!(!cas.join("objects").join(first_img_id.to_object_pathname()).exists());
    assert!(!cas.join("objects").join(img_id.to_object_pathname()).exists());
    assert!(obj_b.exists());

    // Unlink pkg-a/share/data: pkg-b/share/data-dup still keeps obj_b alive (nlink == 2).
    std::fs::set_permissions(store.join(pkg_a).join("share"), std::fs::Permissions::from_mode(0o755))
        .unwrap();
    std::fs::remove_file(store.join(pkg_a).join("share/data")).unwrap();
    let gc2 = gc(&GcOptions {
        cas: cas.clone(),
        dry_run: false,
    })
    .unwrap();
    assert_eq!(gc2.objects_hardlinked_kept, 3);
    assert_eq!(gc2.objects_removed, 0);
    assert!(obj_b.exists());

    // Unlink pkg-b/share/data-dup: now obj_b drops to nlink == 1 and GC collects it.
    std::fs::set_permissions(store.join(pkg_b).join("share"), std::fs::Permissions::from_mode(0o755))
        .unwrap();
    std::fs::remove_file(store.join(pkg_b).join("share/data-dup")).unwrap();
    let gc3 = gc(&GcOptions {
        cas: cas.clone(),
        dry_run: false,
    })
    .unwrap();
    assert_eq!(gc3.objects_hardlinked_kept, 2);
    assert_eq!(gc3.objects_removed, 1);
    assert!(!obj_b.exists());

    restore_writable_dirs(root);
}

#[test]
fn build_in_place_parallel_dedup_no_races() {
    let td = make_tempdir();
    let root = td.path();
    let store = root.join("store");
    let cas = root.join("cas");

    let mut completion = Vec::new();
    let pkg_names: Vec<String> = (0..8)
        .map(|i| format!("{:032}-pkg-{i}", i + 1))
        .collect();

    for (i, pkg) in pkg_names.iter().enumerate() {
        let share = store.join(pkg).join("share");
        for (slot, byte) in [0xA1u8, 0xA2, 0xA3, 0xA4].iter().enumerate() {
            write_file_mode(&share.join(format!("shared-{slot}.bin")), &[*byte; 4096], 0o444);
        }
        write_file_mode(
            &share.join("unique.bin"),
            &vec![(0xB0 + i) as u8; 4096],
            0o444,
        );
        set_dir_mode_and_mtime(&share, 0o555, 1);
        completion.push(StorePath::parse(pkg).unwrap());
    }

    let report = build(
        &completion,
        &BuildOptions {
            store: store.clone(),
            cas: cas.clone(),
            image: "parallel.composefs".into(),
            threads: 4,
            mode: BuildMode::InPlace,
            native_redirects: false,
            verify_existing: false,
            ..Default::default()
        },
    )
    .unwrap();

    assert_eq!(report.unique_objects, 12);
    assert_eq!(report.objects_added, 12);
    assert_eq!(report.in_place_linked, 12);
    assert_eq!(report.duplicates_deduped, 28);

    for slot in 0..4 {
        let mut inos = HashSet::new();
        for pkg in &pkg_names {
            let p = store.join(pkg).join(format!("share/shared-{slot}.bin"));
            let st = std::fs::metadata(&p).unwrap();
            assert_eq!(st.nlink(), 9);
            assert_eq!(st.mode() & 0o777, 0o444);
            inos.insert((st.dev(), st.ino()));
        }
        assert_eq!(inos.len(), 1, "shared-{slot} must collapse to a single inode");
    }

    for pkg in &pkg_names {
        let dir_st = std::fs::metadata(store.join(pkg).join("share")).unwrap();
        assert_eq!(dir_st.mode() & 0o777, 0o555);
        assert_eq!(dir_st.mtime(), 1);
    }

    restore_writable_dirs(root);
}

#[test]
fn commit_cli_in_place_preexisting_hardlinks_and_cross_fs_rejection() {
    let td = make_tempdir();
    let root = td.path();
    let cas = root.join("cas");
    let seed = root.join("seed");
    let src = root.join("tree");

    let shared_bytes = vec![0x55u8; 4096];
    let script_bytes = format!("#!/bin/sh\n# {}\necho ok\n", "x".repeat(120)).into_bytes();

    write_file_mode(&seed.join("base.bin"), &shared_bytes, 0o644);
    build_source_dir(
        &seed,
        &BuildOptions {
            store: "/nix/store".into(),
            cas: cas.clone(),
            image: "seed.composefs".into(),
            threads: 1,
            mode: BuildMode::Copy,
            native_redirects: false,
            verify_existing: false,
            ..Default::default()
        },
    )
    .unwrap();
    let cas_obj = cas_object_path_for(&seed.join("base.bin"), &cas);
    let cas_ino = std::fs::metadata(&cas_obj).unwrap().ino();

    write_file_mode(&src.join("a/link1.bin"), &shared_bytes, 0o644);
    std::fs::hard_link(src.join("a/link1.bin"), src.join("a/link2.bin")).unwrap();
    write_file_mode(&src.join("b/script.sh"), &script_bytes, 0o755);
    write_file_mode(&src.join("b/inline.txt"), b"hi\n", 0o644);

    let out = Command::new(env!("CARGO_BIN_EXE_cfs"))
        .env("CFS_CAS", &cas)
        .args(["commit", src.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "cfs commit failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("objects:"), "stdout: {stdout}");
    assert!(stdout.contains("in-place:"), "stdout: {stdout}");
    assert!(stdout.contains("elapsed="), "stdout: {stdout}");
    assert!(cas.join("images/refs/tree.cfs").exists());

    let st1 = std::fs::metadata(src.join("a/link1.bin")).unwrap();
    let st2 = std::fs::metadata(src.join("a/link2.bin")).unwrap();
    assert_eq!(st1.ino(), cas_ino);
    assert_eq!(st2.ino(), cas_ino);
    assert_eq!(st1.nlink(), 3);
    assert_eq!(st1.mode() & 0o777, 0o444);

    let script_st = std::fs::metadata(src.join("b/script.sh")).unwrap();
    assert_eq!(script_st.mode() & 0o777, 0o555);
    assert_eq!(script_st.nlink(), 2);

    let shm = Path::new("/dev/shm");
    if shm.is_dir()
        && std::fs::metadata(shm).unwrap().dev() != std::fs::metadata(root).unwrap().dev()
    {
        if let Ok(shm_td) = tempfile::tempdir_in(shm) {
            let shm_cas = shm_td.path().join("cas");
            let cross = Command::new(env!("CARGO_BIN_EXE_cfs"))
                .env("CFS_CAS", &shm_cas)
                .args(["commit", src.to_str().unwrap()])
                .output()
                .unwrap();
            assert!(!cross.status.success());
            let stderr = String::from_utf8_lossy(&cross.stderr);
            assert!(
                stderr.contains("same filesystem"),
                "expected 'same filesystem' error, got: {stderr}"
            );
        }
    }

    restore_writable_dirs(root);
}

#[test]
fn import_cli_leaves_source_rw_and_rejects_in_place() {
    let td = make_tempdir();
    let root = td.path();
    let cas = root.join("cas");
    let src = root.join("rw-src");

    let payload = vec![0x66u8; 4096];
    let script = format!("#!/bin/sh\n# {}\necho ok\n", "y".repeat(120)).into_bytes();
    write_file_mode(&src.join("a/data.bin"), &payload, 0o644);
    write_file_mode(&src.join("b/run.sh"), &script, 0o755);
    write_file_mode(&src.join("b/inline.txt"), b"rw\n", 0o644);

    let rejected = Command::new(env!("CARGO_BIN_EXE_cfs"))
        .env("CFS_CAS", &cas)
        .args(["import", "--in-place", src.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!rejected.status.success(), "`import --in-place` must be rejected");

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
    assert!(cas.join("images/refs/rw-src.cfs").exists());

    let cas_obj = cas_object_path_for(&src.join("a/data.bin"), &cas);
    let src_st = std::fs::metadata(src.join("a/data.bin")).unwrap();
    let cas_st = std::fs::metadata(&cas_obj).unwrap();
    assert_eq!(src_st.nlink(), 1);
    assert_ne!(src_st.ino(), cas_st.ino());
    assert_eq!(src_st.mode() & 0o777, 0o644);
    assert_eq!(
        std::fs::metadata(src.join("b/run.sh")).unwrap().mode() & 0o777,
        0o755
    );
    assert_eq!(cas_st.mode() & 0o777, 0o444);

    // Source remains writable; modifying it must not mutate the CAS object.
    std::fs::write(src.join("a/data.bin"), vec![0x99u8; 4096]).unwrap();
    assert_eq!(std::fs::read(&cas_obj).unwrap(), payload);
}

#[test]
fn normal_build_preserves_in_place_hardlinked_object_mode() {
    let td = make_tempdir();
    let root = td.path();
    let store = root.join("store");
    let cas = root.join("cas");

    let pkg1 = "11111111111111111111111111111111-pkg1";
    let pkg2 = "22222222222222222222222222222222-pkg2";
    let bytes = vec![0x99u8; 4096];

    write_file_mode(&store.join(pkg1).join("file"), &bytes, 0o444);
    build(
        &[StorePath::parse(pkg1).unwrap()],
        &BuildOptions {
            store: store.clone(),
            cas: cas.clone(),
            image: "one.composefs".into(),
            threads: 1,
            mode: BuildMode::InPlace,
            native_redirects: false,
            verify_existing: false,
            ..Default::default()
        },
    )
    .unwrap();

    write_file_mode(&store.join(pkg2).join("file"), &bytes, 0o555);
    build(
        &[StorePath::parse(pkg2).unwrap()],
        &BuildOptions {
            store: store.clone(),
            cas,
            image: "two.composefs".into(),
            threads: 1,
            mode: BuildMode::Copy,
            native_redirects: false,
            verify_existing: false,
            ..Default::default()
        },
    )
    .unwrap();

    assert_eq!(
        std::fs::metadata(store.join(pkg1).join("file"))
            .unwrap()
            .mode()
            & 0o777,
        0o444
    );

    restore_writable_dirs(root);
}

#[test]
fn build_cli_target_symlink_resolves_closure_and_auto_in_place() {
    if Command::new("nix-store").arg("--version").output().is_err() {
        return;
    }

    let td = make_tempdir();
    let root = td.path();
    let src_store = root.join("src-store");
    let seed_cas = root.join("seed-cas");

    let dep = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-dep";
    let app = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-app";
    write_file_mode(
        &src_store.join(dep).join("bin/tool"),
        format!("#!/bin/sh\necho {}\n", "d".repeat(120)).as_bytes(),
        0o755,
    );
    write_file_mode(
        &src_store.join(app).join("bin/wrapper"),
        format!("#!/bin/sh\nexec /nix/store/{dep}/bin/tool {}\n", "w".repeat(120)).as_bytes(),
        0o755,
    );

    let completion = [
        StorePath::parse(app).unwrap(),
        StorePath::parse(dep).unwrap(),
    ];
    build(
        &completion,
        &BuildOptions {
            store: src_store,
            cas: seed_cas.clone(),
            image: "seed.cfs".into(),
            threads: 1,
            mode: BuildMode::Copy,
            native_redirects: false,
            verify_existing: false,
            ..Default::default()
        },
    )
    .unwrap();

    let cli_root = root.join("cli-nix-root");
    let cli_store = cli_root.join("nix/store");
    let nix_cfg = format!("store = local?root={}", cli_root.display());

    let ck = Command::new(env!("CARGO_BIN_EXE_nix-cfs"))
        .env("CFS_CAS", &seed_cas)
        .args(["checkout", "seed.cfs"])
        .env("NIX_CONFIG", &nix_cfg)
        .output()
        .unwrap();
    assert!(
        ck.status.success(),
        "nix-cfs checkout failed: {}",
        String::from_utf8_lossy(&ck.stderr)
    );
    std::fs::remove_dir_all(&seed_cas).unwrap();

    let symlink_target = root.join("my-app");
    std::os::unix::fs::symlink(cli_store.join(app), &symlink_target).unwrap();

    let auto_cas = root.join("auto-cas");
    let out = Command::new(env!("CARGO_BIN_EXE_nix-cfs"))
        .args([
            "build",
            "--store",
            cli_store.to_str().unwrap(),
            symlink_target.to_str().unwrap(),
        ])
        .env("CFS_CAS", &auto_cas)
        .env("NIX_CONFIG", &nix_cfg)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "nix-cfs build <symlink> failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("in-place:"), "expected auto in-place: {stdout}");
    assert!(auto_cas.join("images/refs/my-app.cfs").is_symlink());
    assert!(auto_cas.join("images/refs/my-app.cfs").exists());

    // Both `app` and its dependency `dep` (discovered via `nix-store -qR`) are hardlinked.
    assert_eq!(
        std::fs::metadata(cli_store.join(app).join("bin/wrapper"))
            .unwrap()
            .nlink(),
        2
    );
    assert_eq!(
        std::fs::metadata(cli_store.join(dep).join("bin/tool"))
            .unwrap()
            .nlink(),
        2
    );

    // Explicit `--copy` avoids linking to the store.
    let copy_cas = root.join("copy-cas");
    let copy_out = Command::new(env!("CARGO_BIN_EXE_nix-cfs"))
        .env("CFS_CAS", &copy_cas)
        .args([
            "build",
            "--copy",
            "--store",
            cli_store.to_str().unwrap(),
            symlink_target.to_str().unwrap(),
        ])
        .env("NIX_CONFIG", &nix_cfg)
        .output()
        .unwrap();
    assert!(
        copy_out.status.success(),
        "nix-cfs build --copy failed: {}",
        String::from_utf8_lossy(&copy_out.stderr)
    );
    let copy_stdout = String::from_utf8_lossy(&copy_out.stdout);
    assert!(!copy_stdout.contains("in-place:"), "stdout: {copy_stdout}");
    assert!(copy_stdout.contains("mode:"), "stdout: {copy_stdout}");
    assert_eq!(
        std::fs::metadata(cli_store.join(app).join("bin/wrapper"))
            .unwrap()
            .nlink(),
        2,
        "store file nlink must not grow under --copy"
    );

    // Explicit `nix-cfs commit` also commits the closure in-place (linking into commit-cas too).
    let commit_cas = root.join("commit-cas");
    let commit_out = Command::new(env!("CARGO_BIN_EXE_nix-cfs"))
        .env("CFS_CAS", &commit_cas)
        .args([
            "commit",
            "--store",
            cli_store.to_str().unwrap(),
            symlink_target.to_str().unwrap(),
        ])
        .env("NIX_CONFIG", &nix_cfg)
        .output()
        .unwrap();
    assert!(
        commit_out.status.success(),
        "nix-cfs commit <symlink> failed: {}",
        String::from_utf8_lossy(&commit_out.stderr)
    );
    let commit_stdout = String::from_utf8_lossy(&commit_out.stdout);
    assert!(commit_stdout.contains("in-place:"), "stdout: {commit_stdout}");
    assert!(commit_cas.join("images/refs/my-app.cfs").exists());
    assert_eq!(
        std::fs::metadata(cli_store.join(app).join("bin/wrapper"))
            .unwrap()
            .nlink(),
        3,
        "store file should now hardlink into both auto-cas and commit-cas"
    );

    restore_writable_dirs(root);
}

#[test]
fn build_cli_target_directory_packs_tree_without_mutating_source() {
    let td = make_tempdir();
    let root = td.path();
    let cas = root.join("cas");
    let raw = root.join("raw-tree");

    write_file_mode(&raw.join("bin/run"), &[0x42u8; 4096], 0o644);
    write_file_mode(&raw.join("etc/inline.txt"), b"ok\n", 0o644);
    let link = root.join("my-bundle");
    std::os::unix::fs::symlink(&raw, &link).unwrap();

    let bad_nix = Command::new(env!("CARGO_BIN_EXE_nix-cfs"))
        .env("CFS_CAS", &cas)
        .args(["build", link.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        !bad_nix.status.success(),
        "nix-cfs build must reject non-Nix directories"
    );
    assert!(
        String::from_utf8_lossy(&bad_nix.stderr).contains("cfs import"),
        "stderr: {}",
        String::from_utf8_lossy(&bad_nix.stderr)
    );

    let out = Command::new(env!("CARGO_BIN_EXE_cfs"))
        .env("CFS_CAS", &cas)
        .args(["import", link.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "cfs import <dir-symlink> failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("in-place:"), "stdout: {stdout}");
    assert!(cas.join("images/refs/my-bundle.cfs").exists());

    let st = std::fs::metadata(raw.join("bin/run")).unwrap();
    assert_eq!(st.mode() & 0o777, 0o644);
    assert_eq!(st.nlink(), 1);

    restore_writable_dirs(root);
}

#[test]
fn reflink_copy_preserves_source_and_avoids_copy_on_btrfs() {
    let td = make_tempdir();
    let root = td.path();
    let src = root.join("src");
    let cas = root.join("cas");

    let payload = vec![0x7au8; 65536];
    let src_file = src.join("blob.bin");
    write_file_mode(&src_file, &payload, 0o644);

    // Probe whether this filesystem supports ioctl_ficlone.
    let probe_src = root.join("probe-src");
    let probe_dst = root.join("probe-dst");
    std::fs::write(&probe_src, &payload).unwrap();
    let probe_src_f = std::fs::File::open(&probe_src).unwrap();
    let probe_dst_f = std::fs::File::create(&probe_dst).unwrap();
    let supports_reflink = ioctl_ficlone(&probe_dst_f, &probe_src_f).is_ok();
    drop(probe_dst_f);
    drop(probe_src_f);
    let _ = std::fs::remove_file(&probe_src);
    let _ = std::fs::remove_file(&probe_dst);

    let report = build_source_dir(
        &src,
        &BuildOptions {
            store: "/nix/store".into(),
            cas: cas.clone(),
            image: "cow.composefs".into(),
            threads: 1,
            mode: BuildMode::Copy,
            native_redirects: false,
            verify_existing: false,
            ..Default::default()
        },
    )
    .unwrap();
    println!(
        "reflink test supports_reflink={} reflinked={}",
        supports_reflink, report.reflinked
    );
    assert!(!report.used_in_place);
    if supports_reflink {
        assert_eq!(report.reflinked, 1);
    }

    let src_st = std::fs::metadata(&src_file).unwrap();
    assert_eq!(src_st.nlink(), 1);
    assert_eq!(src_st.mode() & 0o777, 0o644);

    let cas_obj = cas_object_path_for(&src_file, &cas);
    let cas_st = std::fs::metadata(&cas_obj).unwrap();
    assert_eq!(cas_st.nlink(), 1);
    assert_eq!(cas_st.mode() & 0o777, 0o444);

    let src_st = std::fs::metadata(&src_file).unwrap();
    assert_eq!(src_st.nlink(), 1);
    assert_eq!(src_st.mode() & 0o777, 0o644);
    assert!(
        measure_verity_opt::<Sha256HashValue>(std::fs::File::open(&src_file).unwrap())
            .unwrap()
            .is_none(),
        "source file should remain plain writable without fs-verity in reflink/copy mode"
    );

    let src_bytes = std::fs::read(&src_file).unwrap();
    let probe_path = cas.join(".verity-probe");
    std::fs::write(&probe_path, &src_bytes).unwrap();
    let verity_supported = match fs_verity::enable_verity_with_retry::<Sha256HashValue>(
        std::fs::File::open(&probe_path).unwrap(),
    ) {
        Ok(()) => true,
        Err(ref e) if fs_verity::is_verity_unsupported_enable(e) => false,
        Err(e) => panic!("probing kernel fs-verity support on {:?}: {}", probe_path, e),
    };
    let _ = std::fs::remove_file(&probe_path);

    let measured =
        measure_verity_opt::<Sha256HashValue>(std::fs::File::open(&cas_obj).unwrap()).unwrap();
    if verity_supported {
        assert_eq!(
            measured,
            Some(composefs::fsverity::compute_verity(&src_bytes)),
            "copy/reflink mode should seal CAS object with kernel fs-verity when supported"
        );
    } else {
        assert!(measured.is_none());
    }

    // Overwriting the source file must not alter the reflinked CAS object.
    std::fs::write(&src_file, vec![0x11u8; 65536]).unwrap();
    assert_eq!(std::fs::read(&cas_obj).unwrap(), payload);

    // Checkout from cow.composefs restores original bytes.
    let dest = root.join("out");
    checkout(&CheckoutOptions {
        cas,
        image: "cow.composefs".into(),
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
    assert_eq!(std::fs::read(dest.join("blob.bin")).unwrap(), payload);

    restore_writable_dirs(root);
}
