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
    let image = "system.composefs";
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
        },
    )
    .unwrap();

    assert_eq!(report.entries, 2);
    assert!(
        !cas.join("meta.json").exists(),
        "meta.json is strictly optional and not emitted by default"
    );
    assert!(cas.join("images/refs/system.composefs").is_symlink());
    assert!(cas.join("images/refs/system.composefs").exists());
    assert!(
        std::fs::read_dir(cas.join("objects"))
            .unwrap()
            .next()
            .is_some(),
        "repository object store is populated"
    );

    // Compatible optional meta.json works identically.
    std::fs::write(
        cas.join("meta.json"),
        r#"{"version":1,"algorithm":"fsverity-sha256-12"}"#,
    )
    .unwrap();
    let nested = build(
        &paths,
        &BuildOptions {
            store: store.clone(),
            cas: cas.clone(),
            image: "slots/101.composefs".into(),
            threads: 1,
            mode: BuildMode::Copy,
            native_redirects: false,
            verify_existing: false,
        },
    )
    .unwrap();
    assert_eq!(nested.entries, 2);
    assert!(cas.join("images/refs/slots/101.composefs").exists());

    // Incompatible meta.json algorithm is rejected.
    std::fs::write(
        cas.join("meta.json"),
        r#"{"version":1,"algorithm":"fsverity-sha512-12"}"#,
    )
    .unwrap();
    assert!(build(
        &paths,
        &BuildOptions {
            store,
            cas,
            image: "bad.composefs".into(),
            threads: 1,
            mode: BuildMode::Copy,
            native_redirects: false,
            verify_existing: false,
        },
    )
    .is_err());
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
    };
    let first = build_source_dir(&src, &base_opts).unwrap();
    assert_eq!(first.objects_added, 2);

    let obj_path = find_object_of_size(&cas, 12288);
    assert_eq!(
        std::fs::metadata(&obj_path).unwrap().permissions().mode() & 0o777,
        0o444
    );

    // Same-size corruption kept at mode 0444: trusted on default incremental build
    // (covering both verity check and cached statat fast path), caught when
    // --verify-existing is set (both library and CLI).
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

    let cli_out = Command::new(env!("CARGO_BIN_EXE_nix-cfs"))
        .args(["build", "--copy", "--verify-existing", "--no-sign", "--cas"])
        .arg(&cas)
        .args(["--image", "fast-cli.cfs", "--source"])
        .arg(&src)
        .output()
        .unwrap();
    assert!(!cli_out.status.success());
    let cli_stderr = String::from_utf8_lossy(&cli_out.stderr);
    assert!(
        cli_stderr.contains("digest mismatch"),
        "expected CLI --verify-existing digest mismatch, got: {cli_stderr}"
    );

    // Writable mode (0644) must trigger verification even with verify_existing=false.
    std::fs::set_permissions(&obj_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let writable_err = build_source_dir(&src, &base_opts).unwrap_err();
    assert!(
        format!("{writable_err:#}").contains("digest mismatch"),
        "writable object must be re-hashed even when verify_existing=false, got: {writable_err:#}"
    );

    // Wrong size at mode 0444 must be rejected even with verify_existing=false.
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
