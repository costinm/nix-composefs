use std::fs;
use std::process::Command;

use composefs_sync::sign::{sign_ref_in_cas, SignOptions};
use fs_verity::compute_verity_sha256 as compute_verity;
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;

fn cfs_sync_bin() -> &'static str {
    env!("CARGO_BIN_EXE_cfs-sync")
}

#[test]
fn mount_and_umount_cli_validation_and_restricted_mode() {
    let tmp = tempfile::tempdir().unwrap();
    let cas = tmp.path().join("cas");
    let images = cas.join("images");
    let refs = images.join("refs");
    fs::create_dir_all(cas.join("objects")).unwrap();
    fs::create_dir_all(&refs).unwrap();

    // Populate a signed ref `app.cfs` and an unsigned ref `unsigned.cfs` in temp CAS.
    let erofs = b"cli-test-erofs-image-bytes".to_vec();
    let digest = compute_verity(&erofs);
    let hex_digest = hex::encode(digest);
    fs::write(images.join(&hex_digest), &erofs).unwrap();
    std::os::unix::fs::symlink(format!("../{hex_digest}"), refs.join("app.cfs")).unwrap();

    let signing = SigningKey::generate(&mut OsRng);
    let key_path = tmp.path().join("builder.key");
    fs::write(&key_path, signing.to_bytes()).unwrap();
    let pub_raw = signing.verifying_key().to_bytes();
    let pub_id = cfs_sig::verify::public_key_id(&pub_raw);
    fs::create_dir_all(cas.join("trust")).unwrap();
    fs::write(cas.join("trust").join(&pub_id), pub_raw).unwrap();
    sign_ref_in_cas(
        &cas,
        "app.cfs",
        &SignOptions {
            ed25519_key: Some(key_path),
            ..Default::default()
        },
    )
    .unwrap();

    let unsigned_erofs = b"unsigned-cli-test-erofs".to_vec();
    let unsigned_hex = hex::encode(compute_verity(&unsigned_erofs));
    fs::write(images.join(&unsigned_hex), &unsigned_erofs).unwrap();
    std::os::unix::fs::symlink(format!("../{unsigned_hex}"), refs.join("unsigned.cfs")).unwrap();

    // 1. Invalid image names rejected before touching filesystem.
    for bad in ["../bad", "a//b", "-flag", "a..b"] {
        let out = Command::new(cfs_sync_bin())
            .env("CFS_CAS", &cas)
            .args(["mount", "--", bad])
            .output()
            .unwrap();
        assert!(!out.status.success(), "expected mount {bad:?} to fail");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("invalid image name"),
            "unexpected stderr for {bad:?}: {stderr}"
        );
    }
    let too_deep = Command::new(cfs_sync_bin())
        .env("CFS_CAS", &cas)
        .args(["mount", "--", "a/b/c/d/e"])
        .output()
        .unwrap();
    assert!(!too_deep.status.success());
    assert!(String::from_utf8_lossy(&too_deep.stderr).contains("1..=4 path segments"));

    // 2. --restricted rejects custom mountpoint.
    let out = Command::new(cfs_sync_bin())
        .args(["mount", "--restricted", "--", "app", "/opt/custom"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("custom mountpoint is disallowed with --restricted"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 3. --restricted rejects --unverified both as flag and after `--`, and legacy flags fail.
    let out = Command::new(cfs_sync_bin())
        .args(["mount", "--restricted", "--unverified", "app"])
        .output()
        .unwrap();
    assert!(!out.status.success());

    for bad_flags in [
        vec!["mount", "--pub-key", "AAAA", "app"],
        vec!["mount", "--cert", "/tmp/x", "app"],
        vec!["mount", "--verify-db", "app"],
        vec!["mount", "--unsigned", "app"],
    ] {
        let out = Command::new(cfs_sync_bin()).args(&bad_flags).output().unwrap();
        assert!(!out.status.success(), "expected {bad_flags:?} to fail");
    }

    let out = Command::new(cfs_sync_bin())
        .args(["mount", "--restricted", "--", "--unverified"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("invalid image name"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 4. Removed `--cas` flag is rejected by CLI parsing.
    let out = Command::new(cfs_sync_bin())
        .args(["--cas", cas.to_str().unwrap(), "mount", "--restricted", "--", "app"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("unexpected argument '--cas'"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 5. CFS_UNVERIFIED=1 and CFS_CAS=<tmp> are ignored under --restricted.
    let out = Command::new(cfs_sync_bin())
        .env("CFS_UNVERIFIED", "1")
        .env("CFS_CAS", &cas)
        .env("CFS_CONFIG", cas.join("nonexistent-cfg"))
        .args(["mount", "--restricted", "--", "unsigned"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("no signing key")
            || stderr.contains("not found")
            || stderr.contains("/nix/var/cfs"),
        "expected restricted mode to ignore CFS_UNVERIFIED/CFS_CAS and use /nix/var/cfs, got: {stderr}"
    );
    assert!(!stderr.contains(&cas.display().to_string()));

    // 6. Unrestricted mount with missing key / tampered image fails
    // and does NOT create target mountpoint.
    let mnt_unverified = tmp.path().join("mnt-unverified");
    let out = Command::new(cfs_sync_bin())
        .env("CFS_CAS", &cas)
        .args(["mount", "unsigned", mnt_unverified.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        !mnt_unverified.exists(),
        "mountpoint must not be created when verification fails"
    );

    let mnt_tampered = tmp.path().join("mnt-tampered");
    // Corrupt the EROFS blob behind `app.cfs` while keeping old .<key-id>.sig.
    fs::write(images.join(&hex_digest), b"tampered-erofs-image-bytes").unwrap();
    let out = Command::new(cfs_sync_bin())
        .env("CFS_CAS", &cas)
        .args(["mount", "app", mnt_tampered.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(!mnt_tampered.exists());

    // 7. umount --restricted rejections.
    let out = Command::new(cfs_sync_bin())
        .args(["umount", "--restricted", "--", "/opt/app"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("invalid image name"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = Command::new(cfs_sync_bin())
        .args(["umount", "--restricted", "--", "../bad"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("invalid image name"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 8. slot switch/promote/mount-all expose `--link-opt`.
    for sub in ["switch", "rollback", "promote", "mount-all"] {
        let help = Command::new(cfs_sync_bin())
            .args(["slot", sub, "--help"])
            .output()
            .unwrap();
        assert!(help.status.success(), "slot {sub} --help failed");
        let stdout = String::from_utf8_lossy(&help.stdout);
        assert!(
            stdout.contains("--link-opt"),
            "slot {sub} --help missing --link-opt: {stdout}"
        );
    }

    // 9. `ctl --` validation and lockdown (always restricted; `--restricted` removed).
    for args in [
        vec!["ctl", "--restricted", "--", "app"],
        vec!["ctl", "--", "--unverified"],
        vec!["ctl", "--", "switch"],
        vec!["ctl", "--", "unknown-verb", "app"],
        vec!["ctl", "--", "../bad"],
        vec!["ctl", "--", "umount", "../bad"],
        vec!["ctl", "--", "mount", "a/b/c/d/e"],
    ] {
        let out = Command::new(cfs_sync_bin()).args(&args).output().unwrap();
        assert!(!out.status.success(), "expected ctl {args:?} to fail");
    }

    let out = Command::new(cfs_sync_bin())
        .args(["--cas", cas.to_str().unwrap(), "ctl", "--", "app"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("unexpected argument '--cas'"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = Command::new(cfs_sync_bin())
        .env("CFS_UNVERIFIED", "1")
        .env("CFS_CAS", &cas)
        .env("CFS_CONFIG", cas.join("nonexistent-cfg"))
        .args(["ctl", "--", "unsigned"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("no signing key")
            || stderr.contains("not found")
            || stderr.contains("/nix/var/cfs"),
        "expected restricted ctl to ignore CFS_UNVERIFIED/CFS_CAS and use /nix/var/cfs, got: {stderr}"
    );
    assert!(!stderr.contains(&cas.display().to_string()));
}
