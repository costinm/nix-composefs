use std::collections::BTreeSet;
use std::fs;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::time::Duration;

use base64::Engine;
use composefs::erofs::reader::collect_objects as upstream_collect_objects;
use composefs::fsverity::{compute_verity as upstream_compute_verity, FsVerityHashValue, Sha256HashValue};
use composefs_sync::activate::{prepare_listener_fd, serve_listeners};
use composefs_sync::erofs::collect_objects as sync_collect_objects;
use composefs_sync::verify::VerifyConfig;
use composefs_sync::verity::compute_verity as sync_compute_verity;
use composefs_sync::{pull, push, PullOptions, PushOptions, RemoteTarget, ServeOptions};
use ed25519_dalek::{Signer, SigningKey};
use nix_composefs::build::{build_source_dir, BuildOptions};
use nix_composefs::checkout::{checkout, CheckoutOptions};
use rand::rngs::OsRng;

fn build_fixture(source: &Path, cas: &Path, image: &str) {
    build_source_dir(
        source,
        &BuildOptions {
            store: "/nix/store".into(),
            cas: cas.to_path_buf(),
            image: image.to_owned(),
            threads: 1,
        },
    )
    .unwrap();
}

fn to_bytes32(id: &Sha256HashValue) -> [u8; 32] {
    let mut out = [0u8; 32];
    hex::decode_to_slice(id.to_hex(), &mut out).unwrap();
    out
}

#[test]
fn pure_rust_erofs_and_verity_match_upstream_composefs() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    let cas = tmp.path().join("cas");

    // Multi-block directory (> 160 files), nested dirs, inline + external + >512KiB files, symlink.
    fs::create_dir_all(src_dir.join("nested/deep")).unwrap();
    fs::write(src_dir.join("nested/inline.txt"), b"small").unwrap();
    fs::write(src_dir.join("nested/deep/big.bin"), vec![0x5a; 600_000]).unwrap();
    std::os::unix::fs::symlink("../inline.txt", src_dir.join("nested/deep/link")).unwrap();
    let many_dir = src_dir.join("many");
    fs::create_dir(&many_dir).unwrap();
    for i in 0..180u32 {
        let mut content = vec![0u8; 256];
        content[0..4].copy_from_slice(&i.to_le_bytes());
        fs::write(many_dir.join(format!("entry-{i:03}-long-filename")), content).unwrap();
    }

    build_fixture(&src_dir, &cas, "complex.erofs");
    let erofs = fs::read(cas.join("images/refs/complex.erofs")).unwrap();

    let upstream_digest = to_bytes32(&upstream_compute_verity::<Sha256HashValue>(&erofs));
    let sync_digest = sync_compute_verity(&erofs);
    assert_eq!(sync_digest, upstream_digest);

    let upstream_objs: BTreeSet<[u8; 32]> = upstream_collect_objects::<Sha256HashValue>(&erofs)
        .unwrap()
        .iter()
        .map(to_bytes32)
        .collect();
    let sync_objs = sync_collect_objects(&erofs).unwrap();
    assert_eq!(sync_objs, upstream_objs);
    assert_eq!(sync_objs.len(), 181);
}

#[test]
fn real_v1_erofs_pull_push_verify_and_checkout_roundtrip() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src-tree");
    let src_cas = tmp.path().join("src-cas");
    let dst_cas = tmp.path().join("dst-cas");
    let push_cas = tmp.path().join("push-cas");
    let checkout_dir = tmp.path().join("checkout");
    let ref_name = "devices/firmware.erofs";

    fs::create_dir_all(&src_dir).unwrap();
    let keep_data = b"compressible composefs payload\n".repeat(300);
    let mut zst_data = b"\x28\xB5\x2F\xFD".to_vec();
    for i in 0..8192u32 {
        zst_data.push((i.wrapping_mul(29) ^ (i >> 4)) as u8);
    }
    fs::write(src_dir.join("keep.txt"), &keep_data).unwrap();
    fs::write(src_dir.join("blob.zst"), &zst_data).unwrap();
    fs::write(src_dir.join("inline.txt"), b"inline-ok").unwrap();
    build_fixture(&src_dir, &src_cas, ref_name);

    let erofs_v1 = fs::read(src_cas.join("images/refs").join(ref_name)).unwrap();
    let digest_v1 = sync_compute_verity(&erofs_v1);
    let signing_key = SigningKey::generate(&mut OsRng);
    let pub_key_b64 =
        base64::engine::general_purpose::STANDARD.encode(signing_key.verifying_key().as_bytes());
    let sig_v1 = signing_key.sign(&digest_v1).to_bytes();
    let db_sig_v1 = b"mock-rsa-db-sig-v1";
    let basedir_v1 = b"/z/composefs/objects\n";

    let src_ref = src_cas.join("images/refs").join(ref_name);
    fs::write(format!("{}.sig", src_ref.display()), sig_v1).unwrap();
    fs::write(format!("{}.0123456789abcdef.db.sig", src_ref.display()), db_sig_v1).unwrap();
    fs::write(format!("{}.basedir", src_ref.display()), basedir_v1).unwrap();

    // Serve src_cas on a Unix socket with idle timeout so background server exits cleanly.
    let src_sock = tmp.path().join("src.sock");
    let src_listener = prepare_listener_fd(OwnedFd::from(UnixListener::bind(&src_sock).unwrap())).unwrap();
    let src_cas_srv = src_cas.clone();
    let src_handle = std::thread::spawn(move || {
        serve_listeners(
            vec![src_listener],
            ServeOptions {
                cas: src_cas_srv,
                read_only: true,
                require_verity: false,
                verify_existing: true,
                verify: VerifyConfig::default(),
                idle_timeout: Some(Duration::from_millis(300)),
                max_connections: 4,
            },
        )
        .unwrap();
    });

    let target = RemoteTarget::Unix(src_sock);
    let report1 = pull(
        &target,
        &PullOptions {
            cas: dst_cas.clone(),
            image: ref_name.to_owned(),
            dest_image: None,
            require_verity: false,
            verify_existing: false,
            verify: VerifyConfig {
                pub_key_b64: Some(pub_key_b64.clone()),
                ..Default::default()
            },
            compress: true,
        },
    )
    .unwrap();
    assert_eq!(report1.objects_transferred, 2);
    assert_eq!(report1.sidecars_transferred, 3);

    let keep_obj = dst_cas
        .join("objects")
        .join(upstream_compute_verity::<Sha256HashValue>(&keep_data).to_object_pathname());
    let keep_ino = fs::metadata(&keep_obj).unwrap().ino();
    assert_eq!(fs::metadata(&keep_obj).unwrap().permissions().mode() & 0o222, 0);

    checkout(&CheckoutOptions {
        cas: dst_cas.clone(),
        image: ref_name.to_owned(),
        dest: checkout_dir.clone(),
        subpath: None,
        require_verity: false,
        register_nix_db: false,
        print_nix_db: false,
        nix_store_prefix: "/nix/store".into(),
    })
    .unwrap();
    assert_eq!(fs::read(checkout_dir.join("keep.txt")).unwrap(), keep_data);
    assert_eq!(fs::read(checkout_dir.join("blob.zst")).unwrap(), zst_data);
    assert_eq!(fs::read(checkout_dir.join("inline.txt")).unwrap(), b"inline-ok");

    // Update source tree, re-sign, pull incrementally, and verify inode preserved.
    fs::remove_file(src_dir.join("blob.zst")).unwrap();
    fs::write(src_dir.join("added.bin"), vec![0x77; 5000]).unwrap();
    build_fixture(&src_dir, &src_cas, ref_name);
    let erofs_v2 = fs::read(&src_ref).unwrap();
    let digest_v2 = sync_compute_verity(&erofs_v2);
    let sig_v2 = signing_key.sign(&digest_v2).to_bytes();
    fs::write(format!("{}.sig", src_ref.display()), sig_v2).unwrap();

    let report2 = pull(
        &target,
        &PullOptions {
            cas: dst_cas.clone(),
            image: ref_name.to_owned(),
            dest_image: None,
            require_verity: false,
            verify_existing: false,
            verify: VerifyConfig {
                pub_key_b64: Some(pub_key_b64.clone()),
                ..Default::default()
            },
            compress: true,
        },
    )
    .unwrap();
    assert_eq!(report2.objects_transferred, 1);
    assert_eq!(fs::metadata(&keep_obj).unwrap().ino(), keep_ino);
    src_handle.join().unwrap();

    // Push from dst_cas to a verified push_cas server.
    let push_sock = tmp.path().join("push.sock");
    let push_listener =
        prepare_listener_fd(OwnedFd::from(UnixListener::bind(&push_sock).unwrap())).unwrap();
    let push_cas_srv = push_cas.clone();
    let push_handle = std::thread::spawn(move || {
        serve_listeners(
            vec![push_listener],
            ServeOptions {
                cas: push_cas_srv,
                read_only: false,
                require_verity: false,
                verify_existing: false,
                verify: VerifyConfig {
                    pub_key_b64: Some(pub_key_b64),
                    ..Default::default()
                },
                idle_timeout: Some(Duration::from_millis(300)),
                max_connections: 4,
            },
        )
        .unwrap();
    });

    let push_target = RemoteTarget::Unix(push_sock);
    let push_report = push(
        &push_target,
        &PushOptions {
            cas: dst_cas,
            image: ref_name.to_owned(),
            dest_image: Some("pushed/fw.erofs".into()),
            compress: true,
        },
    )
    .unwrap();
    assert_eq!(push_report.objects_transferred, 2);
    assert!(push_cas.join("images/refs/pushed/fw.erofs").exists());
    assert_eq!(
        fs::read(push_cas.join("images/refs/pushed/fw.erofs.0123456789abcdef.db.sig")).unwrap(),
        db_sig_v1
    );
    push_handle.join().unwrap();
}
