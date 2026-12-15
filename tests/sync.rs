use std::collections::BTreeSet;
use std::fs;
use std::net::TcpListener;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use base64::Engine;
use composefs::erofs::reader::collect_objects as upstream_collect_objects;
use composefs::fsverity::{compute_verity as upstream_compute_verity, FsVerityHashValue, Sha256HashValue};
use composefs_sync::activate::{prepare_listener_fd, serve_listeners};
use composefs_sync::config::CfsConfig;
use composefs_sync::erofs::{collect_external_files, collect_objects as sync_collect_objects};
use composefs_sync::sign::{ensure_builder_keypair, sign_ref_in_cas, SignOptions};
use composefs_sync::verify::VerifyConfig;
use composefs_sync::verity::{compute_verity as sync_compute_verity, digest_to_object_pathname};
use composefs_sync::{pull, push, PullOptions, PushOptions, RemoteTarget, ServeOptions};
use ed25519_dalek::{Signer, SigningKey};
use nix_composefs::build::{build_source_dir, BuildMode, BuildOptions};
use nix_composefs::checkout::{checkout, CheckoutOptions};
use rand::rngs::OsRng;
use rsa::pkcs1::EncodeRsaPublicKey;
use rsa::pkcs8::EncodePrivateKey;
use rsa::RsaPrivateKey;
use x509_cert::der::asn1::BitString;
use x509_cert::der::oid::ObjectIdentifier;
use x509_cert::der::Encode;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::time::{Time, Validity};
use x509_cert::{certificate::Version, Certificate, TbsCertificate};

fn build_fixture(source: &Path, cas: &Path, image: &str) {
    build_source_dir(
        source,
        &BuildOptions {
            store: "/nix/store".into(),
            cas: cas.to_path_buf(),
            image: image.to_owned(),
            threads: 1,
            mode: BuildMode::Copy,
            native_redirects: false,
        },
    )
    .unwrap();
}

fn count_files_under(dir: &Path) -> usize {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0;
    for entry in entries {
        let entry = entry.unwrap();
        let ft = entry.file_type().unwrap();
        if ft.is_dir() {
            total += count_files_under(&entry.path());
        } else {
            total += 1;
        }
    }
    total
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
                insecure: false,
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
            native_dir: None,
            require_verity: false,
            verify_existing: false,
            insecure: false,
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
            native_dir: None,
            require_verity: false,
            verify_existing: false,
            insecure: false,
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
                insecure: false,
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
            insecure: false,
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

#[test]
fn end_to_end_builder_signer_worker_and_oci_pull() {
    let nix_cfs = env!("CARGO_BIN_EXE_nix-cfs");

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let builder_cas = root.join("builder-cas");
    let signer_cas = root.join("signer-cas");
    let worker_cas = root.join("worker-cas");
    let oci_worker_cas = root.join("oci-worker-cas");

    // 1. Builder init (auto-creates config + keys/builder.key + builder.pub).
    let init_out = Command::new(nix_cfs)
        .args(["init", "--cas"])
        .arg(&builder_cas)
        .output()
        .unwrap();
    assert!(
        init_out.status.success(),
        "nix-cfs init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    assert!(builder_cas.join("config").exists());
    assert_eq!(
        fs::metadata(builder_cas.join("keys/builder.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert!(builder_cas.join("builder.pub").exists());

    // Build `target/app` -> `app.cfs` + auto `app.cfs.sig`.
    let target_app = root.join("target/app");
    fs::create_dir_all(target_app.join("bin")).unwrap();
    let payload_bin = b"#!/bin/sh\necho hello-cfs-payload-".repeat(20);
    fs::write(target_app.join("bin/hello"), &payload_bin).unwrap();
    fs::set_permissions(target_app.join("bin/hello"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(target_app.join("VERSION"), b"1.0\n").unwrap();

    let build_out = Command::new(nix_cfs)
        .args(["build", "--cas"])
        .arg(&builder_cas)
        .arg(&target_app)
        .output()
        .unwrap();
    assert!(
        build_out.status.success(),
        "nix-cfs build target/app failed: {}",
        String::from_utf8_lossy(&build_out.stderr)
    );
    assert!(builder_cas.join("images/refs/app.cfs").exists());
    assert!(builder_cas.join("images/refs/app.cfs.sig").exists());

    // Direct `--no-copy` build writes `sources.fval` with zero backing-object copies in CAS.
    let direct_tree = root.join("direct-tree");
    let direct_cas = root.join("direct-cas");
    fs::create_dir_all(&direct_tree).unwrap();
    let direct_bytes = b"direct-source-indexed-object\n".repeat(250);
    let direct_digest = sync_compute_verity(&direct_bytes);
    fs::write(direct_tree.join("payload.bin"), &direct_bytes).unwrap();
    let direct_out = Command::new(nix_cfs)
        .args(["build", "--no-copy", "--cas"])
        .arg(&direct_cas)
        .args(["--image", "direct-app"])
        .arg(&direct_tree)
        .output()
        .unwrap();
    assert!(
        direct_out.status.success(),
        "nix-cfs build --no-copy failed: {}",
        String::from_utf8_lossy(&direct_out.stderr)
    );
    assert!(direct_cas.join("sources.fval").exists());
    assert!(
        !direct_cas
            .join("objects")
            .join(digest_to_object_pathname(&direct_digest))
            .exists(),
        "--no-copy should not duplicate payload objects into CAS"
    );

    // Pull `direct-app` over a socket served directly from `direct_tree` via `sources.fval`.
    let direct_sock = root.join("direct.sock");
    let direct_listener =
        prepare_listener_fd(OwnedFd::from(UnixListener::bind(&direct_sock).unwrap())).unwrap();
    let direct_cas_srv = direct_cas.clone();
    let direct_srv = std::thread::spawn(move || {
        serve_listeners(
            vec![direct_listener],
            ServeOptions {
                cas: direct_cas_srv,
                read_only: true,
                require_verity: false,
                verify_existing: false,
                insecure: true,
                verify: VerifyConfig::default(),
                idle_timeout: Some(Duration::from_millis(250)),
                max_connections: 4,
            },
        )
        .unwrap();
    });
    let direct_pull_cas = root.join("direct-pull-cas");
    pull(
        &RemoteTarget::Unix(direct_sock),
        &PullOptions {
            cas: direct_pull_cas.clone(),
            image: "direct-app.cfs".into(),
            dest_image: None,
            native_dir: None,
            require_verity: false,
            verify_existing: false,
            insecure: true,
            verify: VerifyConfig {
                pub_keys_b64: vec![direct_cas.join("builder.pub").display().to_string()],
                ..Default::default()
            },
            compress: true,
        },
    )
    .unwrap();
    direct_srv.join().unwrap();
    assert_eq!(
        fs::read(
            direct_pull_cas
                .join("objects")
                .join(digest_to_object_pathname(&direct_digest))
        )
        .unwrap(),
        direct_bytes
    );

    // 2. Signer pulls `app` verifying `builder.pub` from config, then signs with RSA db key.
    let b_sock = root.join("builder.sock");
    let b_listener =
        prepare_listener_fd(OwnedFd::from(UnixListener::bind(&b_sock).unwrap())).unwrap();
    let b_cas_srv = builder_cas.clone();
    let b_srv = std::thread::spawn(move || {
        serve_listeners(
            vec![b_listener],
            ServeOptions {
                cas: b_cas_srv,
                read_only: true,
                require_verity: false,
                verify_existing: false,
                insecure: true,
                verify: VerifyConfig::default(),
                idle_timeout: Some(Duration::from_millis(250)),
                max_connections: 4,
            },
        )
        .unwrap();
    });

    fs::create_dir_all(&signer_cas).unwrap();
    fs::write(
        signer_cas.join("config"),
        format!(
            "remote = unix://{}\npub_key = {}\ninsecure = true\n",
            b_sock.display(),
            builder_cas.join("builder.pub").display()
        ),
    )
    .unwrap();
    let s_cfg = CfsConfig::load_for_cas(&signer_cas).unwrap();
    let s_target = RemoteTarget::parse(s_cfg.remote.as_deref(), None, None, None, vec![]).unwrap();
    pull(
        &s_target,
        &PullOptions {
            cas: signer_cas.clone(),
            image: "app.cfs".into(),
            dest_image: None,
            native_dir: None,
            require_verity: false,
            verify_existing: false,
            insecure: s_cfg.insecure.unwrap_or(false),
            verify: VerifyConfig {
                pub_keys_b64: s_cfg.pub_keys.clone(),
                ..Default::default()
            },
            compress: true,
        },
    )
    .unwrap();
    b_srv.join().unwrap();

    // Generate UEFI db RSA cert + ESL in pure Rust and sign `app` with `sign_ref_in_cas`.
    let priv_key = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
    let pub_key = priv_key.to_public_key();
    let pkcs1_der = pub_key.to_pkcs1_der().unwrap();
    let rsa_oid = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
    let sha256_rsa_oid = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
    let alg = AlgorithmIdentifierOwned {
        oid: sha256_rsa_oid,
        parameters: None,
    };
    let spki = SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned {
            oid: rsa_oid,
            parameters: None,
        },
        subject_public_key: BitString::from_bytes(pkcs1_der.as_bytes()).unwrap(),
    };
    let cert = Certificate {
        tbs_certificate: TbsCertificate {
            version: Version::V3,
            serial_number: SerialNumber::new(&[1]).unwrap(),
            signature: alg.clone(),
            issuer: Name::default(),
            validity: Validity {
                not_before: Time::INFINITY,
                not_after: Time::INFINITY,
            },
            subject: Name::default(),
            subject_public_key_info: spki,
            issuer_unique_id: None,
            subject_unique_id: None,
            extensions: None,
        },
        signature_algorithm: alg,
        signature: BitString::from_bytes(&[0u8; 256]).unwrap(),
    };
    let cert_der = cert.to_der().unwrap();
    let cert_pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        base64::engine::general_purpose::STANDARD.encode(&cert_der)
    )
    .into_bytes();
    let key_pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        base64::engine::general_purpose::STANDARD
            .encode(priv_key.to_pkcs8_der().unwrap().as_bytes())
    )
    .into_bytes();

    let keys_dir = root.join("signer-keys");
    fs::create_dir_all(&keys_dir).unwrap();
    fs::write(keys_dir.join("db.key"), &key_pem).unwrap();
    fs::write(keys_dir.join("db.crt"), &cert_pem).unwrap();

    const EFI_CERT_X509_GUID: [u8; 16] = [
        0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b,
        0xf0, 0x72,
    ];
    let sig_size = (16 + cert_der.len()) as u32;
    let list_size = 28 + sig_size;
    let mut efi_var = vec![6, 0, 0, 0];
    efi_var.extend_from_slice(&EFI_CERT_X509_GUID);
    efi_var.extend_from_slice(&list_size.to_le_bytes());
    efi_var.extend_from_slice(&0u32.to_le_bytes());
    efi_var.extend_from_slice(&sig_size.to_le_bytes());
    efi_var.extend_from_slice(&[0u8; 16]);
    efi_var.extend_from_slice(&cert_der);
    let efi_dir = root.join("efivars");
    fs::create_dir_all(&efi_dir).unwrap();
    fs::write(efi_dir.join("db-d719b2cb-3d3a-4596-a3bc-dad00e67656f"), &efi_var).unwrap();

    sign_ref_in_cas(
        &signer_cas,
        "app",
        &SignOptions {
            sign_keys_dir: Some(keys_dir),
            db_key: None,
            db_cert: None,
            ed25519_key: None,
            replace_sigs: true,
        },
    )
    .unwrap();
    assert!(!signer_cas.join("images/refs/app.cfs.sig").exists());

    // 3a. Worker pulls from `signer` over `cfs-sync` Unix socket using `config` defaults.
    let s_sock = root.join("signer.sock");
    let s_listener =
        prepare_listener_fd(OwnedFd::from(UnixListener::bind(&s_sock).unwrap())).unwrap();
    let s_cas_srv = signer_cas.clone();
    let s_srv = std::thread::spawn(move || {
        serve_listeners(
            vec![s_listener],
            ServeOptions {
                cas: s_cas_srv,
                read_only: true,
                require_verity: false,
                verify_existing: false,
                insecure: true,
                verify: VerifyConfig::default(),
                idle_timeout: Some(Duration::from_millis(250)),
                max_connections: 4,
            },
        )
        .unwrap();
    });

    fs::create_dir_all(&worker_cas).unwrap();
    fs::write(
        worker_cas.join("config"),
        format!(
            "remote = unix://{}\nverify_db = true\nefi_path = {}\n",
            s_sock.display(),
            efi_dir.display()
        ),
    )
    .unwrap();
    let w_cfg = CfsConfig::load_for_cas(&worker_cas).unwrap();
    let w_target = RemoteTarget::parse(w_cfg.remote.as_deref(), None, None, None, vec![]).unwrap();
    pull(
        &w_target,
        &PullOptions {
            cas: worker_cas.clone(),
            image: "app.cfs".into(),
            dest_image: None,
            native_dir: None,
            require_verity: false,
            verify_existing: false,
            insecure: false,
            verify: VerifyConfig {
                verify_db: w_cfg.verify_db.unwrap_or(false),
                efi_path: w_cfg.efi_path.clone(),
                ..Default::default()
            },
            compress: true,
        },
    )
    .unwrap();
    s_srv.join().unwrap();
    assert!(worker_cas.join("images/refs/app.cfs").exists());

    // 3b. Worker pulls the EXACT same signed image from live `nix-cfs serve` HTTP OCI registry!
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let oci_addr = probe.local_addr().unwrap();
    drop(probe);
    let mut oci_srv = Command::new(nix_cfs)
        .args(["--cas"])
        .arg(&signer_cas)
        .args(["serve", "--listen", &oci_addr.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if std::net::TcpStream::connect(oci_addr).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }

    fs::create_dir_all(&oci_worker_cas).unwrap();
    fs::write(
        oci_worker_cas.join("config"),
        format!(
            "remote = http://{oci_addr}/cfs\nverify_db = true\nefi_path = {}\n",
            efi_dir.display()
        ),
    )
    .unwrap();
    let ow_cfg = CfsConfig::load_for_cas(&oci_worker_cas).unwrap();
    let ow_target =
        RemoteTarget::parse(ow_cfg.remote.as_deref(), None, None, None, vec![]).unwrap();
    let oci_pull_res = pull(
        &ow_target,
        &PullOptions {
            cas: oci_worker_cas.clone(),
            image: "app".into(),
            dest_image: None,
            native_dir: None,
            require_verity: false,
            verify_existing: false,
            insecure: false,
            verify: VerifyConfig {
                verify_db: ow_cfg.verify_db.unwrap_or(false),
                efi_path: ow_cfg.efi_path.clone(),
                ..Default::default()
            },
            compress: true,
        },
    );
    let _ = oci_srv.kill();
    let _ = oci_srv.wait();
    oci_pull_res.expect("worker pull from live nix-cfs OCI registry");
    assert!(oci_worker_cas.join("images/refs/app.cfs").exists());

    // 4. Positional checkout `nix-cfs checkout app <DEST>` restores exact files.
    let checkout_out_dir = root.join("checked-out");
    let ck = Command::new(nix_cfs)
        .args(["checkout", "--cas"])
        .arg(&oci_worker_cas)
        .arg("app")
        .arg(&checkout_out_dir)
        .output()
        .unwrap();
    assert!(
        ck.status.success(),
        "nix-cfs checkout app <dest> failed: {}",
        String::from_utf8_lossy(&ck.stderr)
    );
    assert_eq!(fs::read(checkout_out_dir.join("bin/hello")).unwrap(), payload_bin);
    assert_eq!(fs::read(checkout_out_dir.join("VERSION")).unwrap(), b"1.0\n");
}

#[test]
fn nix_cfs_serve_socket_activation_and_idle_exit() {
    let nix_cfs = env!("CARGO_BIN_EXE_nix-cfs");
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let src_cas = root.join("src-cas");
    let dst_cas = root.join("dst-cas");
    let checkout_dir = root.join("out");

    let tree = root.join("app-tree");
    fs::create_dir_all(&tree).unwrap();
    let payload = b"socket-activated-oci-payload\n".repeat(150);
    fs::write(tree.join("data.bin"), &payload).unwrap();

    let build_out = Command::new(nix_cfs)
        .args(["build", "--cas"])
        .arg(&src_cas)
        .args(["--image", "app"])
        .arg(&tree)
        .output()
        .unwrap();
    assert!(
        build_out.status.success(),
        "nix-cfs build failed: {}",
        String::from_utf8_lossy(&build_out.stderr)
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let listener_fd = prepare_listener_fd(OwnedFd::from(listener)).unwrap();
    let raw = listener_fd.as_raw_fd();

    let mut cmd = Command::new(nix_cfs);
    cmd.args(["--cas"])
        .arg(&src_cas)
        .args(["serve", "--idle-timeout", "1"])
        .env("LISTEN_FDS", "1")
        .env_remove("LISTEN_FD")
        .env_remove("LISTEN_PID")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    // SAFETY: runs post-fork / pre-exec with async-signal-safe fcntl/dup2 calls only.
    unsafe {
        cmd.pre_exec(move || {
            let src = BorrowedFd::borrow_raw(raw);
            if raw == 3 {
                rustix::io::fcntl_setfd(src, rustix::io::FdFlags::empty())
                    .map_err(std::io::Error::from)?;
            } else {
                let mut dst = OwnedFd::from_raw_fd(3);
                let res = rustix::io::dup2(src, &mut dst);
                std::mem::forget(dst);
                res.map_err(std::io::Error::from)?;
            }
            Ok(())
        });
    }
    let mut srv = cmd.spawn().unwrap();
    drop(listener_fd);

    pull(
        &RemoteTarget::Oci {
            base: format!("http://{addr}/cfs"),
        },
        &PullOptions {
            cas: dst_cas.clone(),
            image: "app".into(),
            dest_image: None,
            native_dir: None,
            require_verity: false,
            verify_existing: false,
            insecure: false,
            verify: VerifyConfig {
                pub_keys_b64: vec![src_cas.join("builder.pub").display().to_string()],
                ..Default::default()
            },
            compress: true,
        },
    )
    .unwrap();

    checkout(&CheckoutOptions {
        cas: dst_cas,
        image: "app".into(),
        dest: checkout_dir.clone(),
        subpath: None,
        require_verity: false,
        register_nix_db: false,
        print_nix_db: false,
        nix_store_prefix: "/nix/store".into(),
    })
    .unwrap();
    assert_eq!(fs::read(checkout_dir.join("data.bin")).unwrap(), payload);

    // Server should exit cleanly on its own after the 1s idle timeout.
    let deadline = Instant::now() + Duration::from_secs(6);
    let status = loop {
        if let Some(st) = srv.try_wait().unwrap() {
            break st;
        }
        if Instant::now() >= deadline {
            let _ = srv.kill();
            panic!("nix-cfs serve did not idle-exit within timeout");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(status.success(), "nix-cfs serve exited with {status}");
}

#[test]
fn direct_no_copy_stat_cache_invalidation_and_multipath_fallback() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let cas = root.join("cas");
    let tree_a = root.join("tree-a");
    let tree_b = root.join("tree-b");
    fs::create_dir_all(&tree_a).unwrap();
    fs::create_dir_all(&tree_b).unwrap();

    let payload_dup = b"shared-direct-payload\n".repeat(120);
    let payload_tab = b"tab-named-payload-v1\n".repeat(120);
    let dup_digest = sync_compute_verity(&payload_dup);
    fs::write(tree_a.join("dup.bin"), &payload_dup).unwrap();
    fs::write(tree_a.join("tab\tfile.bin"), &payload_tab).unwrap();

    let opts_a = BuildOptions {
        store: "/nix/store".into(),
        cas: cas.clone(),
        image: "img-a.cfs".into(),
        threads: 2,
        mode: BuildMode::Direct,
        native_redirects: false,
    };
    let report1 = build_source_dir(&tree_a, &opts_a).unwrap();
    assert_eq!(report1.direct_indexed, 2);
    assert_eq!(report1.direct_cache_hits, 0);
    assert!(cas.join("sources.fval").exists());
    assert!(
        !cas.join("objects")
            .join(digest_to_object_pathname(&dup_digest))
            .exists()
    );

    // Second run with unchanged mtime/size hits the stat cache for both files.
    let report2 = build_source_dir(&tree_a, &opts_a).unwrap();
    assert_eq!(report2.direct_indexed, 2);
    assert_eq!(report2.direct_cache_hits, 2);

    // Index a second source path with identical content, then delete the newer copy.
    fs::write(tree_b.join("dup_copy.bin"), &payload_dup).unwrap();
    let opts_b = BuildOptions {
        store: "/nix/store".into(),
        cas: cas.clone(),
        image: "img-b.cfs".into(),
        threads: 1,
        mode: BuildMode::Direct,
        native_redirects: false,
    };
    let report_b = build_source_dir(&tree_b, &opts_b).unwrap();
    assert_eq!(report_b.direct_indexed, 1);
    fs::remove_file(tree_b.join("dup_copy.bin")).unwrap();

    // Serve `img-b` and verify CasStore falls back to `tree_a/dup.bin`.
    let sock = root.join("fallback.sock");
    let listener =
        prepare_listener_fd(OwnedFd::from(UnixListener::bind(&sock).unwrap())).unwrap();
    let cas_srv = cas.clone();
    let srv = std::thread::spawn(move || {
        serve_listeners(
            vec![listener],
            ServeOptions {
                cas: cas_srv,
                read_only: true,
                require_verity: false,
                verify_existing: false,
                insecure: true,
                verify: VerifyConfig::default(),
                idle_timeout: Some(Duration::from_millis(250)),
                max_connections: 4,
            },
        )
        .unwrap();
    });
    let pull_cas = root.join("pull-cas");
    pull(
        &RemoteTarget::Unix(sock),
        &PullOptions {
            cas: pull_cas.clone(),
            image: "img-b.cfs".into(),
            dest_image: None,
            native_dir: None,
            require_verity: false,
            verify_existing: false,
            insecure: true,
            verify: VerifyConfig::default(),
            compress: true,
        },
    )
    .unwrap();
    srv.join().unwrap();
    assert_eq!(
        fs::read(
            pull_cas
                .join("objects")
                .join(digest_to_object_pathname(&dup_digest))
        )
        .unwrap(),
        payload_dup
    );

    // Edit `tab\tfile.bin` and verify its stat cache entry invalidates while `dup.bin` hits.
    let payload_tab_v2 = b"tab-named-payload-v2-updated\n".repeat(130);
    let tab_v2_digest = sync_compute_verity(&payload_tab_v2);
    fs::write(tree_a.join("tab\tfile.bin"), &payload_tab_v2).unwrap();
    let opts_a2 = BuildOptions {
        store: "/nix/store".into(),
        cas: cas.clone(),
        image: "img-a2.cfs".into(),
        threads: 2,
        mode: BuildMode::Direct,
        native_redirects: false,
    };
    let report3 = build_source_dir(&tree_a, &opts_a2).unwrap();
    assert_eq!(report3.direct_indexed, 2);
    assert_eq!(report3.direct_cache_hits, 1);

    let sock2 = root.join("updated.sock");
    let listener2 =
        prepare_listener_fd(OwnedFd::from(UnixListener::bind(&sock2).unwrap())).unwrap();
    let cas_srv2 = cas.clone();
    let srv2 = std::thread::spawn(move || {
        serve_listeners(
            vec![listener2],
            ServeOptions {
                cas: cas_srv2,
                read_only: true,
                require_verity: false,
                verify_existing: false,
                insecure: true,
                verify: VerifyConfig::default(),
                idle_timeout: Some(Duration::from_millis(250)),
                max_connections: 4,
            },
        )
        .unwrap();
    });
    let pull_cas2 = root.join("pull-cas-2");
    pull(
        &RemoteTarget::Unix(sock2),
        &PullOptions {
            cas: pull_cas2.clone(),
            image: "img-a2.cfs".into(),
            dest_image: None,
            native_dir: None,
            require_verity: false,
            verify_existing: false,
            insecure: true,
            verify: VerifyConfig::default(),
            compress: true,
        },
    )
    .unwrap();
    srv2.join().unwrap();
    assert_eq!(
        fs::read(
            pull_cas2
                .join("objects")
                .join(digest_to_object_pathname(&tab_v2_digest))
        )
        .unwrap(),
        payload_tab_v2
    );
}

#[test]
fn native_redirect_build_signed_pull_upgrade_and_reserve() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let src_dir = root.join("pkg-src");
    let builder_cas = root.join("builder-cas");
    let builder2_cas = root.join("builder2-cas");
    let worker_cas = root.join("worker-cas");
    let worker_data = root.join("opt/pkg");
    let peer2_cas = root.join("peer2-cas");
    let peer2_data = root.join("opt/peer2-pkg");

    let app_bytes = b"#!/bin/sh\n# native package binary payload ".repeat(150);
    let conf_v1 = b"# config v1\nsetting=alpha\n".repeat(120);
    let tiny_inline = b"inline=ok\n";

    fs::create_dir_all(src_dir.join("bin")).unwrap();
    fs::create_dir_all(src_dir.join("etc")).unwrap();
    fs::write(src_dir.join("bin/app"), &app_bytes).unwrap();
    fs::set_permissions(src_dir.join("bin/app"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(src_dir.join("bin/app-dup"), &app_bytes).unwrap();
    fs::set_permissions(src_dir.join("bin/app-dup"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(src_dir.join("etc/big.conf"), &conf_v1).unwrap();
    fs::write(src_dir.join("etc/tiny.conf"), tiny_inline).unwrap();
    std::os::unix::fs::symlink("app", src_dir.join("bin/link")).unwrap();

    let report_b1 = build_source_dir(
        &src_dir,
        &BuildOptions {
            store: "/nix/store".into(),
            cas: builder_cas.clone(),
            image: "pkg.cfs".into(),
            threads: 2,
            mode: BuildMode::Direct,
            native_redirects: true,
        },
    )
    .unwrap();
    assert_eq!(report_b1.unique_objects, 2);
    assert_eq!(report_b1.external_files, 3);
    assert_eq!(count_files_under(&builder_cas.join("objects")), 0);
    assert!(builder_cas.join("sources.fval").exists());
    assert!(!builder_cas.join("images/refs/pkg.cfs.basedir").exists());

    let erofs1 = fs::read(builder_cas.join("images/refs/pkg.cfs")).unwrap();
    let link_target = fs::read_link(builder_cas.join("images/refs/pkg.cfs")).unwrap();
    let img_hex = link_target.file_name().unwrap().to_str().unwrap();
    assert!(
        fs::symlink_metadata(builder_cas.join("images").join(img_hex))
            .unwrap()
            .file_type()
            .is_file()
    );

    // Deterministic across independent builds.
    build_source_dir(
        &src_dir,
        &BuildOptions {
            store: "/nix/store".into(),
            cas: builder2_cas.clone(),
            image: "pkg.cfs".into(),
            threads: 1,
            mode: BuildMode::Direct,
            native_redirects: true,
        },
    )
    .unwrap();
    let erofs2 = fs::read(builder2_cas.join("images/refs/pkg.cfs")).unwrap();
    assert_eq!(erofs1, erofs2, "native EROFS build must be deterministic");

    // Verify native redirects inside EROFS point to canonical DFS-sorted paths.
    let entries = collect_external_files(&erofs1).unwrap();
    let dup_entry = entries.iter().find(|e| e.path == b"/bin/app-dup").unwrap();
    assert_eq!(dup_entry.redirect.as_deref(), Some(b"/bin/app".as_slice()));

    // Sign with Ed25519 builder keypair.
    let cfg_b = CfsConfig::load_for_cas(&builder_cas).unwrap();
    let (priv_key, pub_b64) = ensure_builder_keypair(&builder_cas, &cfg_b).unwrap();
    sign_ref_in_cas(
        &builder_cas,
        "pkg.cfs",
        &SignOptions {
            ed25519_key: Some(priv_key.clone()),
            ..Default::default()
        },
    )
    .unwrap();

    // Serve and pull --native into worker_data.
    let b_sock = root.join("builder-native.sock");
    let b_listener = prepare_listener_fd(OwnedFd::from(UnixListener::bind(&b_sock).unwrap())).unwrap();
    let b_cas_srv = builder_cas.clone();
    let b_srv = std::thread::spawn(move || {
        serve_listeners(
            vec![b_listener],
            ServeOptions {
                cas: b_cas_srv,
                read_only: true,
                require_verity: false,
                verify_existing: true,
                insecure: false,
                verify: VerifyConfig::default(),
                idle_timeout: Some(Duration::from_millis(300)),
                max_connections: 4,
            },
        )
        .unwrap();
    });

    let pull1 = pull(
        &RemoteTarget::Unix(b_sock.clone()),
        &PullOptions {
            cas: worker_cas.clone(),
            image: "pkg.cfs".into(),
            dest_image: None,
            native_dir: Some(worker_data.clone()),
            require_verity: false,
            verify_existing: false,
            insecure: false,
            verify: VerifyConfig {
                pub_key_b64: Some(pub_b64.clone()),
                ..Default::default()
            },
            compress: true,
        },
    )
    .unwrap();
    assert_eq!(pull1.objects_required, 2);
    assert_eq!(pull1.objects_transferred, 2);
    assert_eq!(count_files_under(&worker_cas.join("objects")), 0);
    assert!(worker_cas.join("sources.fval").exists());

    let canon_worker_data = worker_data.canonicalize().unwrap();
    assert_eq!(
        fs::read_to_string(worker_cas.join("images/refs/pkg.cfs.basedir"))
            .unwrap()
            .trim(),
        canon_worker_data.display().to_string()
    );
    assert_eq!(fs::read(worker_data.join("bin/app")).unwrap(), app_bytes);
    assert_eq!(fs::read(worker_data.join("bin/app-dup")).unwrap(), app_bytes);
    assert_eq!(fs::read(worker_data.join("etc/big.conf")).unwrap(), conf_v1);
    assert_eq!(
        fs::metadata(worker_data.join("bin/app")).unwrap().permissions().mode() & 0o777,
        0o555
    );
    assert_eq!(
        fs::metadata(worker_data.join("etc/big.conf")).unwrap().permissions().mode() & 0o777,
        0o444
    );
    assert_eq!(
        fs::metadata(worker_data.join("bin/app")).unwrap().ino(),
        fs::metadata(worker_data.join("bin/app-dup")).unwrap().ino(),
        "duplicate digest within native dir must be deduplicated by hardlink"
    );

    // Upgrade v2: modify big.conf, move bin/app -> bin/app-v2 (same bytes, local reuse via sources.fval).
    let conf_v2 = b"# config v2\nsetting=beta-updated\n".repeat(120);
    fs::remove_file(src_dir.join("bin/app")).unwrap();
    fs::remove_file(src_dir.join("bin/app-dup")).unwrap();
    fs::write(src_dir.join("bin/app-v2"), &app_bytes).unwrap();
    fs::set_permissions(src_dir.join("bin/app-v2"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(src_dir.join("etc/big.conf"), &conf_v2).unwrap();

    build_source_dir(
        &src_dir,
        &BuildOptions {
            store: "/nix/store".into(),
            cas: builder_cas.clone(),
            image: "pkg.cfs".into(),
            threads: 2,
            mode: BuildMode::Direct,
            native_redirects: true,
        },
    )
    .unwrap();
    sign_ref_in_cas(
        &builder_cas,
        "pkg.cfs",
        &SignOptions {
            ed25519_key: Some(priv_key),
            ..Default::default()
        },
    )
    .unwrap();

    let pull2 = pull(
        &RemoteTarget::Unix(b_sock),
        &PullOptions {
            cas: worker_cas.clone(),
            image: "pkg.cfs".into(),
            dest_image: None,
            native_dir: Some(worker_data.clone()),
            require_verity: false,
            verify_existing: false,
            insecure: false,
            verify: VerifyConfig {
                pub_key_b64: Some(pub_b64.clone()),
                ..Default::default()
            },
            compress: true,
        },
    )
    .unwrap();
    b_srv.join().unwrap();
    assert_eq!(pull2.objects_required, 2);
    assert_eq!(
        pull2.objects_transferred, 1,
        "renamed bin/app -> bin/app-v2 must reuse existing digest via sources.fval"
    );
    assert_eq!(fs::read(worker_data.join("etc/big.conf")).unwrap(), conf_v2);
    assert_eq!(fs::read(worker_data.join("bin/app-v2")).unwrap(), app_bytes);
    assert_eq!(count_files_under(&worker_cas.join("objects")), 0);

    // Worker re-serves v2 to peer2 with zero CAS object files on either side.
    let w_sock = root.join("worker-native.sock");
    let w_listener = prepare_listener_fd(OwnedFd::from(UnixListener::bind(&w_sock).unwrap())).unwrap();
    let w_cas_srv = worker_cas.clone();
    let w_srv = std::thread::spawn(move || {
        serve_listeners(
            vec![w_listener],
            ServeOptions {
                cas: w_cas_srv,
                read_only: true,
                require_verity: false,
                verify_existing: true,
                insecure: false,
                verify: VerifyConfig::default(),
                idle_timeout: Some(Duration::from_millis(250)),
                max_connections: 4,
            },
        )
        .unwrap();
    });

    let pull3 = pull(
        &RemoteTarget::Unix(w_sock),
        &PullOptions {
            cas: peer2_cas.clone(),
            image: "pkg.cfs".into(),
            dest_image: None,
            native_dir: Some(peer2_data.clone()),
            require_verity: false,
            verify_existing: false,
            insecure: false,
            verify: VerifyConfig {
                pub_key_b64: Some(pub_b64),
                ..Default::default()
            },
            compress: true,
        },
    )
    .unwrap();
    w_srv.join().unwrap();
    assert_eq!(pull3.objects_transferred, 2);
    assert_eq!(count_files_under(&peer2_cas.join("objects")), 0);
    assert_eq!(fs::read(peer2_data.join("etc/big.conf")).unwrap(), conf_v2);
    assert_eq!(fs::read(peer2_data.join("bin/app-v2")).unwrap(), app_bytes);
}

#[test]
fn native_pull_rejects_standard_cas_redirect_image() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let src_dir = root.join("src");
    let src_cas = root.join("src-cas");
    let dst_cas = root.join("dst-cas");
    let dst_data = root.join("dst-data");

    fs::create_dir_all(&src_dir).unwrap();
    fs::write(src_dir.join("payload.bin"), b"cas-redirect-only\n".repeat(100)).unwrap();
    build_fixture(&src_dir, &src_cas, "std.cfs");

    let sock = root.join("std.sock");
    let listener = prepare_listener_fd(OwnedFd::from(UnixListener::bind(&sock).unwrap())).unwrap();
    let cas_srv = src_cas.clone();
    let srv = std::thread::spawn(move || {
        serve_listeners(
            vec![listener],
            ServeOptions {
                cas: cas_srv,
                read_only: true,
                require_verity: false,
                verify_existing: false,
                insecure: true,
                verify: VerifyConfig::default(),
                idle_timeout: Some(Duration::from_millis(250)),
                max_connections: 4,
            },
        )
        .unwrap();
    });

    let err = pull(
        &RemoteTarget::Unix(sock),
        &PullOptions {
            cas: dst_cas,
            image: "std.cfs".into(),
            dest_image: None,
            native_dir: Some(dst_data),
            require_verity: false,
            verify_existing: false,
            insecure: true,
            verify: VerifyConfig::default(),
            compress: true,
        },
    )
    .unwrap_err();
    srv.join().unwrap();
    let msg = format!("{err:#}");
    assert!(msg.contains("--native"), "expected '--native' hint, got: {msg}");
}

#[test]
fn oci_serve_and_native_pull_virtual_objects() {
    let nix_cfs = env!("CARGO_BIN_EXE_nix-cfs");
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let src_dir = root.join("src");
    let builder_cas = root.join("builder-cas");
    let worker_cas = root.join("worker-cas");
    let worker_data = root.join("opt/oci-pkg");

    let tool_bytes = b"#!/bin/sh\necho oci-native-tool\n".repeat(60);
    let cfg_bytes = b"oci_native_config=1\n".repeat(80);
    fs::create_dir_all(src_dir.join("bin")).unwrap();
    fs::create_dir_all(src_dir.join("etc")).unwrap();
    fs::write(src_dir.join("bin/tool"), &tool_bytes).unwrap();
    fs::set_permissions(src_dir.join("bin/tool"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(src_dir.join("etc/cfg"), &cfg_bytes).unwrap();

    build_source_dir(
        &src_dir,
        &BuildOptions {
            store: "/nix/store".into(),
            cas: builder_cas.clone(),
            image: "oci-pkg.cfs".into(),
            threads: 1,
            mode: BuildMode::Direct,
            native_redirects: true,
        },
    )
    .unwrap();
    assert_eq!(count_files_under(&builder_cas.join("objects")), 0);

    let cfg_b = CfsConfig::load_for_cas(&builder_cas).unwrap();
    let (priv_key, pub_b64) = ensure_builder_keypair(&builder_cas, &cfg_b).unwrap();
    sign_ref_in_cas(
        &builder_cas,
        "oci-pkg.cfs",
        &SignOptions {
            ed25519_key: Some(priv_key),
            ..Default::default()
        },
    )
    .unwrap();

    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let oci_addr = probe.local_addr().unwrap();
    drop(probe);
    let mut oci_srv = Command::new(nix_cfs)
        .args(["--cas"])
        .arg(&builder_cas)
        .args(["serve", "--listen", &oci_addr.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if std::net::TcpStream::connect(oci_addr).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }

    let res = pull(
        &RemoteTarget::Oci {
            base: format!("http://{oci_addr}/cfs"),
        },
        &PullOptions {
            cas: worker_cas.clone(),
            image: "oci-pkg".into(),
            dest_image: None,
            native_dir: Some(worker_data.clone()),
            require_verity: false,
            verify_existing: false,
            insecure: false,
            verify: VerifyConfig {
                pub_key_b64: Some(pub_b64),
                ..Default::default()
            },
            compress: true,
        },
    );
    let _ = oci_srv.kill();
    let _ = oci_srv.wait();
    let report = res.expect("OCI pull --native from virtual CAS should succeed");

    assert_eq!(report.objects_transferred, 2);
    assert_eq!(count_files_under(&builder_cas.join("objects")), 0);
    assert_eq!(count_files_under(&worker_cas.join("objects")), 0);
    assert_eq!(
        fs::read_to_string(worker_cas.join("images/refs/oci-pkg.cfs.basedir"))
            .unwrap()
            .trim(),
        worker_data.canonicalize().unwrap().display().to_string()
    );
    assert_eq!(fs::read(worker_data.join("bin/tool")).unwrap(), tool_bytes);
    assert_eq!(fs::read(worker_data.join("etc/cfg")).unwrap(), cfg_bytes);
    assert_eq!(
        fs::metadata(worker_data.join("bin/tool")).unwrap().permissions().mode() & 0o777,
        0o555
    );
    assert_eq!(
        fs::metadata(worker_data.join("etc/cfg")).unwrap().permissions().mode() & 0o777,
        0o444
    );
}
