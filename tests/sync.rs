use std::collections::BTreeSet;
use std::fs;
use std::io::{BufReader, BufWriter, ErrorKind};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use base64::Engine;
use composefs::erofs::reader::collect_objects as upstream_collect_objects;
use composefs::fsverity::{compute_verity as upstream_compute_verity, FsVerityHashValue, Sha256HashValue};
use composefs_sync::config::CfsConfig;
use composefs_sync::erofs::{collect_external_files, collect_objects as sync_collect_objects};
use composefs_sync::sign::{ensure_builder_keypair, sign_ref_in_cas, SignOptions};
use composefs_sync::verify::VerifyConfig;
use fs_verity::{compute_verity_sha256 as sync_compute_verity, digest_to_object_pathname};
use composefs_sync::{pull, push, serve_stream, PullOptions, PushOptions, RemoteTarget, ServeOptions};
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

struct TestUnixServer {
    stop: Arc<AtomicBool>,
    acceptor: Option<JoinHandle<()>>,
}

impl TestUnixServer {
    fn spawn(sock: &Path, opts: ServeOptions) -> Self {
        let listener = UnixListener::bind(sock).unwrap();
        listener.set_nonblocking(true).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let acceptor = thread::spawn(move || {
            let mut workers = Vec::new();
            while !stop_flag.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        let r_stream = stream.try_clone().unwrap();
                        let srv_opts = opts.clone();
                        workers.push(thread::spawn(move || {
                            let _ = serve_stream(
                                BufReader::new(r_stream),
                                BufWriter::new(stream),
                                &srv_opts,
                            );
                        }));
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
            for w in workers {
                let _ = w.join();
            }
        });

        Self {
            stop,
            acceptor: Some(acceptor),
        }
    }

    fn stop(mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.acceptor.take() {
            handle.join().unwrap();
        }
    }
}

impl Drop for TestUnixServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.acceptor.take() {
            let _ = handle.join();
        }
    }
}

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
            verify_existing: false,
            ..Default::default()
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
    let pub_raw = signing_key.verifying_key().to_bytes();
    let pub_id = cfs_sig::verify::public_key_id(&pub_raw);
    let sig_v1 = signing_key.sign(&digest_v1).to_bytes();
    let extra_sig_v1 = b"mock-rsa-sig-v1";

    let src_ref = src_cas.join("images/refs").join(ref_name);
    fs::write(format!("{}.{pub_id}.sig", src_ref.display()), sig_v1).unwrap();
    fs::write(format!("{}.0123456789abcdef.sig", src_ref.display()), extra_sig_v1).unwrap();

    fs::create_dir_all(dst_cas.join("trust")).unwrap();
    fs::write(dst_cas.join("trust").join(&pub_id), pub_raw).unwrap();
    fs::create_dir_all(push_cas.join("trust")).unwrap();
    fs::write(push_cas.join("trust").join(&pub_id), pub_raw).unwrap();

    // Serve src_cas on a Unix socket until stopped.
    let src_sock = tmp.path().join("src.sock");
    let src_srv = TestUnixServer::spawn(
        &src_sock,
        ServeOptions {
            cas: src_cas.clone(),
            read_only: true,
            require_verity: false,
            verify_existing: true,
            unverified: false,
            skip_hash: false,
            verify: VerifyConfig::default(),
        },
    );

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
            unverified: false,
            skip_hash: false,
            verify: VerifyConfig::for_dir(dst_cas.join("trust")),
        },
    )
    .unwrap();
    assert_eq!(report1.objects_transferred, 2);
    assert_eq!(report1.sidecars_transferred, 2);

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
        skip_verity: false,
        register_nix_db: false,
        force: false,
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
    fs::write(format!("{}.{pub_id}.sig", src_ref.display()), sig_v2).unwrap();

    let report2 = pull(
        &target,
        &PullOptions {
            cas: dst_cas.clone(),
            image: ref_name.to_owned(),
            dest_image: None,
            native_dir: None,
            require_verity: false,
            verify_existing: false,
            unverified: false,
            skip_hash: false,
            verify: VerifyConfig::for_dir(dst_cas.join("trust")),
        },
    )
    .unwrap();
    assert_eq!(report2.objects_transferred, 1);
    assert_eq!(fs::metadata(&keep_obj).unwrap().ino(), keep_ino);
    src_srv.stop();

    // Push from dst_cas to a verified push_cas server.
    let push_sock = tmp.path().join("push.sock");
    let push_srv = TestUnixServer::spawn(
        &push_sock,
        ServeOptions {
            cas: push_cas.clone(),
            read_only: false,
            require_verity: false,
            verify_existing: false,
            unverified: false,
            skip_hash: false,
            verify: VerifyConfig::for_dir(push_cas.join("trust")),
        },
    );

    let push_target = RemoteTarget::Unix(push_sock);
    let push_report = push(
        &push_target,
        &PushOptions {
            cas: dst_cas,
            image: ref_name.to_owned(),
            dest_image: Some("pushed/fw.erofs".into()),
            unverified: false,
        },
    )
    .unwrap();
    assert_eq!(push_report.objects_transferred, 2);
    assert!(push_cas.join("images/refs/pushed/fw.erofs").exists());
    assert_eq!(
        fs::read(push_cas.join("images/refs/pushed/fw.erofs.0123456789abcdef.sig")).unwrap(),
        extra_sig_v1
    );
    push_srv.stop();
}

#[test]
fn end_to_end_builder_signer_worker() {
    let cfs = env!("CARGO_BIN_EXE_cfs");

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let builder_cas = root.join("builder-cas");
    let signer_cas = root.join("signer-cas");
    let worker_cas = root.join("worker-cas");

    // 1. Builder init (auto-creates worker.conf + trust/ + keys/builder.key + builder.pub).
    let init_out = Command::new(cfs)
        .env("CFS_CAS", &builder_cas)
        .args(["init"])
        .output()
        .unwrap();
    assert!(
        init_out.status.success(),
        "cfs init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    assert!(builder_cas.join("worker.conf").exists());
    assert!(builder_cas.join("trust").is_dir());
    assert_eq!(
        fs::metadata(builder_cas.join("keys/builder.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert!(builder_cas.join("builder.pub").exists());

    // Import `target/app` -> `app.cfs` + auto `app.cfs.<kid>.sig`.
    let target_app = root.join("target/app");
    fs::create_dir_all(target_app.join("bin")).unwrap();
    let payload_bin = b"#!/bin/sh\necho hello-cfs-payload-".repeat(20);
    fs::write(target_app.join("bin/hello"), &payload_bin).unwrap();
    fs::set_permissions(target_app.join("bin/hello"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(target_app.join("VERSION"), b"1.0\n").unwrap();

    let build_out = Command::new(cfs)
        .env("CFS_CAS", &builder_cas)
        .args(["import"])
        .arg(&target_app)
        .output()
        .unwrap();
    assert!(
        build_out.status.success(),
        "cfs import target/app failed: {}",
        String::from_utf8_lossy(&build_out.stderr)
    );
    let builder_pub = fs::read_to_string(builder_cas.join("builder.pub")).unwrap();
    let builder_kid = cfs_sig::verify::ed25519_key_id_from_b64(&builder_pub).unwrap();
    assert!(builder_cas.join("images/refs/app.cfs").exists());
    assert!(builder_cas.join(format!("images/refs/app.cfs.{builder_kid}.sig")).exists());

    // Direct `--no-copy` import writes `sources.redb` with zero backing-object copies in CAS.
    let direct_tree = root.join("direct-tree");
    let direct_cas = root.join("direct-cas");
    fs::create_dir_all(&direct_tree).unwrap();
    let direct_bytes = b"direct-source-indexed-object\n".repeat(250);
    let direct_digest = sync_compute_verity(&direct_bytes);
    fs::write(direct_tree.join("payload.bin"), &direct_bytes).unwrap();
    let direct_out = Command::new(cfs)
        .env("CFS_CAS", &direct_cas)
        .args(["import", "--no-copy", "--image", "direct-app"])
        .arg(&direct_tree)
        .output()
        .unwrap();
    assert!(
        direct_out.status.success(),
        "cfs import --no-copy failed: {}",
        String::from_utf8_lossy(&direct_out.stderr)
    );
    assert!(direct_cas.join("sources.redb").exists());
    assert!(
        !direct_cas
            .join("objects")
            .join(digest_to_object_pathname(&direct_digest))
            .exists(),
        "--no-copy should not duplicate payload objects into CAS"
    );

    // Pull `direct-app` over a socket served directly from `direct_tree` via `sources.redb`.
    let direct_sock = root.join("direct.sock");
    let direct_srv = TestUnixServer::spawn(
        &direct_sock,
        ServeOptions {
            cas: direct_cas.clone(),
            read_only: true,
            require_verity: false,
            verify_existing: false,
            unverified: true,
            skip_hash: false,
            verify: VerifyConfig::default(),
        },
    );
    let direct_pull_cas = root.join("direct-pull-cas");
    let direct_pub = fs::read_to_string(direct_cas.join("builder.pub")).unwrap();
    let direct_kid = cfs_sig::verify::ed25519_key_id_from_b64(&direct_pub).unwrap();
    fs::create_dir_all(direct_pull_cas.join("trust")).unwrap();
    fs::write(direct_pull_cas.join("trust").join(&direct_kid), &direct_pub).unwrap();
    pull(
        &RemoteTarget::Unix(direct_sock),
        &PullOptions {
            cas: direct_pull_cas.clone(),
            image: "direct-app.cfs".into(),
            dest_image: None,
            native_dir: None,
            require_verity: false,
            verify_existing: false,
            unverified: true,
            skip_hash: false,
            verify: VerifyConfig::for_dir(direct_pull_cas.join("trust")),
        },
    )
    .unwrap();
    direct_srv.stop();
    assert_eq!(
        fs::read(
            direct_pull_cas
                .join("objects")
                .join(digest_to_object_pathname(&direct_digest))
        )
        .unwrap(),
        direct_bytes
    );

    // 2. Signer pulls `app` (--unverified for builder build), then signs with RSA X.509 key.
    let b_sock = root.join("builder.sock");
    let b_srv = TestUnixServer::spawn(
        &b_sock,
        ServeOptions {
            cas: builder_cas.clone(),
            read_only: true,
            require_verity: false,
            verify_existing: false,
            unverified: true,
            skip_hash: false,
            verify: VerifyConfig::default(),
        },
    );

    fs::create_dir_all(&signer_cas).unwrap();
    fs::write(
        signer_cas.join("worker.conf"),
        format!("remote = unix://{}\nunverified = true\n", b_sock.display()),
    )
    .unwrap();
    let s_cfg = CfsConfig::load_for_cas(&signer_cas).unwrap();
    let s_target = RemoteTarget::parse(s_cfg.remote.as_deref(), None).unwrap();
    pull(
        &s_target,
        &PullOptions {
            cas: signer_cas.clone(),
            image: "app.cfs".into(),
            dest_image: None,
            native_dir: None,
            require_verity: false,
            verify_existing: false,
            unverified: s_cfg.unverified.unwrap_or(false),
            skip_hash: false,
            verify: VerifyConfig::default(),
        },
    )
    .unwrap();
    b_srv.stop();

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
    fs::write(keys_dir.join("rsa.key"), &key_pem).unwrap();
    fs::write(keys_dir.join("rsa.crt"), &cert_pem).unwrap();
    let key_id = cfs_sig::verify::parse_x509_der(&cert_der).unwrap().key_id;

    sign_ref_in_cas(
        &signer_cas,
        "app",
        &SignOptions {
            sign_keys_dir: Some(keys_dir),
            rsa_key: None,
            rsa_cert: None,
            ed25519_key: None,
            replace_sigs: true,
        },
    )
    .unwrap();
    assert!(!signer_cas.join("images/refs/app.cfs.sig").exists());
    assert!(signer_cas.join(format!("images/refs/app.cfs.{key_id}.sig")).exists());

    // 3a. Worker pulls from `signer` trusting <worker_cas>/trust/<key_id>.
    let s_sock = root.join("signer.sock");
    let s_srv = TestUnixServer::spawn(
        &s_sock,
        ServeOptions {
            cas: signer_cas,
            read_only: true,
            require_verity: false,
            verify_existing: false,
            unverified: true,
            skip_hash: false,
            verify: VerifyConfig::default(),
        },
    );

    fs::create_dir_all(worker_cas.join("trust")).unwrap();
    fs::write(worker_cas.join("trust").join(&key_id), &cert_pem).unwrap();
    fs::write(
        worker_cas.join("worker.conf"),
        format!("remote = unix://{}\n", s_sock.display()),
    )
    .unwrap();
    let w_cfg = CfsConfig::load_for_cas(&worker_cas).unwrap();
    let w_target = RemoteTarget::parse(w_cfg.remote.as_deref(), None).unwrap();
    pull(
        &w_target,
        &PullOptions {
            cas: worker_cas.clone(),
            image: "app.cfs".into(),
            dest_image: None,
            native_dir: None,
            require_verity: false,
            verify_existing: false,
            unverified: false,
            skip_hash: false,
            verify: VerifyConfig::for_dir(worker_cas.join("trust")),
        },
    )
    .unwrap();
    s_srv.stop();
    assert!(worker_cas.join("images/refs/app.cfs").exists());

    // 4. Positional checkout `cfs checkout app <DEST>` restores exact files.
    let checkout_out_dir = root.join("checked-out");
    let ck = Command::new(cfs)
        .env("CFS_CAS", &worker_cas)
        .args(["checkout", "app"])
        .arg(&checkout_out_dir)
        .output()
        .unwrap();
    assert!(
        ck.status.success(),
        "cfs checkout app <dest> failed: {}",
        String::from_utf8_lossy(&ck.stderr)
    );
    assert_eq!(fs::read(checkout_out_dir.join("bin/hello")).unwrap(), payload_bin);
    assert_eq!(fs::read(checkout_out_dir.join("VERSION")).unwrap(), b"1.0\n");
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
        verify_existing: false,
        ..Default::default()
    };
    let report1 = build_source_dir(&tree_a, &opts_a).unwrap();
    assert_eq!(report1.direct_indexed, 2);
    assert_eq!(report1.direct_cache_hits, 0);
    assert!(cas.join("sources.redb").exists());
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
        verify_existing: false,
        ..Default::default()
    };
    let report_b = build_source_dir(&tree_b, &opts_b).unwrap();
    assert_eq!(report_b.direct_indexed, 1);
    fs::remove_file(tree_b.join("dup_copy.bin")).unwrap();

    // Serve `img-b` and verify CasStore falls back to `tree_a/dup.bin`.
    let sock = root.join("fallback.sock");
    let srv = TestUnixServer::spawn(
        &sock,
        ServeOptions {
            cas: cas.clone(),
            read_only: true,
            require_verity: false,
            verify_existing: false,
            unverified: true,
            skip_hash: false,
            verify: VerifyConfig::default(),
        },
    );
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
            unverified: true,
            skip_hash: false,
            verify: VerifyConfig::default(),
        },
    )
    .unwrap();
    srv.stop();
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
        verify_existing: false,
        ..Default::default()
    };
    let report3 = build_source_dir(&tree_a, &opts_a2).unwrap();
    assert_eq!(report3.direct_indexed, 2);
    assert_eq!(report3.direct_cache_hits, 1);

    let sock2 = root.join("updated.sock");
    let srv2 = TestUnixServer::spawn(
        &sock2,
        ServeOptions {
            cas,
            read_only: true,
            require_verity: false,
            verify_existing: false,
            unverified: true,
            skip_hash: false,
            verify: VerifyConfig::default(),
        },
    );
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
            unverified: true,
            skip_hash: false,
            verify: VerifyConfig::default(),
        },
    )
    .unwrap();
    srv2.stop();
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
            verify_existing: false,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(report_b1.unique_objects, 2);
    assert_eq!(report_b1.external_files, 3);
    assert_eq!(count_files_under(&builder_cas.join("objects")), 0);
    assert!(builder_cas.join("sources.redb").exists());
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
            verify_existing: false,
            ..Default::default()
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
    let (priv_key, pub_b64) = ensure_builder_keypair(&builder_cas).unwrap();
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
    let b_srv = TestUnixServer::spawn(
        &b_sock,
        ServeOptions {
            cas: builder_cas.clone(),
            read_only: true,
            require_verity: false,
            verify_existing: true,
            unverified: false,
            skip_hash: false,
            verify: VerifyConfig::default(),
        },
    );

    let pub_id = cfs_sig::verify::ed25519_key_id_from_b64(&pub_b64).unwrap();
    fs::create_dir_all(worker_cas.join("trust")).unwrap();
    fs::write(worker_cas.join("trust").join(&pub_id), &pub_b64).unwrap();
    fs::create_dir_all(peer2_cas.join("trust")).unwrap();
    fs::write(peer2_cas.join("trust").join(&pub_id), &pub_b64).unwrap();

    let pull1 = pull(
        &RemoteTarget::Unix(b_sock.clone()),
        &PullOptions {
            cas: worker_cas.clone(),
            image: "pkg.cfs".into(),
            dest_image: None,
            native_dir: Some(worker_data.clone()),
            require_verity: false,
            verify_existing: false,
            unverified: false,
            skip_hash: false,
            verify: VerifyConfig::for_dir(worker_cas.join("trust")),
        },
    )
    .unwrap();
    assert_eq!(pull1.objects_required, 2);
    assert_eq!(pull1.objects_transferred, 2);
    assert_eq!(count_files_under(&worker_cas.join("objects")), 0);
    assert!(worker_cas.join("sources.redb").exists());
    assert!(!worker_cas.join("images/refs/pkg.cfs.basedir").exists());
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

    // Upgrade v2: modify big.conf, move bin/app -> bin/app-v2 (same bytes, local reuse via sources.redb).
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
            verify_existing: false,
            ..Default::default()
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
            unverified: false,
            skip_hash: false,
            verify: VerifyConfig::for_dir(worker_cas.join("trust")),
        },
    )
    .unwrap();
    b_srv.stop();
    assert_eq!(pull2.objects_required, 2);
    assert_eq!(
        pull2.objects_transferred, 1,
        "renamed bin/app -> bin/app-v2 must reuse existing digest via sources.redb"
    );
    assert_eq!(fs::read(worker_data.join("etc/big.conf")).unwrap(), conf_v2);
    assert_eq!(fs::read(worker_data.join("bin/app-v2")).unwrap(), app_bytes);
    assert_eq!(count_files_under(&worker_cas.join("objects")), 0);

    // Worker re-serves v2 to peer2 with zero CAS object files on either side.
    let w_sock = root.join("worker-native.sock");
    let w_srv = TestUnixServer::spawn(
        &w_sock,
        ServeOptions {
            cas: worker_cas.clone(),
            read_only: true,
            require_verity: false,
            verify_existing: true,
            unverified: false,
            skip_hash: false,
            verify: VerifyConfig::default(),
        },
    );

    let pull3 = pull(
        &RemoteTarget::Unix(w_sock),
        &PullOptions {
            cas: peer2_cas.clone(),
            image: "pkg.cfs".into(),
            dest_image: None,
            native_dir: Some(peer2_data.clone()),
            require_verity: false,
            verify_existing: false,
            unverified: false,
            skip_hash: false,
            verify: VerifyConfig::for_dir(peer2_cas.join("trust")),
        },
    )
    .unwrap();
    w_srv.stop();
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
    let srv = TestUnixServer::spawn(
        &sock,
        ServeOptions {
            cas: src_cas,
            read_only: true,
            require_verity: false,
            verify_existing: false,
            unverified: true,
            skip_hash: false,
            verify: VerifyConfig::default(),
        },
    );

    let err = pull(
        &RemoteTarget::Unix(sock),
        &PullOptions {
            cas: dst_cas,
            image: "std.cfs".into(),
            dest_image: None,
            native_dir: Some(dst_data),
            require_verity: false,
            verify_existing: false,
            unverified: true,
            skip_hash: false,
            verify: VerifyConfig::default(),
        },
    )
    .unwrap_err();
    srv.stop();
    let msg = format!("{err:#}");
    assert!(msg.contains("--native"), "expected '--native' hint, got: {msg}");
}
