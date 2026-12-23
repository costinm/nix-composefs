use std::fs;
use std::io::Write;
use std::net::TcpListener;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use rand::rngs::OsRng;
use rsa::pkcs1::{EncodeRsaPrivateKey, EncodeRsaPublicKey};
use rsa::pkcs8::EncodePrivateKey;
use rsa::{Pkcs1v15Sign, RsaPrivateKey};
use sha2::{Digest, Sha256};
use x509_cert::der::asn1::BitString;
use x509_cert::der::oid::ObjectIdentifier;
use x509_cert::der::Encode;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::time::{Time, Validity};
use x509_cert::{certificate::Version, Certificate, TbsCertificate};

use composefs_sync::erofs::collect_objects;
use composefs_sync::proto::{self, ENC_RAW};
use composefs_sync::store::{CasStore, ObjectWriteMode, RefBundle};
use fs_verity::{
    compute_verity_sha256 as compute_verity, digest_to_object_pathname,
    is_verity_unsupported_measure, measure_verity, FsVerityHasher, MeasureVerityError,
    Sha256HashValue,
};
use composefs_sync::RemoteTarget;

const BIN: &str = env!("CARGO_BIN_EXE_cfs-sync");

/// Build a valid composefs V1 EROFS image containing inline dir root + regular external files.
fn build_minimal_erofs(objects: &[(&str, &[u8; 32], u64)]) -> Vec<u8> {
    let mut img = vec![0u8; 4096];

    // ComposefsHeader at 0..32
    img[0..4].copy_from_slice(&0xd078_629au32.to_le_bytes()); // magic
    img[4..8].copy_from_slice(&1u32.to_le_bytes()); // version
    img[12..16].copy_from_slice(&1u32.to_le_bytes()); // composefs_version = V1

    // Superblock at 1024..1152
    img[1024..1028].copy_from_slice(&0xE0F5_E1E2u32.to_le_bytes()); // EROFS_MAGIC_V1
    img[1024 + 12] = 12; // blkszbits = 12 (4096)
    let root_nid: u16 = 36; // 36 * 32 = 1152 (right after superblock)
    img[1024 + 14..1024 + 16].copy_from_slice(&root_nid.to_le_bytes());
    img[1024 + 80..1024 + 84].copy_from_slice(&0x4u32.to_le_bytes()); // FEATURE_INCOMPAT_CHUNKED_FILE

    // Prepare entry names: ".", "..", plus each file name.
    let mut entries: Vec<(u64, Vec<u8>)> = Vec::with_capacity(2 + objects.len());
    entries.push((root_nid as u64, b".".to_vec()));
    entries.push((root_nid as u64, b"..".to_vec()));

    // Compute child NIDs starting after root inode + inline dir block.
    let mut dir_names_len: usize = 0;
    for (_, _, _) in objects {
        let _ = ();
    }
    let dir_hdrs_size = (2 + objects.len()) * 12;
    let base_names_len: usize = 1 + 2 + objects.iter().map(|(n, _, _)| n.len()).sum::<usize>();
    let dir_size = dir_hdrs_size + base_names_len;
    dir_names_len += dir_size;
    let root_end = 1152 + 32 + dir_names_len;
    let first_child_off = (root_end + 31) & !31;

    // Each child inode takes: 32 (Compact) + 68 (xattr header 12 + overlay.metacopy 56) + 4 (chunk) = 104 -> align 32 = 128 bytes.
    let mut child_off = first_child_off;
    for (idx, (name, digest, file_size)) in objects.iter().enumerate() {
        assert!(
            !name.is_empty() && !name.contains('/') && !name.contains('\0'),
            "build_minimal_erofs only supports flat root entry names, got {name:?}"
        );
        let child_nid = (child_off / 32) as u64;
        entries.push((child_nid, name.as_bytes().to_vec()));

        let required = child_off + 128;
        if img.len() < required {
            img.resize((required + 4095) & !4095, 0);
        }
        // Compact inode + ChunkBased (format = 8)
        img[child_off..child_off + 2].copy_from_slice(&8u16.to_le_bytes());
        // xattr_icount: (68 - 12)/4 + 1 = 15
        img[child_off + 2..child_off + 4].copy_from_slice(&15u16.to_le_bytes());
        // mode = S_IFREG | 0444 = 0o100444
        img[child_off + 4..child_off + 6].copy_from_slice(&0o100444u16.to_le_bytes());
        // size (u32)
        img[child_off + 8..child_off + 12].copy_from_slice(&(*file_size as u32).to_le_bytes());

        // Local xattr at child_off + 32: 12-byte InodeXAttrHeader (zeroes) + XAttr entry at +44
        let x = child_off + 32 + 12;
        let suffix = b"overlay.metacopy"; // 16 bytes
        img[x] = suffix.len() as u8; // name_len
        img[x + 1] = 4; // XATTR_INDEX_TRUSTED
        img[x + 2..x + 4].copy_from_slice(&36u16.to_le_bytes()); // value_size
        img[x + 4..x + 4 + 16].copy_from_slice(suffix);
        let v = x + 4 + 16;
        img[v] = 0; // version
        img[v + 1] = 36; // len
        img[v + 2] = 0; // flags
        img[v + 3] = 1; // FS_VERITY_HASH_ALG_SHA256
        img[v + 4..v + 36].copy_from_slice(*digest);

        let _ = idx;
        child_off += 128;
    }

    // Write root directory inode at 1152 (Compact + FlatInline -> format = 4)
    let r = 1152;
    img[r..r + 2].copy_from_slice(&4u16.to_le_bytes());
    img[r + 4..r + 6].copy_from_slice(&0o040555u16.to_le_bytes()); // S_IFDIR | 0555
    img[r + 8..r + 12].copy_from_slice(&(dir_size as u32).to_le_bytes());

    let db = r + 32;
    let mut name_pos = entries.len() * 12;
    for (i, (nid, name)) in entries.iter().enumerate() {
        let e = db + i * 12;
        img[e..e + 8].copy_from_slice(&nid.to_le_bytes());
        img[e + 8..e + 10].copy_from_slice(&(name_pos as u16).to_le_bytes());
        img[db + name_pos..db + name_pos + name.len()].copy_from_slice(name);
        name_pos += name.len();
    }

    img
}

fn populate_cas(
    cas: &Path,
    ref_name: &str,
    files: &[(&str, &[u8])],
    sidecars: &[(&str, &[u8])],
) -> ([u8; 32], Vec<[u8; 32]>) {
    let store = CasStore::open_or_create(cas).unwrap();
    let mut entries = Vec::with_capacity(files.len());
    let mut digests = Vec::with_capacity(files.len());

    for (name, data) in files {
        let digest = compute_verity(data);
        let mut wire = Vec::new();
        proto::send_object_stream(
            &mut wire,
            &digest,
            &mut &data[..],
            data.len() as u64,
        )
        .unwrap();
        let mut cur = wire.as_slice();
        let (_, p) = proto::read_frame(&mut cur, 1024).unwrap().unwrap();
        let (_, size, enc) = proto::decode_obj_start(&p).unwrap();
        composefs_sync::write_verified_object(
            &store,
            &digest,
            size,
            enc,
            &mut cur,
            ObjectWriteMode::SealVerity {
                require_verity: false,
            },
        )
            .unwrap();
        digests.push(digest);
        entries.push((*name, data.len() as u64));
    }

    let erofs_inputs: Vec<(&str, &[u8; 32], u64)> = entries
        .iter()
        .zip(&digests)
        .map(|((name, sz), d)| (*name, d, *sz))
        .collect();
    let erofs = build_minimal_erofs(&erofs_inputs);
    let erofs_digest = compute_verity(&erofs);

    let sc = sidecars
        .iter()
        .map(|(suffix, data)| proto::Sidecar {
            suffix: (*suffix).to_owned(),
            data: data.to_vec(),
        })
        .collect();

    let bundle = RefBundle {
        digest: erofs_digest,
        erofs,
        sidecars: sc,
    };
    store
        .commit_ref_and_sidecars(
            ref_name,
            &bundle,
            ObjectWriteMode::SealVerity {
                require_verity: false,
            },
        )
        .unwrap();
    (erofs_digest, digests)
}

fn build_rsa_cert_and_esl() -> (RsaPrivateKey, String, Vec<u8>, Vec<u8>, Vec<u8>) {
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
    let spki_der = spki.to_der().unwrap();
    let key_id = hex::encode(&Sha256::digest(&spki_der)[..8]);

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
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        base64::engine::general_purpose::STANDARD.encode(&cert_der)
    );

    // UEFI Signature List payload prefixed with 4-byte EFI attributes.
    const EFI_CERT_X509_GUID: [u8; 16] = [
        0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0,
        0x72,
    ];
    let sig_size = (16 + cert_der.len()) as u32;
    let list_size = 28 + sig_size;
    let mut efi_var = vec![6, 0, 0, 0];
    efi_var.extend_from_slice(&EFI_CERT_X509_GUID);
    efi_var.extend_from_slice(&list_size.to_le_bytes());
    efi_var.extend_from_slice(&0u32.to_le_bytes());
    efi_var.extend_from_slice(&sig_size.to_le_bytes());
    efi_var.extend_from_slice(&[0u8; 16]); // owner GUID
    efi_var.extend_from_slice(&cert_der);

    (priv_key, key_id, cert_der, pem.into_bytes(), efi_var)
}

struct XinetdServer {
    addr: String,
    stop: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
    children: Arc<Mutex<Vec<std::process::Child>>>,
}

impl XinetdServer {
    fn spawn_tcp(cas: &Path, extra_args: &[&str]) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = format!("tcp://{}", listener.local_addr().unwrap());
        listener.set_nonblocking(true).unwrap();
        Self::spawn_loop(addr, cas, extra_args, move || {
            listener.accept().map(|(s, _)| {
                s.set_nonblocking(false).unwrap();
                let r: OwnedFd = s.try_clone().unwrap().into();
                let w: OwnedFd = s.into();
                (r, w)
            })
        })
    }

    fn spawn_unix(sock_path: &Path, cas: &Path, extra_args: &[&str]) -> Self {
        let listener = UnixListener::bind(sock_path).unwrap();
        let addr = format!("unix://{}", sock_path.display());
        listener.set_nonblocking(true).unwrap();
        Self::spawn_loop(addr, cas, extra_args, move || {
            listener.accept().map(|(s, _)| {
                s.set_nonblocking(false).unwrap();
                let r: OwnedFd = s.try_clone().unwrap().into();
                let w: OwnedFd = s.into();
                (r, w)
            })
        })
    }

    fn spawn_loop<F>(
        addr: String,
        cas: &Path,
        extra_args: &[&str],
        mut accept_fn: F,
    ) -> Self
    where
        F: FnMut() -> std::io::Result<(OwnedFd, OwnedFd)> + Send + 'static,
    {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let cas = cas.to_path_buf();
        let extra: Vec<String> = extra_args.iter().map(|s| (*s).to_owned()).collect();
        let children = Arc::new(Mutex::new(Vec::new()));
        let children_clone = Arc::clone(&children);

        let accept_thread = std::thread::spawn(move || {
            while !stop_clone.load(Ordering::Relaxed) {
                match accept_fn() {
                    Ok((fd_in, fd_out)) => {
                        let child = Command::new(BIN)
                            .env("CFS_CAS", &cas)
                            .arg("serve")
                            .args(&extra)
                            .stdin(Stdio::from(fd_in))
                            .stdout(Stdio::from(fd_out))
                            .stderr(Stdio::piped())
                            .spawn()
                            .unwrap();
                        children_clone.lock().unwrap().push(child);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            stop,
            accept_thread: Some(accept_thread),
            children,
        }
    }

    fn shutdown_and_assert_ok(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(jh) = self.accept_thread.take() {
            jh.join().unwrap();
        }
        let mut list = self.children.lock().unwrap();
        assert!(!list.is_empty(), "expected at least one stdio serve child");
        for child in list.drain(..) {
            let out = child.wait_with_output().unwrap();
            assert!(
                out.status.success(),
                "cfs-sync serve stdio child failed ({}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}

impl Drop for XinetdServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(jh) = self.accept_thread.take() {
            let _ = jh.join();
        }
        let mut list = self.children.lock().unwrap();
        for mut child in list.drain(..) {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[test]
fn verity_hasher_matches_vectors() {
    assert_eq!(
        hex::encode(compute_verity(b"hello world")),
        "1e2eaa4202d750a41174ee454970b92c1bc2f925b1e35076d8c7d5f56362ba64"
    );

    // Multi-level Merkle tree (> 128 * 4096 = 524_288 bytes) streaming vs one-shot.
    const BLOCK_SIZE: usize = FsVerityHasher::<Sha256HashValue>::BLOCK_SIZE;
    for size in [0usize, 1, BLOCK_SIZE - 1, BLOCK_SIZE, BLOCK_SIZE + 1, 600_000] {
        let data: Vec<u8> = (0..size).map(|i| (i.wrapping_mul(17) ^ (i >> 3)) as u8).collect();
        let one_shot = compute_verity(&data);
        let mut inc = FsVerityHasher::<Sha256HashValue>::new();
        for chunk in data.chunks(137) {
            inc.write_all(chunk).unwrap();
        }
        assert_eq!(<[u8; 32]>::from(inc.digest()), one_shot, "mismatch at size {size}");
    }
}

#[test]
fn ed25519_sig_verification_pull_and_push() {
    let tmp = tempfile::tempdir().unwrap();
    let src_cas = tmp.path().join("src-cas");
    let pull_cas = tmp.path().join("pull-cas");
    let push_cas = tmp.path().join("push-cas");

    let payload = b"signed-erofs-object-".repeat(400);
    let (_, digests) = populate_cas(&src_cas, "signed.erofs", &[("payload", &payload)], &[]);

    let erofs_bytes = fs::read(src_cas.join("images/refs/signed.erofs")).unwrap();
    let erofs_digest = compute_verity(&erofs_bytes);
    assert_eq!(collect_objects(&erofs_bytes).unwrap().into_iter().collect::<Vec<_>>(), digests);

    let signing_key = SigningKey::generate(&mut OsRng);
    let pub_raw = signing_key.verifying_key().to_bytes();
    let pub_id = cfs_sig::verify::public_key_id(&pub_raw);
    let wrong_key = SigningKey::generate(&mut OsRng);
    let wrong_raw = wrong_key.verifying_key().to_bytes();
    let wrong_id = cfs_sig::verify::public_key_id(&wrong_raw);
    let sig_bytes = signing_key.sign(&erofs_digest).to_bytes();
    let sig_name = format!("signed.erofs.{pub_id}.sig");

    fs::write(src_cas.join("images/refs").join(&sig_name), sig_bytes).unwrap();

    let src_srv = XinetdServer::spawn_tcp(&src_cas, &[]);

    // Untrusted key (wrong key installed in trust dir) rejects before creating images/refs.
    fs::create_dir_all(pull_cas.join("trust")).unwrap();
    fs::write(pull_cas.join("trust").join(&wrong_id), wrong_raw).unwrap();
    let wrong_pull = Command::new(BIN)
        .env("CFS_CAS", &pull_cas)
        .args(["pull", &format!("{}/signed.erofs", src_srv.addr)])
        .output()
        .unwrap();
    assert!(!wrong_pull.status.success());
    assert!(!pull_cas.join("images/refs/signed.erofs").exists());

    // Valid key in <cas>/trust/<key-id> pulls and preserves .<key-id>.sig.
    fs::write(pull_cas.join("trust").join(&pub_id), pub_raw).unwrap();
    let ok_pull = Command::new(BIN)
        .env("CFS_CAS", &pull_cas)
        .args(["pull", &format!("{}/signed.erofs", src_srv.addr)])
        .output()
        .unwrap();
    assert!(
        ok_pull.status.success(),
        "ed25519 pull failed: {}",
        String::from_utf8_lossy(&ok_pull.stderr)
    );
    src_srv.shutdown_and_assert_ok();
    assert_eq!(
        fs::read(pull_cas.join("images/refs").join(&sig_name)).unwrap(),
        sig_bytes
    );

    // Push server trusting only wrong key rejects; trusting signer key accepts.
    fs::create_dir_all(push_cas.join("trust")).unwrap();
    fs::write(push_cas.join("trust").join(&wrong_id), wrong_raw).unwrap();
    let push_bad_srv = XinetdServer::spawn_tcp(&push_cas, &["--allow-push"]);
    let fail_push = Command::new(BIN)
        .env("CFS_CAS", &src_cas)
        .args(["push", &format!("{}/signed.erofs", push_bad_srv.addr)])
        .output()
        .unwrap();
    assert!(!fail_push.status.success());
    assert!(!push_cas.join("images").exists());
    push_bad_srv.shutdown_and_assert_ok();

    fs::write(push_cas.join("trust").join(&pub_id), pub_raw).unwrap();
    let push_ok_srv = XinetdServer::spawn_tcp(&push_cas, &["--allow-push"]);
    let ok_push = Command::new(BIN)
        .env("CFS_CAS", &src_cas)
        .args(["push", &format!("{}/signed.erofs", push_ok_srv.addr)])
        .output()
        .unwrap();
    assert!(
        ok_push.status.success(),
        "ed25519 push failed: {}",
        String::from_utf8_lossy(&ok_push.stderr)
    );
    push_ok_srv.shutdown_and_assert_ok();
    assert!(push_cas.join("images/refs/signed.erofs").exists());
}

#[test]
fn rsa_x509_der_and_pem_trust_dir_verification() {
    let tmp = tempfile::tempdir().unwrap();
    let src_cas = tmp.path().join("src-cas");

    let (priv_key, key_id, cert_der, cert_pem, _efi_db_var) = build_rsa_cert_and_esl();
    let (_other_key, other_id, other_der, _, _) = build_rsa_cert_and_esl();

    let payload = b"rsa-x509-signed-object-".repeat(300);
    populate_cas(&src_cas, "slot.erofs", &[("slot.bin", &payload)], &[]);
    let erofs = fs::read(src_cas.join("images/refs/slot.erofs")).unwrap();
    let digest = compute_verity(&erofs);
    let signed_digest = Sha256::digest(digest);
    let rsa_sig = priv_key
        .sign(Pkcs1v15Sign::new::<Sha256>(), &signed_digest)
        .unwrap();
    let sig_name = format!("slot.erofs.{key_id}.sig");
    fs::write(src_cas.join("images/refs").join(&sig_name), &rsa_sig).unwrap();

    let src_srv = XinetdServer::spawn_tcp(&src_cas, &[]);

    // Wrong cert in trust dir fails cleanly before writing images.
    let bad_cas = tmp.path().join("bad-cas");
    fs::create_dir_all(bad_cas.join("trust")).unwrap();
    fs::write(bad_cas.join("trust").join(&other_id), &other_der).unwrap();
    let bad_out = Command::new(BIN)
        .env("CFS_CAS", &bad_cas)
        .args(["pull", &format!("{}/slot.erofs", src_srv.addr)])
        .output()
        .unwrap();
    assert!(!bad_out.status.success());
    assert!(!bad_cas.join("images").exists());

    // DER cert verification succeeds and preserves .<key-id>.sig.
    let der_cas = tmp.path().join("der-cas");
    fs::create_dir_all(der_cas.join("trust")).unwrap();
    fs::write(der_cas.join("trust").join(&key_id), &cert_der).unwrap();
    let der_out = Command::new(BIN)
        .env("CFS_CAS", &der_cas)
        .args(["pull", &format!("{}/slot.erofs", src_srv.addr)])
        .output()
        .unwrap();
    assert!(
        der_out.status.success(),
        "DER cert pull failed: {}",
        String::from_utf8_lossy(&der_out.stderr)
    );
    assert_eq!(
        fs::read(der_cas.join("images/refs").join(&sig_name)).unwrap(),
        rsa_sig
    );

    // PEM cert verification succeeds too.
    let pem_cas = tmp.path().join("pem-cas");
    fs::create_dir_all(pem_cas.join("trust")).unwrap();
    fs::write(pem_cas.join("trust").join(&key_id), &cert_pem).unwrap();
    let pem_out = Command::new(BIN)
        .env("CFS_CAS", &pem_cas)
        .args(["pull", &format!("{}/slot.erofs", src_srv.addr)])
        .output()
        .unwrap();
    assert!(
        pem_out.status.success(),
        "PEM cert pull failed: {}",
        String::from_utf8_lossy(&pem_out.stderr)
    );
    assert!(pem_cas.join("images/refs/slot.erofs").exists());
    src_srv.shutdown_and_assert_ok();
}

#[test]
fn corrupt_stream_rejected_and_existing_readonly_object_never_overwritten() {
    let tmp = tempfile::tempdir().unwrap();
    let cas = tmp.path().join("cas");
    let store = CasStore::open_or_create(&cas).unwrap();

    let good = b"authentic composefs object contents\n".repeat(200);
    let expected = compute_verity(&good);

    let mut bad = good.clone();
    bad[500] ^= 0xFF;
    let mut wire = Vec::new();
    proto::send_object_stream(
        &mut wire,
        &expected,
        &mut bad.as_slice(),
        bad.len() as u64,
    )
    .unwrap();
    let mut cur = wire.as_slice();
    let (kind, payload) = proto::read_frame(&mut cur, 1024).unwrap().unwrap();
    assert_eq!(kind, proto::MSG_OBJ_START);
    let (_, size, enc) = proto::decode_obj_start(&payload).unwrap();
    assert_eq!(enc, ENC_RAW);
    let err = composefs_sync::write_verified_object(
        &store,
        &expected,
        size,
        enc,
        &mut cur,
        ObjectWriteMode::SealVerity {
            require_verity: false,
        },
    )
        .unwrap_err();
    assert!(err.to_string().contains("digest mismatch"), "unexpected err: {err:#}");

    let obj_path = cas.join("objects").join(digest_to_object_pathname(&expected));
    assert!(!obj_path.exists());
    let subdir = obj_path.parent().unwrap();
    assert_eq!(fs::read_dir(subdir).unwrap().count(), 0);

    // Unsupported non-raw encodings (e.g. legacy zstd=1) are rejected at framing decode.
    assert!(proto::decode_obj_start(&proto::encode_obj_start(&expected, 128, 1)).is_err());

    let mut bomb_wire = Vec::new();
    proto::send_object_stream(
        &mut bomb_wire,
        &expected,
        &mut good.as_slice(),
        good.len() as u64,
    )
    .unwrap();
    let mut bomb_cur = bomb_wire.as_slice();
    let _ = proto::read_frame(&mut bomb_cur, 1024).unwrap().unwrap();
    let bomb_err = composefs_sync::write_verified_object(
        &store,
        &expected,
        128,
        ENC_RAW,
        &mut bomb_cur,
        ObjectWriteMode::SealVerity {
            require_verity: false,
        },
    )
        .unwrap_err();
    assert!(
        bomb_err.to_string().contains("receiving CAS object"),
        "unexpected err: {bomb_err:#}"
    );
    assert_eq!(fs::read_dir(subdir).unwrap().count(), 0);

    let mut good_wire = Vec::new();
    proto::send_object_stream(
        &mut good_wire,
        &expected,
        &mut good.as_slice(),
        good.len() as u64,
    )
    .unwrap();
    let mut good_cur = good_wire.as_slice();
    let _ = proto::read_frame(&mut good_cur, 1024).unwrap().unwrap();
    assert!(
        composefs_sync::write_verified_object(
            &store,
            &expected,
            good.len() as u64,
            ENC_RAW,
            &mut good_cur,
            ObjectWriteMode::SealVerity {
                require_verity: false,
            },
        )
        .unwrap()
    );
    let meta1 = fs::metadata(&obj_path).unwrap();
    assert_eq!(meta1.permissions().mode() & 0o777, 0o444);

    let mut dup_cur = good_wire.as_slice();
    let _ = proto::read_frame(&mut dup_cur, 1024).unwrap().unwrap();
    assert!(
        !composefs_sync::write_verified_object(
            &store,
            &expected,
            good.len() as u64,
            ENC_RAW,
            &mut dup_cur,
            ObjectWriteMode::SealVerity {
                require_verity: false,
            },
        )
        .unwrap()
    );
    assert_eq!(fs::metadata(&obj_path).unwrap().ino(), meta1.ino());
}

#[test]
fn xinetd_stdio_unix_and_tcp_serve_pull_and_push() {
    let tmp = tempfile::tempdir().unwrap();
    let src_cas = tmp.path().join("src-cas");
    populate_cas(&src_cas, "activated.erofs", &[("file.bin", &vec![9u8; 8192])], &[]);

    let sock_path = tmp.path().join("sync.sock");
    let unix_server = XinetdServer::spawn_unix(&sock_path, &src_cas, &[]);

    for dst_name in ["dst-u1", "dst-u2"] {
        let dst = tmp.path().join(dst_name);
        let out = Command::new(BIN)
            .env("CFS_CAS", &dst)
            .args(["pull", "--unverified", "--remote", &unix_server.addr, "activated.erofs"])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "unix pull {dst_name} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(dst.join("images/refs/activated.erofs").exists());
    }
    unix_server.shutdown_and_assert_ok();

    let tcp_cas = tmp.path().join("tcp-cas");
    let tcp_server = XinetdServer::spawn_tcp(&tcp_cas, &["--allow-push", "--unverified"]);

    let push_out = Command::new(BIN)
        .env("CFS_CAS", &src_cas)
        .args(["push", &format!("{}/activated.erofs", tcp_server.addr)])
        .output()
        .unwrap();
    assert!(
        push_out.status.success(),
        "tcp push failed: {}",
        String::from_utf8_lossy(&push_out.stderr)
    );

    let dst_tcp = tmp.path().join("dst-tcp");
    let pull_out = Command::new(BIN)
        .env("CFS_CAS", &dst_tcp)
        .args(["pull", "--unverified", &format!("{}/activated.erofs", tcp_server.addr)])
        .output()
        .unwrap();
    assert!(
        pull_out.status.success(),
        "tcp pull failed: {}",
        String::from_utf8_lossy(&pull_out.stderr)
    );
    assert!(dst_tcp.join("images/refs/activated.erofs").exists());
    tcp_server.shutdown_and_assert_ok();
}

#[test]
fn unverified_mode_skips_verity_and_conflicts_with_require_verity() {
    let tmp = tempfile::tempdir().unwrap();
    let src_cas = tmp.path().join("src-cas");
    let pull_cas = tmp.path().join("pull-cas");
    let push_cas = tmp.path().join("push-cas");

    let payload = b"unverified mode payload checking userspace digest\n".repeat(120);
    let (_, digests) = populate_cas(&src_cas, "fast.erofs", &[("fast.bin", &payload)], &[]);
    let obj_rel = digest_to_object_pathname(&digests[0]);

    let pull_srv = XinetdServer::spawn_tcp(&src_cas, &[]);
    // Single-flag `--unverified` skips both signature check and kernel fs-verity/fsync.
    let pull_out = Command::new(BIN)
        .env("CFS_CAS", &pull_cas)
        .args([
            "pull",
            "--unverified",
            &format!("{}/fast.erofs", pull_srv.addr),
        ])
        .output()
        .unwrap();
    assert!(
        pull_out.status.success(),
        "unverified fast pull failed: {}",
        String::from_utf8_lossy(&pull_out.stderr)
    );
    pull_srv.shutdown_and_assert_ok();
    assert!(pull_cas.join("images/refs/fast.erofs").exists());

    let pulled_obj = pull_cas.join("objects").join(&obj_rel);
    assert_eq!(
        fs::metadata(&pulled_obj).unwrap().permissions().mode() & 0o777,
        0o444
    );
    let pulled_file = fs::File::open(&pulled_obj).unwrap();
    match measure_verity::<Sha256HashValue>(&pulled_file) {
        Err(MeasureVerityError::VerityMissing) => {}
        Err(ref e) if is_verity_unsupported_measure(e) => {}
        other => panic!("unexpected verity state on pulled object: {other:?}"),
    }

    let pulled_erofs = fs::File::open(pull_cas.join("images/refs/fast.erofs")).unwrap();
    match measure_verity::<Sha256HashValue>(&pulled_erofs) {
        Err(MeasureVerityError::VerityMissing) => {}
        Err(ref e) if is_verity_unsupported_measure(e) => {}
        other => panic!("unexpected verity state on pulled erofs: {other:?}"),
    }

    // Corrupt objects must still fail userspace digest verification under --unverified.
    let mut bad = payload.clone();
    bad[0] ^= 0xff;
    let mut bad_wire = Vec::new();
    proto::send_object_stream(
        &mut bad_wire,
        &digests[0],
        &mut bad.as_slice(),
        bad.len() as u64,
    )
    .unwrap();
    let mut bad_cur = bad_wire.as_slice();
    let _ = proto::read_frame(&mut bad_cur, 1024).unwrap().unwrap();
    let pull_store = CasStore::open_existing(&pull_cas).unwrap();
    let corrupt_err = composefs_sync::write_verified_object(
        &pull_store,
        &digests[0],
        bad.len() as u64,
        ENC_RAW,
        &mut bad_cur,
        ObjectWriteMode::VerifyDigestOnly,
    )
    .unwrap_err();
    assert!(
        corrupt_err.to_string().contains("digest mismatch"),
        "unexpected corrupt err: {corrupt_err:#}"
    );

    // Push into a server running --unverified also skips kernel fs-verity.
    let push_srv = XinetdServer::spawn_tcp(&push_cas, &["--allow-push", "--unverified"]);
    let push_out = Command::new(BIN)
        .env("CFS_CAS", &src_cas)
        .args([
            "push",
            &format!("{}/fast.erofs", push_srv.addr),
        ])
        .output()
        .unwrap();
    assert!(
        push_out.status.success(),
        "unverified push failed: {}",
        String::from_utf8_lossy(&push_out.stderr)
    );
    push_srv.shutdown_and_assert_ok();
    let pushed_obj = push_cas.join("objects").join(&obj_rel);
    assert_eq!(
        fs::metadata(&pushed_obj).unwrap().permissions().mode() & 0o777,
        0o444
    );
    let pushed_file = fs::File::open(&pushed_obj).unwrap();
    match measure_verity::<Sha256HashValue>(&pushed_file) {
        Err(MeasureVerityError::VerityMissing) => {}
        Err(ref e) if is_verity_unsupported_measure(e) => {}
        other => panic!("unexpected verity state on pushed object: {other:?}"),
    }

    // CLI checks: --unverified conflicts with --require-verity and --verify, and --verify
    // overrides CFS_UNVERIFIED=1 / config unverified=true.
    for sub in ["serve", "pull"] {
        let mut args = vec![sub, "--unverified", "--require-verity"];
        if sub == "pull" {
            args.push("tcp://127.0.0.1:1/fast.erofs");
        }
        let conflict = Command::new(BIN).args(&args).output().unwrap();
        assert!(
            !conflict.status.success(),
            "{sub} --unverified --require-verity should fail"
        );

        let mut vargs = vec![sub, "--unverified", "--verify"];
        if sub == "pull" {
            vargs.push("tcp://127.0.0.1:1/fast.erofs");
        }
        let vconflict = Command::new(BIN).args(&vargs).output().unwrap();
        assert!(
            !vconflict.status.success(),
            "{sub} --unverified --verify should fail"
        );
    }

    let verify_override_cas = tmp.path().join("verify-override");
    fs::create_dir_all(&verify_override_cas).unwrap();
    fs::write(verify_override_cas.join("worker.conf"), "unverified = true\n").unwrap();
    let v_srv = XinetdServer::spawn_tcp(&src_cas, &[]);
    let v_out = Command::new(BIN)
        .env("CFS_CAS", &verify_override_cas)
        .env("CFS_UNVERIFIED", "1")
        .args(["pull", "--verify", &format!("{}/fast.erofs", v_srv.addr)])
        .output()
        .unwrap();
    v_srv.shutdown_and_assert_ok();
    assert!(
        !v_out.status.success(),
        "--verify must override CFS_UNVERIFIED=1 and config unverified=true"
    );
    assert!(
        !verify_override_cas.join("images/refs/fast.erofs").exists(),
        "unsigned image must not be committed when --verify is set"
    );
    for legacy_args in [
        vec!["serve", "--read-only"],
        vec!["serve", "--insecure"],
        vec!["serve", "--unsigned"],
        vec!["serve", "--stdio"],
        vec!["serve", "--verify-existing"],
        vec!["ls", "--prefix", "app", "tcp://127.0.0.1:1"],
        vec!["ls", "--rsh", "ssh", "tcp://127.0.0.1:1"],
        vec!["ls", "--remote-cas", "/tmp", "tcp://127.0.0.1:1"],
        vec!["ls", "--ssh-opt", "-q", "tcp://127.0.0.1:1"],
        vec!["pull", "--insecure", "tcp://127.0.0.1:1/fast.erofs"],
        vec!["pull", "--unsigned", "tcp://127.0.0.1:1/fast.erofs"],
        vec!["pull", "--pub-key", "AAAA", "tcp://127.0.0.1:1/fast.erofs"],
        vec!["pull", "--cert", "/tmp/x", "tcp://127.0.0.1:1/fast.erofs"],
        vec!["pull", "--verify-db", "tcp://127.0.0.1:1/fast.erofs"],
        vec!["pull", "--rsh", "ssh", "tcp://127.0.0.1:1/fast.erofs"],
        vec!["pull", "--remote-cas", "/tmp", "tcp://127.0.0.1:1/fast.erofs"],
        vec!["pull", "--ssh-opt", "-q", "tcp://127.0.0.1:1/fast.erofs"],
        vec!["pull", "--verify-existing", "tcp://127.0.0.1:1/fast.erofs"],
        vec!["push", "--next", "tcp://127.0.0.1:1/fast.erofs"],
        vec!["push", "--rsh", "ssh", "tcp://127.0.0.1:1/fast.erofs"],
        vec!["push", "--remote-cas", "/tmp", "tcp://127.0.0.1:1/fast.erofs"],
        vec!["push", "--ssh-opt", "-q", "tcp://127.0.0.1:1/fast.erofs"],
        vec!["sign", "--rsa-key", "/tmp/k", "--rsa-cert", "/tmp/c", "app"],
        vec!["sign", "--ed25519-key", "/tmp/k", "app"],
        vec!["unmount", "app"],
    ] {
        assert!(
            !Command::new(BIN).args(&legacy_args).output().unwrap().status.success(),
            "legacy args should fail: {legacy_args:?}"
        );
    }
}

#[test]
fn parses_remote_targets() {
    assert_eq!(
        RemoteTarget::parse(Some("ssh://builder@host.example:2222"), None).unwrap(),
        RemoteTarget::Ssh {
            destination: "builder@host.example".into(),
            port: Some(2222),
            remote_cmd: None,
            ssh_cmd: None,
        }
    );
    assert_eq!(
        RemoteTarget::parse(Some("ssh://cfs@host.example:15022"), None)
            .unwrap()
            .with_ssh_cmd(Some("ssh -i /tmp/key".into())),
        RemoteTarget::Ssh {
            destination: "cfs@host.example".into(),
            port: Some(15022),
            remote_cmd: None,
            ssh_cmd: Some("ssh -i /tmp/key".into()),
        }
    );
    assert_eq!(
        RemoteTarget::parse(Some("mux:///run/mesh/mux.sock"), None)
            .unwrap()
            .with_ssh_cmd(Some("/home/ssh-mesh/bin/mesh".into())),
        RemoteTarget::Mux {
            path: "/run/mesh/mux.sock".into(),
            remote_cmd: None,
            mesh_cmd: Some("/home/ssh-mesh/bin/mesh".into()),
        }
    );
    assert_eq!(
        RemoteTarget::parse(Some("ssh://[::1]:2200"), Some("CFS_CAS=/nix/var/cfs cfs-sync serve".into())).unwrap(),
        RemoteTarget::Ssh {
            destination: "::1".into(),
            port: Some(2200),
            remote_cmd: Some("CFS_CAS=/nix/var/cfs cfs-sync serve".into()),
            ssh_cmd: None,
        }
    );
    assert_eq!(
        RemoteTarget::parse(Some("unix:///run/cfs.sock"), None).unwrap(),
        RemoteTarget::Unix("/run/cfs.sock".into())
    );
    assert_eq!(
        RemoteTarget::parse(Some("tcp://127.0.0.1:7777"), None).unwrap(),
        RemoteTarget::Tcp("127.0.0.1:7777".into())
    );
}

#[test]
fn serve_is_read_only_by_default() {
    let tmp = tempfile::tempdir().unwrap();
    let src_cas = tmp.path().join("src");
    let dst_cas = tmp.path().join("dst");
    populate_cas(&src_cas, "ro.cfs", &[("data.bin", b"read-only-check-data")], &[]);

    let ro_srv = XinetdServer::spawn_tcp(&src_cas, &[]);
    let ro_push = Command::new(BIN)
        .env("CFS_CAS", &src_cas)
        .args(["push", &format!("{}/ro.cfs", ro_srv.addr)])
        .output()
        .unwrap();
    assert!(!ro_push.status.success(), "default serve should reject push");
    let err_msg = String::from_utf8_lossy(&ro_push.stderr);
    assert!(err_msg.contains("read-only"), "unexpected stderr: {err_msg}");
    ro_srv.shutdown_and_assert_ok();

    let rw_srv = XinetdServer::spawn_tcp(&dst_cas, &["--allow-push", "--unverified"]);
    let rw_push = Command::new(BIN)
        .env("CFS_CAS", &src_cas)
        .args(["push", &format!("{}/ro.cfs", rw_srv.addr)])
        .output()
        .unwrap();
    assert!(
        rw_push.status.success(),
        "--allow-push should succeed: {}",
        String::from_utf8_lossy(&rw_push.stderr)
    );
    rw_srv.shutdown_and_assert_ok();
    assert!(dst_cas.join("images/refs/ro.cfs").exists());
}

#[test]
fn pull_requires_signature_by_default() {
    let tmp = tempfile::tempdir().unwrap();
    let src_cas = tmp.path().join("src");
    let dst_cas = tmp.path().join("dst");

    populate_cas(&src_cas, "unsigned.cfs", &[("f.bin", b"unsigned-payload")], &[]);
    let src_srv = XinetdServer::spawn_tcp(&src_cas, &[]);

    // Without --unverified, pull rejects unsigned image and leaves dst_cas absent.
    let fail = Command::new(BIN)
        .env("CFS_CAS", &dst_cas)
        .args(["pull", &format!("{}/unsigned", src_srv.addr)])
        .output()
        .unwrap();
    assert!(!fail.status.success(), "unsigned pull must fail without --unverified");
    assert!(!dst_cas.exists());

    // Explicit --unverified succeeds and auto-creates default config file.
    let ok = Command::new(BIN)
        .env("CFS_CAS", &dst_cas)
        .args(["pull", "--unverified", &format!("{}/unsigned", src_srv.addr)])
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "--unverified pull failed: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    src_srv.shutdown_and_assert_ok();
    assert!(dst_cas.join("images/refs/unsigned.cfs").exists());
    assert!(dst_cas.join("worker.conf").exists());
}

#[test]
fn self_contained_sign_and_verify_ed25519_and_rsa_keys() {
    let tmp = tempfile::tempdir().unwrap();
    let cas = tmp.path().join("cas");
    let keys_dir = tmp.path().join("keys");
    fs::create_dir_all(&keys_dir).unwrap();

    populate_cas(&cas, "app.cfs", &[("app.bin", &vec![0x33u8; 4096])], &[]);

    let (priv1, key_id1, cert_der1, cert_pem1, _efi_db1) = build_rsa_cert_and_esl();
    let (priv2, key_id2, _cert_der2, cert_pem2, _efi_db2) = build_rsa_cert_and_esl();
    let pkcs8_pem1 = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        base64::engine::general_purpose::STANDARD.encode(priv1.to_pkcs8_der().unwrap().as_bytes())
    );
    let pkcs1_pem2 = format!(
        "-----BEGIN RSA PRIVATE KEY-----\n{}\n-----END RSA PRIVATE KEY-----\n",
        base64::engine::general_purpose::STANDARD.encode(priv2.to_pkcs1_der().unwrap().as_bytes())
    );

    fs::write(keys_dir.join("rsa.key"), pkcs8_pem1).unwrap();
    fs::write(keys_dir.join("rsa.crt"), &cert_pem1).unwrap();
    let rot_dir = keys_dir.join(&key_id2);
    fs::create_dir_all(&rot_dir).unwrap();
    fs::write(rot_dir.join("rsa.key"), pkcs1_pem2).unwrap();
    fs::write(rot_dir.join("rsa.crt"), &cert_pem2).unwrap();

    let ed_key = SigningKey::generate(&mut OsRng);
    let ed_raw = ed_key.verifying_key().to_bytes();
    let ed_id = cfs_sig::verify::public_key_id(&ed_raw);
    fs::write(keys_dir.join("image_key.raw"), ed_key.to_bytes()).unwrap();

    let ed_rot = SigningKey::generate(&mut OsRng);
    let ed_rot_raw = ed_rot.verifying_key().to_bytes();
    let ed_rot_id = cfs_sig::verify::public_key_id(&ed_rot_raw);
    let ed_rot_dir = keys_dir.join(&ed_rot_id);
    fs::create_dir_all(&ed_rot_dir).unwrap();
    fs::write(ed_rot_dir.join("image_key.raw"), ed_rot.to_bytes()).unwrap();

    // Sign via `cfs-sync sign app --keys <keys_dir>`.
    let sign_out = Command::new(BIN)
        .env("CFS_CAS", &cas)
        .args(["sign", "app", "--keys"])
        .arg(&keys_dir)
        .output()
        .unwrap();
    assert!(
        sign_out.status.success(),
        "cfs-sync sign failed: {}",
        String::from_utf8_lossy(&sign_out.stderr)
    );
    assert!(cas.join(format!("images/refs/app.cfs.{key_id1}.sig")).exists());
    assert!(cas.join(format!("images/refs/app.cfs.{key_id2}.sig")).exists());
    assert!(cas.join(format!("images/refs/app.cfs.{ed_id}.sig")).exists());
    assert!(cas.join(format!("images/refs/app.cfs.{ed_rot_id}.sig")).exists());
    assert!(!cas.join("images/refs/app.cfs.sig").exists());

    // Verify each key individually when placed alone in <cas>/trust/<key-id>.
    let trust_dir = cas.join("trust");
    for (kid, bytes) in [
        (&key_id1, cert_der1.as_slice()),
        (&key_id2, cert_pem2.as_slice()),
        (&ed_id, ed_raw.as_slice()),
        (&ed_rot_id, ed_rot_raw.as_slice()),
    ] {
        let _ = fs::remove_dir_all(&trust_dir);
        fs::create_dir_all(&trust_dir).unwrap();
        fs::write(trust_dir.join(kid), bytes).unwrap();
        let v = Command::new(BIN)
            .env("CFS_CAS", &cas)
            .args(["verify", "app"])
            .output()
            .unwrap();
        assert!(
            v.status.success(),
            "verify with key {kid} failed: {}",
            String::from_utf8_lossy(&v.stderr)
        );
    }
}

#[test]
fn config_defaults_and_multi_builder_digest_match() {
    let tmp = tempfile::tempdir().unwrap();
    let b1_cas = tmp.path().join("b1-cas");
    let b2_cas = tmp.path().join("b2-cas");
    let worker_match = tmp.path().join("worker-match");
    let worker_mismatch = tmp.path().join("worker-mismatch");

    let payload = b"deterministic-erofs-object\n".repeat(250);
    let (digest1, _) = populate_cas(&b1_cas, "app.cfs", &[("app.bin", &payload)], &[]);
    let (digest2, _) = populate_cas(&b2_cas, "app.cfs", &[("app.bin", &payload)], &[]);
    assert_eq!(digest1, digest2);

    let key1 = SigningKey::generate(&mut OsRng);
    let key2 = SigningKey::generate(&mut OsRng);
    let raw1 = key1.verifying_key().to_bytes();
    let raw2 = key2.verifying_key().to_bytes();
    let id1 = cfs_sig::verify::public_key_id(&raw1);
    let id2 = cfs_sig::verify::public_key_id(&raw2);
    fs::write(b1_cas.join(format!("images/refs/app.cfs.{id1}.sig")), key1.sign(&digest1).to_bytes()).unwrap();
    fs::write(b2_cas.join(format!("images/refs/app.cfs.{id2}.sig")), key2.sign(&digest2).to_bytes()).unwrap();

    fs::create_dir_all(worker_match.join("trust")).unwrap();
    fs::write(worker_match.join("trust").join(&id1), raw1).unwrap();
    fs::write(worker_match.join("trust").join(&id2), raw2).unwrap();
    let cfg_text = "unverified = false\n";
    fs::write(worker_match.join("worker.conf"), cfg_text).unwrap();

    let l1 = XinetdServer::spawn_tcp(&b1_cas, &[]);
    let l2 = XinetdServer::spawn_tcp(&b2_cas, &[]);

    let t1 = format!("{}/app", l1.addr);
    let t2 = format!("{}/app", l2.addr);
    let ok = Command::new(BIN)
        .env("CFS_CAS", &worker_match)
        .args(["pull", &t1, &t2])
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "multi-builder matching pull failed: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(worker_match.join("images/refs/app.cfs").exists());
    l1.shutdown_and_assert_ok();
    l2.shutdown_and_assert_ok();

    // Mutate builder2 so both builders have valid signatures over DIFFERENT EROFS digests.
    let (digest2_bad, _) = populate_cas(&b2_cas, "app.cfs", &[("app.bin", b"tampered-build-data-payload")], &[]);
    assert_ne!(digest1, digest2_bad);
    fs::write(
        b2_cas.join(format!("images/refs/app.cfs.{id2}.sig")),
        key2.sign(&digest2_bad).to_bytes(),
    )
    .unwrap();

    let l1b = XinetdServer::spawn_tcp(&b1_cas, &[]);
    let l2b = XinetdServer::spawn_tcp(&b2_cas, &[]);

    fs::create_dir_all(worker_mismatch.join("trust")).unwrap();
    fs::write(worker_mismatch.join("trust").join(&id1), raw1).unwrap();
    fs::write(worker_mismatch.join("trust").join(&id2), raw2).unwrap();
    fs::write(worker_mismatch.join("worker.conf"), cfg_text).unwrap();
    let bad = Command::new(BIN)
        .env("CFS_CAS", &worker_mismatch)
        .args([
            "pull",
            &format!("{}/app", l1b.addr),
            &format!("{}/app", l2b.addr),
        ])
        .output()
        .unwrap();
    assert!(!bad.status.success(), "mismatched builders must be rejected");
    let bad_err = String::from_utf8_lossy(&bad.stderr);
    assert!(
        bad_err.contains("digest mismatch across builders"),
        "unexpected stderr: {bad_err}"
    );
    assert!(!worker_mismatch.join("images/refs/app.cfs").exists());
    l1b.shutdown_and_assert_ok();
    l2b.shutdown_and_assert_ok();
}

#[test]
fn serve_allow_push_verifies_signature_before_parsing_erofs() {
    use composefs_sync::store::{RefPayload, Sidecar};
    use std::io::Write;
    use std::net::TcpStream;

    let tmp = tempfile::tempdir().unwrap();
    let dst_cas = tmp.path().join("dst-cas");

    let trusted_key = SigningKey::generate(&mut OsRng);
    let trusted_raw = trusted_key.verifying_key().to_bytes();
    let trusted_id = cfs_sig::verify::public_key_id(&trusted_raw);
    let wrong_key = SigningKey::generate(&mut OsRng);
    let wrong_id = cfs_sig::verify::public_key_id(&wrong_key.verifying_key().to_bytes());
    fs::create_dir_all(dst_cas.join("trust")).unwrap();
    fs::write(dst_cas.join("trust").join(&trusted_id), trusted_raw).unwrap();

    let srv = XinetdServer::spawn_tcp(&dst_cas, &["--allow-push"]);
    let addr = srv.addr.strip_prefix("tcp://").unwrap();
    let mut stream = TcpStream::connect(addr).unwrap();
    let mut reader = stream.try_clone().unwrap();
    proto::client_handshake(&mut reader, &mut stream).unwrap();

    // Synthesize malformed non-EROFS payload with matching fs-verity digest so
    // `RefBundle::from_payload` passes and signature check races EROFS parsing.
    let garbage_erofs = b"not-a-valid-erofs-image".to_vec();
    let erofs_digest = compute_verity(&garbage_erofs);

    for sidecars in [
        vec![],
        vec![Sidecar {
            suffix: format!(".{wrong_id}.sig"),
            data: wrong_key.sign(&erofs_digest).to_bytes().to_vec(),
        }],
    ] {
        let frame = proto::encode_stage_ref(
            "bad.cfs",
            &RefPayload {
                erofs_digest,
                erofs: garbage_erofs.clone(),
                sidecars,
            },
        )
        .unwrap();
        proto::write_frame(&mut stream, proto::REQ_STAGE_REF, &frame).unwrap();
        stream.flush().unwrap();
        let (kind, resp) = proto::read_frame(&mut reader, proto::MAX_CONTROL_FRAME)
            .unwrap()
            .expect("expected RESP_ERROR frame");
        assert_eq!(kind, proto::RESP_ERROR);
        let (code, msg) = proto::decode_error(&resp).unwrap();
        assert_eq!(
            code,
            proto::ERR_VERIFY_FAILED,
            "expected ERR_VERIFY_FAILED before EROFS parse, got code={code} msg={msg:?}"
        );
    }

    proto::write_frame(&mut stream, proto::REQ_BYE, &[]).unwrap();
    stream.flush().unwrap();
    drop(stream);
    drop(reader);
    srv.shutdown_and_assert_ok();
    assert!(!dst_cas.join("images").exists());
}

#[test]
fn pull_next_and_slot_lifecycle_switch_rollback_promote() {
    let tmp = tempfile::tempdir().unwrap();
    let src_cas = tmp.path().join("src-cas");
    let dst_cas = tmp.path().join("dst-cas");
    fs::create_dir_all(&dst_cas).unwrap();

    let key = SigningKey::generate(&mut OsRng);
    let pub_raw = key.verifying_key().to_bytes();
    let key_id = cfs_sig::verify::public_key_id(&pub_raw);
    fs::create_dir_all(dst_cas.join("trust")).unwrap();
    fs::write(dst_cas.join("trust").join(&key_id), pub_raw).unwrap();

    let payload_v1 = b"ssh-mesh-v1-payload".repeat(200);
    let payload_v2 = b"ssh-mesh-v2-payload".repeat(200);
    let (d1, _) = populate_cas(
        &src_cas,
        "costinm/ssh-mesh/ssh-mesh-1.cfs",
        &[("mesh", &payload_v1)],
        &[],
    );
    fs::write(
        src_cas.join(format!("images/refs/costinm/ssh-mesh/ssh-mesh-1.cfs.{key_id}.sig")),
        key.sign(&d1).to_bytes(),
    )
    .unwrap();

    let (d2, _) = populate_cas(
        &src_cas,
        "costinm/ssh-mesh/ssh-mesh-2.cfs",
        &[("mesh", &payload_v2)],
        &[],
    );
    fs::write(
        src_cas.join(format!("images/refs/costinm/ssh-mesh/ssh-mesh-2.cfs.{key_id}.sig")),
        key.sign(&d2).to_bytes(),
    )
    .unwrap();

    let srv = XinetdServer::spawn_tcp(&src_cas, &["--unverified"]);

    let ls_out = Command::new(BIN)
        .env("CFS_CAS", &dst_cas)
        .args(["ls", &srv.addr, "costinm/ssh-mesh", "--json"])
        .output()
        .unwrap();
    assert!(
        ls_out.status.success(),
        "cfs-sync ls failed: {}",
        String::from_utf8_lossy(&ls_out.stderr)
    );
    let ls_stdout = String::from_utf8_lossy(&ls_out.stdout);
    assert!(ls_stdout.contains("costinm/ssh-mesh/ssh-mesh-1.cfs"), "{ls_stdout}");
    assert!(ls_stdout.contains("costinm/ssh-mesh/ssh-mesh-2.cfs"), "{ls_stdout}");
    assert!(ls_stdout.contains(&hex::encode(d1)), "{ls_stdout}");
    assert!(ls_stdout.contains(&hex::encode(d2)), "{ls_stdout}");

    let p1 = Command::new(BIN)
        .env("CFS_CAS", &dst_cas)
        .args([
            "pull",
            "--next",
            &format!("{}/costinm/ssh-mesh/ssh-mesh-1", srv.addr),
        ])
        .output()
        .unwrap();
    assert!(
        p1.status.success(),
        "pull --next v1 failed: {}",
        String::from_utf8_lossy(&p1.stderr)
    );
    assert!(String::from_utf8_lossy(&p1.stdout).contains("version=1"));

    let sw1 = Command::new(BIN)
        .env("CFS_CAS", &dst_cas)
        .args(["slot", "switch", "costinm/ssh-mesh/ssh-mesh"])
        .output()
        .unwrap();
    assert!(
        sw1.status.success(),
        "slot switch v1 failed: {}",
        String::from_utf8_lossy(&sw1.stderr)
    );

    let st1 = Command::new(BIN)
        .env("CFS_CAS", &dst_cas)
        .args(["slot", "status", "costinm/ssh-mesh/ssh-mesh", "--json"])
        .output()
        .unwrap();
    assert!(st1.status.success());
    let st1_json = String::from_utf8_lossy(&st1.stdout);
    assert!(st1_json.contains("\"app\":\"costinm/ssh-mesh/ssh-mesh\""));
    assert!(st1_json.contains("\"version\":1"));

    let p2 = Command::new(BIN)
        .env("CFS_CAS", &dst_cas)
        .args([
            "pull",
            "--next",
            &format!("{}/costinm/ssh-mesh/ssh-mesh-2", srv.addr),
        ])
        .output()
        .unwrap();
    assert!(
        p2.status.success(),
        "pull --next v2 failed: {}",
        String::from_utf8_lossy(&p2.stderr)
    );

    assert!(Command::new(BIN)
        .env("CFS_CAS", &dst_cas)
        .args(["slot", "switch", "costinm/ssh-mesh/ssh-mesh"])
        .status()
        .unwrap()
        .success());

    // Monotonic downgrade attempt via pull --next v1 (when v2 is active/staged) must fail.
    let downgrade = Command::new(BIN)
        .env("CFS_CAS", &dst_cas)
        .args([
            "pull",
            "--next",
            &format!("{}/costinm/ssh-mesh/ssh-mesh-1", srv.addr),
        ])
        .output()
        .unwrap();
    assert!(
        !downgrade.status.success(),
        "pull --next downgrade v1 below v2 must be rejected"
    );
    assert!(
        String::from_utf8_lossy(&downgrade.stderr).contains("downgrade"),
        "expected downgrade error, got: {}",
        String::from_utf8_lossy(&downgrade.stderr)
    );

    srv.shutdown_and_assert_ok();

    let rb = Command::new(BIN)
        .env("CFS_CAS", &dst_cas)
        .args(["slot", "rollback", "costinm/ssh-mesh/ssh-mesh"])
        .output()
        .unwrap();
    assert!(rb.status.success());
    assert!(String::from_utf8_lossy(&rb.stdout).contains("version=1"));

    assert!(Command::new(BIN)
        .env("CFS_CAS", &dst_cas)
        .args(["slot", "switch", "costinm/ssh-mesh/ssh-mesh"])
        .status()
        .unwrap()
        .success());

    let prom = Command::new(BIN)
        .env("CFS_CAS", &dst_cas)
        .args(["slot", "promote", "costinm/ssh-mesh/ssh-mesh"])
        .output()
        .unwrap();
    assert!(
        prom.status.success(),
        "slot promote failed: {}",
        String::from_utf8_lossy(&prom.stderr)
    );
    let prom_out = String::from_utf8_lossy(&prom.stdout);
    assert!(prom_out.contains("version=2"));
    assert!(prom_out.contains("cleared_next=true"));
    assert!(prom_out.contains("costinm/ssh-mesh/ssh-mesh-1.cfs"));

    let refs_sub = dst_cas.join("images/refs/costinm/ssh-mesh");
    assert!(!refs_sub.join("ssh-mesh-1.cfs").exists());
    assert!(!refs_sub.join(format!("ssh-mesh-1.cfs.{key_id}.sig")).exists());
    assert!(refs_sub.join(format!("ssh-mesh-2.cfs.{key_id}.sig")).is_file());
    assert_eq!(
        fs::read_link(refs_sub.join("ssh-mesh.cfs")).unwrap(),
        Path::new("ssh-mesh-2.cfs")
    );
    assert_eq!(
        fs::read_link(refs_sub.join("ssh-mesh-stable.cfs")).unwrap(),
        Path::new("ssh-mesh-2.cfs")
    );
}

#[test]
fn default_sign_keys_from_home_replaces_builder_sig_and_drops_flag() {
    let tmp = tempfile::tempdir().unwrap();
    let cas = tmp.path().join("cas");
    let home = tmp.path().join("home");
    let signing_dir = home.join(".config/cfs/keys");
    fs::create_dir_all(&signing_dir).unwrap();

    populate_cas(&cas, "app.cfs", &[("app.bin", &vec![0x44u8; 4096])], &[]);
    // Pre-existing legacy signature file that should be replaced automatically.
    fs::write(cas.join("images/refs/app.cfs.sig"), b"stale-builder-sig").unwrap();

    let (priv_key, key_id, _cert_der, cert_pem, _efi_db) = build_rsa_cert_and_esl();
    let pkcs8_pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        base64::engine::general_purpose::STANDARD.encode(priv_key.to_pkcs8_der().unwrap().as_bytes())
    );
    fs::write(signing_dir.join("rsa.key"), pkcs8_pem).unwrap();
    fs::write(signing_dir.join("rsa.crt"), &cert_pem).unwrap();

    // `--replace-sigs` flag must no longer be accepted.
    let old_flag = Command::new(BIN)
        .env("HOME", &home)
        .env_remove("XDG_CONFIG_HOME")
        .env("CFS_CAS", &cas)
        .args(["sign", "--replace-sigs", "app"])
        .output()
        .unwrap();
    assert!(!old_flag.status.success(), "--replace-sigs should be rejected");

    // Sign with zero `--keys` and zero `--replace-sigs`.
    let out = Command::new(BIN)
        .env("HOME", &home)
        .env_remove("XDG_CONFIG_HOME")
        .env("CFS_CAS", &cas)
        .args(["sign", "app"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "default home signing failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !cas.join("images/refs/app.cfs.sig").exists(),
        "stale legacy .sig should be removed automatically"
    );
    assert!(cas.join(format!("images/refs/app.cfs.{key_id}.sig")).exists());

    fs::create_dir_all(cas.join("trust")).unwrap();
    fs::write(cas.join("trust").join(&key_id), &cert_pem).unwrap();
    let verify = Command::new(BIN)
        .env("CFS_CAS", &cas)
        .args(["verify", "app"])
        .output()
        .unwrap();
    assert!(
        verify.status.success(),
        "verify after default sign failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );

    // Custom signing dir in ~/.config/cfs/signer.conf is used by `cfs-sync sign`,
    // while worker.conf rejects `sign_keys`.
    let custom_keys = tmp.path().join("custom-signer-keys");
    fs::create_dir_all(&custom_keys).unwrap();
    let custom_ed = SigningKey::generate(&mut OsRng);
    let custom_raw = custom_ed.verifying_key().to_bytes();
    let custom_kid = cfs_sig::verify::public_key_id(&custom_raw);
    fs::write(custom_keys.join("image_key.raw"), custom_ed.to_bytes()).unwrap();
    fs::write(
        home.join(".config/cfs/signer.conf"),
        format!("sign_keys = {}\n", custom_keys.display()),
    )
    .unwrap();
    let signer_out = Command::new(BIN)
        .env("HOME", &home)
        .env_remove("XDG_CONFIG_HOME")
        .env("CFS_CAS", &cas)
        .args(["sign", "app"])
        .output()
        .unwrap();
    assert!(
        signer_out.status.success(),
        "signer.conf sign failed: {}",
        String::from_utf8_lossy(&signer_out.stderr)
    );
    assert!(cas.join(format!("images/refs/app.cfs.{custom_kid}.sig")).exists());
    assert!(!cas.join(format!("images/refs/app.cfs.{key_id}.sig")).exists());

    fs::write(cas.join("worker.conf"), format!("sign_keys = {}\n", custom_keys.display())).unwrap();
    let bad_worker_cfg = Command::new(BIN)
        .env("HOME", &home)
        .env_remove("XDG_CONFIG_HOME")
        .env("CFS_CAS", &cas)
        .args(["pull", "tcp://127.0.0.1:1/app"])
        .output()
        .unwrap();
    assert!(!bad_worker_cfg.status.success());
    assert!(
        String::from_utf8_lossy(&bad_worker_cfg.stderr).contains("unknown config key"),
        "stderr: {}",
        String::from_utf8_lossy(&bad_worker_cfg.stderr)
    );
}

#[test]
fn sign_versioned_and_pull_next_unversioned_automate_numbering() {
    let tmp = tempfile::tempdir().unwrap();
    let signer_cas = tmp.path().join("signer-cas");
    let worker_cas = tmp.path().join("worker-cas");
    let home = tmp.path().join("home");
    let signing_dir = home.join(".config/cfs/keys");
    fs::create_dir_all(&signing_dir).unwrap();
    fs::create_dir_all(&worker_cas).unwrap();

    let (priv_key, key_id, _cert_der, cert_pem, _efi_db) = build_rsa_cert_and_esl();
    let pkcs8_pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        base64::engine::general_purpose::STANDARD.encode(priv_key.to_pkcs8_der().unwrap().as_bytes())
    );
    fs::write(signing_dir.join("rsa.key"), pkcs8_pem).unwrap();
    fs::write(signing_dir.join("rsa.crt"), &cert_pem).unwrap();

    // Builder builds unversioned `app.cfs` with legacy `.sig`; signer runs `sign --versioned app`.
    let builder_key = SigningKey::generate(&mut OsRng);
    let builder_raw = builder_key.verifying_key().to_bytes();
    let builder_id = cfs_sig::verify::public_key_id(&builder_raw);
    let (d1, _) = populate_cas(&signer_cas, "app.cfs", &[("bin", &vec![0x11u8; 4096])], &[]);
    fs::write(
        signer_cas.join("images/refs/app.cfs.sig"),
        builder_key.sign(&d1).to_bytes(),
    )
    .unwrap();

    let s1 = Command::new(BIN)
        .env("HOME", &home)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("CFS_SIGN_KEYS")
        .env("CFS_CAS", &signer_cas)
        .args(["sign", "--versioned", "app"])
        .output()
        .unwrap();
    assert!(
        s1.status.success(),
        "sign --versioned v1 failed: {}",
        String::from_utf8_lossy(&s1.stderr)
    );
    assert!(signer_cas.join(format!("images/refs/app-1.cfs.{key_id}.sig")).is_file());
    assert!(!signer_cas.join("images/refs/app.cfs.sig").exists());
    assert_eq!(
        fs::read_link(signer_cas.join("images/refs/app.cfs")).unwrap(),
        Path::new("app-1.cfs")
    );

    // Rebuild unversioned `app.cfs` and run `sign --versioned app` again -> app-2.cfs.
    let (d2, _) = populate_cas(&signer_cas, "app.cfs", &[("bin", &vec![0x22u8; 4096])], &[]);
    fs::write(
        signer_cas.join("images/refs/app.cfs.sig"),
        builder_key.sign(&d2).to_bytes(),
    )
    .unwrap();

    let s2 = Command::new(BIN)
        .env("HOME", &home)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("CFS_SIGN_KEYS")
        .env("CFS_CAS", &signer_cas)
        .args(["sign", "--versioned", "app"])
        .output()
        .unwrap();
    assert!(
        s2.status.success(),
        "sign --versioned v2 failed: {}",
        String::from_utf8_lossy(&s2.stderr)
    );
    assert!(signer_cas.join(format!("images/refs/app-2.cfs.{key_id}.sig")).is_file());
    assert!(!signer_cas.join("images/refs/app.cfs.sig").exists());
    assert_eq!(
        fs::read_link(signer_cas.join("images/refs/app.cfs")).unwrap(),
        Path::new("app-2.cfs")
    );

    // Worker pulls unversioned `srv/app` with `--next` twice, seeing automated local -1 then -2.
    fs::create_dir_all(worker_cas.join("trust")).unwrap();
    fs::write(worker_cas.join("trust").join(&builder_id), builder_raw).unwrap();

    let remote_cas = tmp.path().join("remote-unversioned-cas");
    let (rd1, _) = populate_cas(&remote_cas, "app.cfs", &[("bin", &vec![0x31u8; 4096])], &[]);
    fs::write(
        remote_cas.join(format!("images/refs/app.cfs.{builder_id}.sig")),
        builder_key.sign(&rd1).to_bytes(),
    )
    .unwrap();

    let srv1 = XinetdServer::spawn_tcp(&remote_cas, &["--unverified"]);
    let p1 = Command::new(BIN)
        .env("CFS_CAS", &worker_cas)
        .args(["pull", "--next", &format!("{}/app", srv1.addr)])
        .output()
        .unwrap();
    srv1.shutdown_and_assert_ok();
    assert!(
        p1.status.success(),
        "pull --next v1 failed: {}",
        String::from_utf8_lossy(&p1.stderr)
    );
    assert!(String::from_utf8_lossy(&p1.stdout).contains("version=1"));
    assert_eq!(
        fs::read_link(worker_cas.join("images/refs/app-next.cfs")).unwrap(),
        Path::new("app-1.cfs")
    );

    assert!(Command::new(BIN)
        .env("CFS_CAS", &worker_cas)
        .args(["slot", "switch", "app"])
        .status()
        .unwrap()
        .success());

    let (rd2, _) = populate_cas(&remote_cas, "app.cfs", &[("bin", &vec![0x32u8; 4096])], &[]);
    fs::write(
        remote_cas.join(format!("images/refs/app.cfs.{builder_id}.sig")),
        builder_key.sign(&rd2).to_bytes(),
    )
    .unwrap();

    let srv2 = XinetdServer::spawn_tcp(&remote_cas, &["--unverified"]);
    let p2 = Command::new(BIN)
        .env("CFS_CAS", &worker_cas)
        .args(["pull", "--next", &format!("{}/app", srv2.addr)])
        .output()
        .unwrap();
    srv2.shutdown_and_assert_ok();
    assert!(
        p2.status.success(),
        "pull --next v2 failed: {}",
        String::from_utf8_lossy(&p2.stderr)
    );
    assert!(String::from_utf8_lossy(&p2.stdout).contains("version=2"));
    assert_eq!(
        fs::read_link(worker_cas.join("images/refs/app.cfs")).unwrap(),
        Path::new("app-1.cfs")
    );
    assert_eq!(
        fs::read_link(worker_cas.join("images/refs/app-next.cfs")).unwrap(),
        Path::new("app-2.cfs")
    );

    assert!(Command::new(BIN)
        .env("CFS_CAS", &worker_cas)
        .args(["slot", "switch", "app"])
        .status()
        .unwrap()
        .success());
    let prom = Command::new(BIN)
        .env("CFS_CAS", &worker_cas)
        .args(["slot", "promote", "app"])
        .output()
        .unwrap();
    assert!(prom.status.success(), "{}", String::from_utf8_lossy(&prom.stderr));
    assert!(!worker_cas.join("images/refs/app-1.cfs").exists());
    assert!(worker_cas.join("images/refs/app-2.cfs").exists());
    assert_eq!(
        fs::read_link(worker_cas.join("images/refs/app-stable.cfs")).unwrap(),
        Path::new("app-2.cfs")
    );
}

#[test]
fn keygen_generates_keypair_signs_and_verifies() {
    let td = tempfile::tempdir().unwrap();
    let cas = td.path().join("cas");
    let keys_dir = td.path().join("keys");
    let home_dir = td.path().join("home");
    fs::create_dir_all(&home_dir).unwrap();
    populate_cas(&cas, "demo.cfs", &[("bin", &vec![0x42u8; 4096])], &[]);

    // Explicit directory keygen creates 0600 private + 0644 public key and prints key_id + install hint.
    let gen1 = Command::new(BIN)
        .args(["keygen", keys_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(gen1.status.success(), "{}", String::from_utf8_lossy(&gen1.stderr));
    let out1 = String::from_utf8_lossy(&gen1.stdout);
    assert!(out1.contains("key_id:  "), "missing key_id line: {out1}");
    assert!(out1.contains("/nix/var/cfs/trust/"), "missing trust install line: {out1}");
    let priv_path = keys_dir.join("image_key.raw");
    let pub_path = keys_dir.join("image_key.pub");
    assert_eq!(fs::metadata(&priv_path).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(fs::metadata(&pub_path).unwrap().permissions().mode() & 0o777, 0o644);
    let pub1 = fs::read_to_string(&pub_path).unwrap();

    // Re-running without --force fails; --force rotates the key.
    let gen_dup = Command::new(BIN)
        .args(["keygen", keys_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!gen_dup.status.success());
    let gen_force = Command::new(BIN)
        .args(["keygen", "--force", keys_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        gen_force.status.success(),
        "{}",
        String::from_utf8_lossy(&gen_force.stderr)
    );
    let pub2 = fs::read_to_string(&pub_path).unwrap();
    assert_ne!(pub1, pub2);
    let kid2 = cfs_sig::verify::ed25519_key_id_from_b64(&pub2).unwrap();

    // Sign with --keys, install pubkey at <cas>/trust/<key_id>, and verify.
    let sign = Command::new(BIN)
        .env("CFS_CAS", &cas)
        .args([
            "sign",
            "--keys",
            keys_dir.to_str().unwrap(),
            "demo",
        ])
        .output()
        .unwrap();
    assert!(sign.status.success(), "{}", String::from_utf8_lossy(&sign.stderr));
    fs::create_dir_all(cas.join("trust")).unwrap();
    fs::write(cas.join("trust").join(&kid2), &pub2).unwrap();
    let verify = Command::new(BIN)
        .env("CFS_CAS", &cas)
        .args(["verify", "demo"])
        .output()
        .unwrap();
    assert!(
        verify.status.success(),
        "{}",
        String::from_utf8_lossy(&verify.stderr)
    );

    // Default keygen directory ($HOME/.config/cfs/keys) is auto-discovered by `sign`.
    let default_gen = Command::new(BIN)
        .env("HOME", &home_dir)
        .env_remove("XDG_CONFIG_HOME")
        .args(["keygen"])
        .output()
        .unwrap();
    assert!(
        default_gen.status.success(),
        "{}",
        String::from_utf8_lossy(&default_gen.stderr)
    );
    assert!(home_dir.join(".config/cfs/keys/image_key.raw").is_file());
    let default_pub = home_dir.join(".config/cfs/keys/image_key.pub");
    let default_pub_text = fs::read_to_string(&default_pub).unwrap();
    let default_kid = cfs_sig::verify::ed25519_key_id_from_b64(&default_pub_text).unwrap();
    let default_sign = Command::new(BIN)
        .env("HOME", &home_dir)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("CFS_SIGN_KEYS")
        .env("CFS_CAS", &cas)
        .args(["sign", "demo"])
        .output()
        .unwrap();
    assert!(
        default_sign.status.success(),
        "{}",
        String::from_utf8_lossy(&default_sign.stderr)
    );
    fs::write(cas.join("trust").join(&default_kid), &default_pub_text).unwrap();
    let default_verify = Command::new(BIN)
        .env("CFS_CAS", &cas)
        .args(["verify", "demo"])
        .output()
        .unwrap();
    assert!(
        default_verify.status.success(),
        "{}",
        String::from_utf8_lossy(&default_verify.stderr)
    );

    // `ctl` is hidden from top-level --help, while `cfs-sync ctl --help` still works.
    let help = Command::new(BIN).arg("--help").output().unwrap();
    assert!(help.status.success());
    let help_out = String::from_utf8_lossy(&help.stdout);
    assert!(
        !help_out.lines().any(|l| l.trim_start().starts_with("ctl ")),
        "ctl should be hidden from top-level --help: {help_out}"
    );
    let ctl_help = Command::new(BIN).args(["ctl", "--help"]).output().unwrap();
    assert!(ctl_help.status.success());
}
