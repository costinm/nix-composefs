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
use composefs_sync::proto::{self, ENC_RAW, ENC_ZSTD};
use composefs_sync::store::{CasStore, RefBundle};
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
            false,
        )
        .unwrap();
        let mut cur = wire.as_slice();
        let (_, p) = proto::read_frame(&mut cur, 1024).unwrap().unwrap();
        let (_, size, enc) = proto::decode_obj_start(&p).unwrap();
        composefs_sync::write_verified_object(&store, &digest, size, enc, &mut cur, false, false)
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
    store.commit_ref_and_sidecars(ref_name, &bundle, false, false).unwrap();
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
                            .args(["--cas"])
                            .arg(&cas)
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
    let pub_key_b64 =
        base64::engine::general_purpose::STANDARD.encode(signing_key.verifying_key().as_bytes());
    let wrong_key = SigningKey::generate(&mut OsRng);
    let wrong_key_b64 =
        base64::engine::general_purpose::STANDARD.encode(wrong_key.verifying_key().as_bytes());
    let sig_bytes = signing_key.sign(&erofs_digest).to_bytes();

    fs::write(src_cas.join("images/refs/signed.erofs.sig"), sig_bytes).unwrap();

    let src_srv = XinetdServer::spawn_tcp(&src_cas, &[]);

    // Wrong key rejects before creating pull_cas.
    let wrong_pull = Command::new(BIN)
        .args(["--cas"])
        .arg(&pull_cas)
        .args(["pull", &src_srv.addr, "--image", "signed.erofs", "--pub-key", &wrong_key_b64])
        .output()
        .unwrap();
    assert!(!wrong_pull.status.success());
    assert!(!pull_cas.exists());

    // Valid key pulls and preserves .sig sidecar.
    let ok_pull = Command::new(BIN)
        .args(["--cas"])
        .arg(&pull_cas)
        .args(["pull", &src_srv.addr, "--image", "signed.erofs", "--pub-key", &pub_key_b64])
        .output()
        .unwrap();
    assert!(
        ok_pull.status.success(),
        "ed25519 pull failed: {}",
        String::from_utf8_lossy(&ok_pull.stderr)
    );
    src_srv.shutdown_and_assert_ok();
    assert_eq!(
        fs::read(pull_cas.join("images/refs/signed.erofs.sig")).unwrap(),
        sig_bytes
    );

    // Push server enforcing --pub-key rejects wrong key and accepts valid signature.
    let push_bad_srv = XinetdServer::spawn_tcp(&push_cas, &["--allow-push", "--pub-key", &wrong_key_b64]);
    let fail_push = Command::new(BIN)
        .args(["--cas"])
        .arg(&src_cas)
        .args(["push", &push_bad_srv.addr, "--image", "signed.erofs"])
        .output()
        .unwrap();
    assert!(!fail_push.status.success());
    assert!(!push_cas.exists());
    push_bad_srv.shutdown_and_assert_ok();

    let push_ok_srv = XinetdServer::spawn_tcp(&push_cas, &["--allow-push", "--pub-key", &pub_key_b64]);
    let ok_push = Command::new(BIN)
        .args(["--cas"])
        .arg(&src_cas)
        .args(["push", &push_ok_srv.addr, "--image", "signed.erofs"])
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
fn rsa_uefi_db_and_cert_verification() {
    let tmp = tempfile::tempdir().unwrap();
    let src_cas = tmp.path().join("src-cas");
    let efi_dir = tmp.path().join("efivars");
    fs::create_dir_all(&efi_dir).unwrap();

    let (priv_key, key_id, cert_der, cert_pem, efi_db_var) = build_rsa_cert_and_esl();
    let (other_key, _, other_der, _, _) = build_rsa_cert_and_esl();
    let _ = other_key;

    let der_path = tmp.path().join("db.der");
    let pem_path = tmp.path().join("db.pem");
    let wrong_der_path = tmp.path().join("wrong.der");
    fs::write(&der_path, &cert_der).unwrap();
    fs::write(&pem_path, &cert_pem).unwrap();
    fs::write(&wrong_der_path, &other_der).unwrap();
    fs::write(
        efi_dir.join("db-d719b2cb-3d3a-4596-a3bc-dad00e67656f"),
        &efi_db_var,
    )
    .unwrap();

    let payload = b"uefi-db-signed-object-".repeat(300);
    populate_cas(&src_cas, "slot.erofs", &[("slot.bin", &payload)], &[]);
    let erofs = fs::read(src_cas.join("images/refs/slot.erofs")).unwrap();
    let digest = compute_verity(&erofs);
    let signed_digest = Sha256::digest(digest);
    let db_sig = priv_key
        .sign(Pkcs1v15Sign::new::<Sha256>(), &signed_digest)
        .unwrap();
    let sig_name = format!("slot.erofs.{key_id}.db.sig");
    fs::write(src_cas.join("images/refs").join(&sig_name), &db_sig).unwrap();

    let src_srv = XinetdServer::spawn_tcp(&src_cas, &[]);

    // Wrong cert fails cleanly before writing CAS.
    let bad_cas = tmp.path().join("bad-cas");
    let bad_out = Command::new(BIN)
        .args(["--cas"])
        .arg(&bad_cas)
        .args(["pull", &src_srv.addr, "--image", "slot.erofs", "--cert"])
        .arg(&wrong_der_path)
        .output()
        .unwrap();
    assert!(!bad_out.status.success());
    assert!(!bad_cas.exists());

    // UEFI db ESL verification succeeds and carries .<key-id>.db.sig sidecar.
    let db_cas = tmp.path().join("db-cas");
    let db_out = Command::new(BIN)
        .args(["--cas"])
        .arg(&db_cas)
        .args([
            "pull",
            &src_srv.addr,
            "--image",
            "slot.erofs",
            "--verify-db",
            "--efi-path",
        ])
        .arg(&efi_dir)
        .output()
        .unwrap();
    assert!(
        db_out.status.success(),
        "verify-db pull failed: {}",
        String::from_utf8_lossy(&db_out.stderr)
    );
    assert_eq!(
        fs::read(db_cas.join("images/refs").join(&sig_name)).unwrap(),
        db_sig
    );

    // Explicit PEM cert verification succeeds too.
    let pem_cas = tmp.path().join("pem-cas");
    let pem_out = Command::new(BIN)
        .args(["--cas"])
        .arg(&pem_cas)
        .args(["pull", &src_srv.addr, "--image", "slot.erofs", "--cert"])
        .arg(&pem_path)
        .output()
        .unwrap();
    assert!(
        pem_out.status.success(),
        "pem cert pull failed: {}",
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
        true,
    )
    .unwrap();
    let mut cur = wire.as_slice();
    let (kind, payload) = proto::read_frame(&mut cur, 1024).unwrap().unwrap();
    assert_eq!(kind, proto::MSG_OBJ_START);
    let (_, size, enc) = proto::decode_obj_start(&payload).unwrap();
    assert_eq!(enc, ENC_ZSTD);
    let err = composefs_sync::write_verified_object(&store, &expected, size, enc, &mut cur, false, false)
        .unwrap_err();
    assert!(err.to_string().contains("digest mismatch"), "unexpected err: {err:#}");

    let obj_path = cas.join("objects").join(digest_to_object_pathname(&expected));
    assert!(!obj_path.exists());
    let subdir = obj_path.parent().unwrap();
    assert_eq!(fs::read_dir(subdir).unwrap().count(), 0);

    let mut bomb_wire = Vec::new();
    proto::send_object_stream(
        &mut bomb_wire,
        &expected,
        &mut good.as_slice(),
        good.len() as u64,
        true,
    )
    .unwrap();
    let mut bomb_cur = bomb_wire.as_slice();
    let _ = proto::read_frame(&mut bomb_cur, 1024).unwrap().unwrap();
    let bomb_err = composefs_sync::write_verified_object(&store, &expected, 128, ENC_ZSTD, &mut bomb_cur, false, false)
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
        false,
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
            false,
            false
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
            false,
            false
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
    let unix_server = XinetdServer::spawn_unix(&sock_path, &src_cas, &["--read-only"]);

    for dst_name in ["dst-u1", "dst-u2"] {
        let dst = tmp.path().join(dst_name);
        let out = Command::new(BIN)
            .args(["--cas"])
            .arg(&dst)
            .args(["pull", "--unsigned", &unix_server.addr, "--image", "activated.erofs"])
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
    let tcp_server = XinetdServer::spawn_tcp(&tcp_cas, &["--allow-push"]);

    let push_out = Command::new(BIN)
        .args(["--cas"])
        .arg(&src_cas)
        .args(["push", &tcp_server.addr, "--image", "activated.erofs"])
        .output()
        .unwrap();
    assert!(
        push_out.status.success(),
        "tcp push failed: {}",
        String::from_utf8_lossy(&push_out.stderr)
    );

    let dst_tcp = tmp.path().join("dst-tcp");
    let pull_out = Command::new(BIN)
        .args(["--cas"])
        .arg(&dst_tcp)
        .args(["pull", "--unsigned", &tcp_server.addr, "--image", "activated.erofs"])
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
fn insecure_mode_skips_verity_and_conflicts_with_require_verity() {
    let tmp = tempfile::tempdir().unwrap();
    let src_cas = tmp.path().join("src-cas");
    let pull_cas = tmp.path().join("pull-cas");
    let push_cas = tmp.path().join("push-cas");

    let payload = b"insecure mode payload checking userspace digest\n".repeat(120);
    let (_, digests) = populate_cas(&src_cas, "fast.erofs", &[("fast.bin", &payload)], &[]);
    let obj_rel = digest_to_object_pathname(&digests[0]);

    let pull_srv = XinetdServer::spawn_tcp(&src_cas, &[]);
    // Single-flag `--unsigned` skips both signature check and kernel fs-verity/fsync.
    let pull_out = Command::new(BIN)
        .args(["--cas"])
        .arg(&pull_cas)
        .args([
            "pull",
            "--unsigned",
            &pull_srv.addr,
            "--image",
            "fast.erofs",
        ])
        .output()
        .unwrap();
    assert!(
        pull_out.status.success(),
        "unsigned fast pull failed: {}",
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

    // Corrupt objects must still fail userspace digest verification under --insecure.
    let mut bad = payload.clone();
    bad[0] ^= 0xff;
    let mut bad_wire = Vec::new();
    proto::send_object_stream(
        &mut bad_wire,
        &digests[0],
        &mut bad.as_slice(),
        bad.len() as u64,
        false,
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
        false,
        true,
    )
    .unwrap_err();
    assert!(
        corrupt_err.to_string().contains("digest mismatch"),
        "unexpected corrupt err: {corrupt_err:#}"
    );

    // Push into a server running --insecure also skips kernel fs-verity.
    let push_srv = XinetdServer::spawn_tcp(&push_cas, &["--allow-push", "--insecure"]);
    let push_out = Command::new(BIN)
        .args(["--cas"])
        .arg(&src_cas)
        .args([
            "push",
            &push_srv.addr,
            "--image",
            "fast.erofs",
        ])
        .output()
        .unwrap();
    assert!(
        push_out.status.success(),
        "insecure push failed: {}",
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

    // CLI conflict checks: --unsigned (and hidden --insecure alias) cannot combine with --require-verity.
    for sub in ["serve", "pull"] {
        for flag in ["--unsigned", "--insecure"] {
            let mut args = vec![sub, flag, "--require-verity"];
            if sub == "pull" {
                args.extend(["tcp://127.0.0.1:1/fast.erofs"]);
            }
            let conflict = Command::new(BIN).args(&args).output().unwrap();
            assert!(
                !conflict.status.success(),
                "{sub} {flag} --require-verity should fail"
            );
        }
    }
}

#[test]
fn parses_remote_targets() {
    assert_eq!(
        RemoteTarget::parse(
            Some("ssh://builder@host.example:2222"),
            None,
            None,
            vec![]
        )
        .unwrap(),
        RemoteTarget::Ssh {
            destination: "builder@host.example".into(),
            port: Some(2222),
            remote_cas: None,
            remote_cmd: None,
            ssh_opts: vec![],
        }
    );
    assert_eq!(
        RemoteTarget::parse(
            Some("ssh://[::1]:2200"),
            Some("/nix/var/cfs".into()),
            None,
            vec![]
        )
        .unwrap(),
        RemoteTarget::Ssh {
            destination: "::1".into(),
            port: Some(2200),
            remote_cas: Some("/nix/var/cfs".into()),
            remote_cmd: None,
            ssh_opts: vec![],
        }
    );
    assert_eq!(
        RemoteTarget::parse(
            Some("unix:///run/cfs.sock"),
            None,
            None,
            vec![]
        )
        .unwrap(),
        RemoteTarget::Unix("/run/cfs.sock".into())
    );
    assert_eq!(
        RemoteTarget::parse(
            Some("tcp://127.0.0.1:7777"),
            None,
            None,
            vec![]
        )
        .unwrap(),
        RemoteTarget::Tcp("127.0.0.1:7777".into())
    );
    assert_eq!(
        RemoteTarget::parse(Some("oci://ghcr.io/costinm"), None, None, vec![]).unwrap(),
        RemoteTarget::Oci {
            base: "oci://ghcr.io/costinm".into()
        }
    );
    assert_eq!(
        RemoteTarget::parse(
            Some("http://127.0.0.1:5000/composefs"),
            None,
            None,
            vec![]
        )
        .unwrap(),
        RemoteTarget::Oci {
            base: "http://127.0.0.1:5000/composefs".into()
        }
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
        .args(["--cas"])
        .arg(&src_cas)
        .args(["push", &ro_srv.addr, "--image", "ro.cfs"])
        .output()
        .unwrap();
    assert!(!ro_push.status.success(), "default serve should reject push");
    let err_msg = String::from_utf8_lossy(&ro_push.stderr);
    assert!(err_msg.contains("read-only"), "unexpected stderr: {err_msg}");
    ro_srv.shutdown_and_assert_ok();

    let rw_srv = XinetdServer::spawn_tcp(&dst_cas, &["--allow-push"]);
    let rw_push = Command::new(BIN)
        .args(["--cas"])
        .arg(&src_cas)
        .args(["push", &rw_srv.addr, "--image", "ro.cfs"])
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
    let missing_efi = tmp.path().join("no-efi");
    fs::create_dir_all(&missing_efi).unwrap();

    populate_cas(&src_cas, "unsigned.cfs", &[("f.bin", b"unsigned-payload")], &[]);
    let src_srv = XinetdServer::spawn_tcp(&src_cas, &[]);

    // Without UEFI db or configured pubkey/cert, pull rejects by default and leaves dst_cas absent.
    let fail = Command::new(BIN)
        .args(["--cas"])
        .arg(&dst_cas)
        .args([
            "pull",
            &src_srv.addr,
            "--image",
            "unsigned",
            "--efi-path",
        ])
        .arg(&missing_efi)
        .output()
        .unwrap();
    assert!(!fail.status.success(), "unsigned pull must fail without --unsigned");
    assert!(!dst_cas.exists());

    // Explicit --unsigned succeeds and auto-creates default config file.
    let ok = Command::new(BIN)
        .args(["--cas"])
        .arg(&dst_cas)
        .args(["pull", "--unsigned", &src_srv.addr, "--image", "unsigned"])
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "--unsigned pull failed: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    src_srv.shutdown_and_assert_ok();
    assert!(dst_cas.join("images/refs/unsigned.cfs").exists());
    assert!(dst_cas.join("config").exists());
}

#[test]
fn self_contained_sign_and_verify_ed25519_and_rsa_db() {
    let tmp = tempfile::tempdir().unwrap();
    let cas = tmp.path().join("cas");
    let keys_dir = tmp.path().join("uefi-keys");
    let efi_dir = tmp.path().join("efivars");
    fs::create_dir_all(&keys_dir).unwrap();
    fs::create_dir_all(&efi_dir).unwrap();

    populate_cas(&cas, "app.cfs", &[("app.bin", &vec![0x33u8; 4096])], &[]);

    let (priv1, key_id1, cert_der1, cert_pem1, efi_db1) = build_rsa_cert_and_esl();
    let (priv2, key_id2, _cert_der2, cert_pem2, _efi_db2) = build_rsa_cert_and_esl();
    let pkcs8_pem1 = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        base64::engine::general_purpose::STANDARD.encode(priv1.to_pkcs8_der().unwrap().as_bytes())
    );
    let pkcs1_pem2 = format!(
        "-----BEGIN RSA PRIVATE KEY-----\n{}\n-----END RSA PRIVATE KEY-----\n",
        base64::engine::general_purpose::STANDARD.encode(priv2.to_pkcs1_der().unwrap().as_bytes())
    );

    fs::write(keys_dir.join("db.key"), pkcs8_pem1).unwrap();
    fs::write(keys_dir.join("db.crt"), &cert_pem1).unwrap();
    let rot_dir = keys_dir.join(&key_id2);
    fs::create_dir_all(&rot_dir).unwrap();
    fs::write(rot_dir.join("db.key"), pkcs1_pem2).unwrap();
    fs::write(rot_dir.join("db.crt"), &cert_pem2).unwrap();

    let ed_key = SigningKey::generate(&mut OsRng);
    fs::write(keys_dir.join("image_key.raw"), ed_key.to_bytes()).unwrap();
    let ed_pub_path = tmp.path().join("image.pub");
    fs::write(
        &ed_pub_path,
        format!(
            "{}\n",
            base64::engine::general_purpose::STANDARD.encode(ed_key.verifying_key().as_bytes())
        ),
    )
    .unwrap();

    // Sign via `cfs-sync sign app --keys <keys_dir>`.
    let sign_out = Command::new(BIN)
        .args(["--cas"])
        .arg(&cas)
        .args(["sign", "app", "--keys"])
        .arg(&keys_dir)
        .output()
        .unwrap();
    assert!(
        sign_out.status.success(),
        "cfs-sync sign failed: {}",
        String::from_utf8_lossy(&sign_out.stderr)
    );
    assert!(cas.join(format!("images/refs/app.cfs.{key_id1}.db.sig")).exists());
    assert!(cas.join(format!("images/refs/app.cfs.{key_id2}.db.sig")).exists());
    assert!(cas.join("images/refs/app.cfs.sig").exists());

    fs::write(efi_dir.join("db-d719b2cb-3d3a-4596-a3bc-dad00e67656f"), efi_db1).unwrap();
    let cert2_path = tmp.path().join("cert2.pem");
    let cert1_der_path = tmp.path().join("cert1.der");
    fs::write(&cert2_path, cert_pem2).unwrap();
    fs::write(&cert1_der_path, cert_der1).unwrap();

    // `cfs-sync verify app` verifies UEFI db automatically when CFS_EFI_PATH is set,
    // and also works with explicit --cert (rotation key) and --pub-key (file path).
    let v_efi = Command::new(BIN)
        .env("CFS_EFI_PATH", &efi_dir)
        .args(["--cas"])
        .arg(&cas)
        .args(["verify", "app"])
        .output()
        .unwrap();
    assert!(
        v_efi.status.success(),
        "verify via auto UEFI db failed: {}",
        String::from_utf8_lossy(&v_efi.stderr)
    );

    let v_rot = Command::new(BIN)
        .args(["--cas"])
        .arg(&cas)
        .args(["verify", "app", "--cert"])
        .arg(&cert2_path)
        .args(["--pub-key"])
        .arg(&ed_pub_path)
        .output()
        .unwrap();
    assert!(
        v_rot.status.success(),
        "verify via rotation cert + ed25519 pub file failed: {}",
        String::from_utf8_lossy(&v_rot.stderr)
    );
    let _ = cert1_der_path;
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
    let pub1 = base64::engine::general_purpose::STANDARD.encode(key1.verifying_key().as_bytes());
    let pub2 = base64::engine::general_purpose::STANDARD.encode(key2.verifying_key().as_bytes());
    fs::write(b1_cas.join("images/refs/app.cfs.sig"), key1.sign(&digest1).to_bytes()).unwrap();
    fs::write(b2_cas.join("images/refs/app.cfs.sig"), key2.sign(&digest2).to_bytes()).unwrap();

    fs::create_dir_all(&worker_match).unwrap();
    let pub1_file = tmp.path().join("b1.pub");
    let pub2_file = tmp.path().join("b2.pub");
    fs::write(&pub1_file, format!("{pub1}\n")).unwrap();
    fs::write(&pub2_file, format!("{pub2}\n")).unwrap();
    let cfg_text = format!(
        "pub_key = {}\npub_key = {}\ninsecure = true\n",
        pub1_file.display(),
        pub2_file.display()
    );
    fs::write(worker_match.join("config"), &cfg_text).unwrap();

    let l1 = XinetdServer::spawn_tcp(&b1_cas, &[]);
    let l2 = XinetdServer::spawn_tcp(&b2_cas, &[]);

    let t1 = format!("{}/app", l1.addr);
    let t2 = format!("{}/app", l2.addr);
    let ok = Command::new(BIN)
        .args(["--cas"])
        .arg(&worker_match)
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
        b2_cas.join("images/refs/app.cfs.sig"),
        key2.sign(&digest2_bad).to_bytes(),
    )
    .unwrap();

    let l1b = XinetdServer::spawn_tcp(&b1_cas, &[]);
    let l2b = XinetdServer::spawn_tcp(&b2_cas, &[]);

    fs::create_dir_all(&worker_mismatch).unwrap();
    fs::write(worker_mismatch.join("config"), &cfg_text).unwrap();
    let bad = Command::new(BIN)
        .args(["--cas"])
        .arg(&worker_mismatch)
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

#[cfg(not(feature = "oci"))]
#[test]
fn oci_pull_requires_oci_feature_when_disabled() {
    let tmp = tempfile::tempdir().unwrap();
    let err = composefs_sync::pull(
        &RemoteTarget::Oci {
            base: "http://127.0.0.1:5000/cfs".into(),
        },
        &composefs_sync::PullOptions {
            cas: tmp.path().join("cas"),
            image: "app".into(),
            dest_image: None,
            native_dir: None,
            require_verity: false,
            verify_existing: false,
            insecure: true,
            verify: composefs_sync::verify::VerifyConfig::default(),
            compress: false,
        },
    )
    .unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("cfs-oci pull"),
        "expected hint to use `cfs-oci pull`, got: {msg}"
    );
}

#[test]
fn serve_allow_push_verifies_signature_before_parsing_erofs() {
    use composefs_sync::store::{RefPayload, Sidecar};
    use std::io::Write;
    use std::net::TcpStream;

    let tmp = tempfile::tempdir().unwrap();
    let dst_cas = tmp.path().join("dst-cas");

    let trusted_key = SigningKey::generate(&mut OsRng);
    let trusted_pub_b64 =
        base64::engine::general_purpose::STANDARD.encode(trusted_key.verifying_key().as_bytes());
    let wrong_key = SigningKey::generate(&mut OsRng);

    let srv = XinetdServer::spawn_tcp(&dst_cas, &["--allow-push", "--pub-key", &trusted_pub_b64]);
    let addr = srv.addr.strip_prefix("tcp://").unwrap();
    let mut stream = TcpStream::connect(addr).unwrap();
    let mut reader = stream.try_clone().unwrap();
    proto::client_handshake(&mut reader, &mut stream, false).unwrap();

    // Synthesize malformed non-EROFS payload with matching fs-verity digest so
    // `RefBundle::from_payload` passes and signature check races EROFS parsing.
    let garbage_erofs = b"not-a-valid-erofs-image".to_vec();
    let erofs_digest = compute_verity(&garbage_erofs);

    for sidecars in [
        vec![],
        vec![Sidecar {
            suffix: ".sig".to_owned(),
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
