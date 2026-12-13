use std::fs;
use std::io::Write;
use std::net::TcpListener;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use rand::rngs::OsRng;
use rsa::pkcs1::EncodeRsaPublicKey;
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
use composefs_sync::verity::{
    compute_verity, digest_to_object_pathname, FsVerityHasher, BLOCK_SIZE,
};
use composefs_sync::RemoteTarget;

const BIN: &str = env!("CARGO_BIN_EXE_composefs-sync");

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
        store
            .write_verified_object(&digest, size, enc, &mut cur, false)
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
    store.commit_ref_and_sidecars(ref_name, &bundle, false).unwrap();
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

fn wait_with_timeout(mut child: std::process::Child, timeout: Duration) -> std::process::ExitStatus {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("process did not exit within {:?}", timeout);
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn spawn_activated_serve(
    cas: &Path,
    listener_fd: &OwnedFd,
    use_listen_fds: bool,
    extra_args: &[&str],
) -> std::process::Child {
    let mut cmd = Command::new(BIN);
    cmd.arg("--cas")
        .arg(cas)
        .arg("serve")
        .arg("--idle-timeout")
        .arg("1")
        .args(extra_args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

    cmd.env_remove("LISTEN_FD")
        .env_remove("LISTEN_FDS")
        .env_remove("LISTEN_PID")
        .env_remove("LISTEN_FDNAMES");
    if use_listen_fds {
        cmd.env("LISTEN_FDS", "1");
    } else {
        cmd.env("LISTEN_FD", "3");
    }

    let raw = listener_fd.as_raw_fd();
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

    cmd.spawn().unwrap()
}

#[test]
fn verity_hasher_matches_vectors() {
    assert_eq!(
        hex::encode(compute_verity(b"hello world")),
        "1e2eaa4202d750a41174ee454970b92c1bc2f925b1e35076d8c7d5f56362ba64"
    );

    // Multi-level Merkle tree (> 128 * 4096 = 524_288 bytes) streaming vs one-shot.
    for size in [0usize, 1, BLOCK_SIZE - 1, BLOCK_SIZE, BLOCK_SIZE + 1, 600_000] {
        let data: Vec<u8> = (0..size).map(|i| (i.wrapping_mul(17) ^ (i >> 3)) as u8).collect();
        let one_shot = compute_verity(&data);
        let mut inc = FsVerityHasher::new();
        for chunk in data.chunks(137) {
            inc.write_all(chunk).unwrap();
        }
        assert_eq!(inc.digest(), one_shot, "mismatch at size {size}");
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

    let src_exec = format!("{BIN} serve --stdio --cas {}", src_cas.display());

    // Wrong key rejects before creating pull_cas.
    let wrong_pull = Command::new(BIN)
        .args(["--cas"])
        .arg(&pull_cas)
        .args(["pull", "--exec", &src_exec, "--image", "signed.erofs", "--pub-key", &wrong_key_b64])
        .output()
        .unwrap();
    assert!(!wrong_pull.status.success());
    assert!(!pull_cas.exists());

    // Valid key pulls and preserves .sig sidecar.
    let ok_pull = Command::new(BIN)
        .args(["--cas"])
        .arg(&pull_cas)
        .args(["pull", "--exec", &src_exec, "--image", "signed.erofs", "--pub-key", &pub_key_b64])
        .output()
        .unwrap();
    assert!(
        ok_pull.status.success(),
        "ed25519 pull failed: {}",
        String::from_utf8_lossy(&ok_pull.stderr)
    );
    assert_eq!(
        fs::read(pull_cas.join("images/refs/signed.erofs.sig")).unwrap(),
        sig_bytes
    );

    // Push server enforcing --pub-key rejects wrong key and accepts valid signature.
    let push_bad_exec = format!(
        "{BIN} serve --stdio --cas {} --pub-key {wrong_key_b64}",
        push_cas.display()
    );
    let fail_push = Command::new(BIN)
        .args(["--cas"])
        .arg(&src_cas)
        .args(["push", "--exec", &push_bad_exec, "--image", "signed.erofs"])
        .output()
        .unwrap();
    assert!(!fail_push.status.success());
    assert!(!push_cas.exists());

    let push_ok_exec = format!(
        "{BIN} serve --stdio --cas {} --pub-key {pub_key_b64}",
        push_cas.display()
    );
    let ok_push = Command::new(BIN)
        .args(["--cas"])
        .arg(&src_cas)
        .args(["push", "--exec", &push_ok_exec, "--image", "signed.erofs"])
        .output()
        .unwrap();
    assert!(
        ok_push.status.success(),
        "ed25519 push failed: {}",
        String::from_utf8_lossy(&ok_push.stderr)
    );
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

    let src_exec = format!("{BIN} serve --stdio --cas {}", src_cas.display());

    // Wrong cert fails cleanly before writing CAS.
    let bad_cas = tmp.path().join("bad-cas");
    let bad_out = Command::new(BIN)
        .args(["--cas"])
        .arg(&bad_cas)
        .args([
            "pull",
            "--exec",
            &src_exec,
            "--image",
            "slot.erofs",
            "--cert",
        ])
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
            "--exec",
            &src_exec,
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
        .args(["pull", "--exec", &src_exec, "--image", "slot.erofs", "--cert"])
        .arg(&pem_path)
        .output()
        .unwrap();
    assert!(
        pem_out.status.success(),
        "pem cert pull failed: {}",
        String::from_utf8_lossy(&pem_out.stderr)
    );
    assert!(pem_cas.join("images/refs/slot.erofs").exists());
}

#[test]
fn initos_verify_integration_stages_erofs_and_sidecars() {
    let tmp = tempfile::tempdir().unwrap();
    let src_cas = tmp.path().join("src-cas");
    let dst_cas = tmp.path().join("dst-cas");
    let mock_initos = tmp.path().join("mock-initos.sh");

    let payload = b"initos-binary-verify-test".repeat(300);
    populate_cas(
        &src_cas,
        "devices/slot.erofs",
        &[("payload", &payload)],
        &[
            (".sig", b"fake-ed25519-sig"),
            (".0123456789abcdef.db.sig", b"fake-rsa-db-sig"),
        ],
    );

    fs::write(
        &mock_initos,
        "#!/bin/sh\nset -e\n[ \"$1\" = verify ]\ntest -f \"$2\"\ntest -f \"$2.sig\"\ntest -f \"$2.0123456789abcdef.db.sig\"\ntest \"$INITOS_PUB_KEY\" = expected-key\n",
    )
    .unwrap();
    fs::set_permissions(&mock_initos, fs::Permissions::from_mode(0o755)).unwrap();

    let src_exec = format!("{BIN} serve --stdio --cas {}", src_cas.display());

    // Fail when INITOS_PUB_KEY doesn't match mock expectation -> dst_cas not created.
    let bad_out = Command::new(BIN)
        .args(["--cas"])
        .arg(&dst_cas)
        .args(["pull", "--exec", &src_exec, "--image", "devices/slot.erofs", "--initos-bin"])
        .arg(&mock_initos)
        .output()
        .unwrap();
    assert!(!bad_out.status.success());
    assert!(!dst_cas.exists());

    // Succeeds when mock initos passes (note: use --verify-initos + --initos-bin + env INITOS_PUB_KEY).
    let ok_out = Command::new(BIN)
        .env("INITOS_PUB_KEY", "expected-key")
        .args(["--cas"])
        .arg(&dst_cas)
        .args([
            "pull",
            "--exec",
            &src_exec,
            "--image",
            "devices/slot.erofs",
            "--verify-initos",
            "--initos-bin",
        ])
        .arg(&mock_initos)
        .output()
        .unwrap();
    assert!(
        ok_out.status.success(),
        "initos verify pull failed: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    assert!(dst_cas.join("images/refs/devices/slot.erofs").exists());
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
    let err = store
        .write_verified_object(&expected, size, enc, &mut cur, false)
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
    let bomb_err = store
        .write_verified_object(&expected, 128, ENC_ZSTD, &mut bomb_cur, false)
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
    assert!(store
        .write_verified_object(&expected, good.len() as u64, ENC_RAW, &mut good_cur, false)
        .unwrap());
    let meta1 = fs::metadata(&obj_path).unwrap();
    assert_eq!(meta1.permissions().mode() & 0o777, 0o444);

    let mut dup_cur = good_wire.as_slice();
    let _ = proto::read_frame(&mut dup_cur, 1024).unwrap().unwrap();
    assert!(!store
        .write_verified_object(&expected, good.len() as u64, ENC_RAW, &mut dup_cur, false)
        .unwrap());
    assert_eq!(fs::metadata(&obj_path).unwrap().ino(), meta1.ino());
}

#[test]
fn socket_activation_unix_and_tcp_with_idle_exit() {
    let tmp = tempfile::tempdir().unwrap();
    let src_cas = tmp.path().join("src-cas");
    populate_cas(&src_cas, "activated.erofs", &[("file.bin", &vec![9u8; 8192])], &[]);

    let sock_path = tmp.path().join("sync.sock");
    let unix_listener = UnixListener::bind(&sock_path).unwrap();
    let unix_fd = OwnedFd::from(unix_listener);
    let unix_server = spawn_activated_serve(&src_cas, &unix_fd, true, &["--read-only"]);
    drop(unix_fd);

    let unix_uri = format!("unix://{}", sock_path.display());
    for dst_name in ["dst-u1", "dst-u2"] {
        let dst = tmp.path().join(dst_name);
        let out = Command::new(BIN)
            .args(["--cas"])
            .arg(&dst)
            .args(["pull", &unix_uri, "--image", "activated.erofs"])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "unix pull {dst_name} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(dst.join("images/refs/activated.erofs").exists());
    }
    let unix_status = wait_with_timeout(unix_server, Duration::from_secs(5));
    assert!(unix_status.success(), "unix server exited with {unix_status}");

    let tcp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = tcp_listener.local_addr().unwrap();
    let tcp_fd = OwnedFd::from(tcp_listener);
    let tcp_cas = tmp.path().join("tcp-cas");
    let tcp_server = spawn_activated_serve(&tcp_cas, &tcp_fd, false, &[]);
    drop(tcp_fd);

    let tcp_uri = format!("tcp://{addr}");
    let push_out = Command::new(BIN)
        .args(["--cas"])
        .arg(&src_cas)
        .args(["push", &tcp_uri, "--image", "activated.erofs"])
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
        .args(["pull", &tcp_uri, "--image", "activated.erofs"])
        .output()
        .unwrap();
    assert!(
        pull_out.status.success(),
        "tcp pull failed: {}",
        String::from_utf8_lossy(&pull_out.stderr)
    );
    assert!(dst_tcp.join("images/refs/activated.erofs").exists());

    let tcp_status = wait_with_timeout(tcp_server, Duration::from_secs(5));
    assert!(tcp_status.success(), "tcp server exited with {tcp_status}");
}

#[test]
fn parses_remote_targets() {
    assert_eq!(
        RemoteTarget::parse(
            Some("ssh://builder@host.example:2222"),
            None,
            "/z/composefs".into(),
            None,
            vec![]
        )
        .unwrap(),
        RemoteTarget::Ssh {
            destination: "builder@host.example".into(),
            port: Some(2222),
            remote_cas: "/z/composefs".into(),
            remote_cmd: None,
            ssh_opts: vec![],
        }
    );
    assert_eq!(
        RemoteTarget::parse(
            Some("ssh://[::1]:2200"),
            None,
            "/z/composefs".into(),
            None,
            vec![]
        )
        .unwrap(),
        RemoteTarget::Ssh {
            destination: "::1".into(),
            port: Some(2200),
            remote_cas: "/z/composefs".into(),
            remote_cmd: None,
            ssh_opts: vec![],
        }
    );
    assert_eq!(
        RemoteTarget::parse(
            Some("unix:///run/cfs.sock"),
            None,
            "/z/composefs".into(),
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
            "/z/composefs".into(),
            None,
            vec![]
        )
        .unwrap(),
        RemoteTarget::Tcp("127.0.0.1:7777".into())
    );
}
