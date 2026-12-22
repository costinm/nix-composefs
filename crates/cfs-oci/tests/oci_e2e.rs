use std::fs;
use std::io::ErrorKind;
use std::net::{SocketAddr, TcpListener};
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use base64::Engine;
use cfs_cas::config::{ensure_default_config, CfsConfig};
use cfs_cas::sign::{ensure_builder_keypair, sign_ref_in_cas, SignOptions};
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

const CFS_OCI: &str = env!("CARGO_BIN_EXE_cfs-oci");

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

struct XinetdOciServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    acceptor: Option<JoinHandle<()>>,
    children: Arc<Mutex<Vec<Child>>>,
}

impl XinetdOciServer {
    fn spawn(cas: &Path) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();

        let cas = cas.to_path_buf();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let children: Arc<Mutex<Vec<Child>>> = Arc::new(Mutex::new(Vec::new()));
        let children_ref = Arc::clone(&children);

        let acceptor = thread::spawn(move || {
            while !stop_flag.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        let out_stream = stream.try_clone().unwrap();
                        let fd_in = OwnedFd::from(stream);
                        let fd_out = OwnedFd::from(out_stream);
                        let child = Command::new(CFS_OCI)
                            .args(["--cas"])
                            .arg(&cas)
                            .arg("serve")
                            .stdin(Stdio::from(fd_in))
                            .stdout(Stdio::from(fd_out))
                            .stderr(Stdio::piped())
                            .spawn()
                            .unwrap();
                        children_ref.lock().unwrap().push(child);
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            stop,
            acceptor: Some(acceptor),
            children,
        }
    }

    fn addr(&self) -> SocketAddr {
        self.addr
    }

    fn shutdown_and_assert_ok(mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.acceptor.take() {
            handle.join().unwrap();
        }
        let children = std::mem::take(&mut *self.children.lock().unwrap());
        assert!(
            !children.is_empty(),
            "expected xinetd acceptor to spawn at least one cfs-oci serve child"
        );
        for child in children {
            let out = child.wait_with_output().unwrap();
            assert!(
                out.status.success(),
                "cfs-oci serve child exited with {}: {}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}

impl Drop for XinetdOciServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.acceptor.take() {
            let _ = handle.join();
        }
        if let Ok(mut children) = self.children.lock() {
            for mut child in children.drain(..) {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

#[test]
fn cfs_oci_serve_xinetd_stdio_and_concurrent_pulls() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let src_cas = root.join("src-cas");
    let dst_cas = root.join("dst-cas");
    let dst_cas_2 = root.join("dst-cas-2");
    let checkout_dir = root.join("out");
    let checkout_dir_2 = root.join("out-2");

    let tree = root.join("app-tree");
    fs::create_dir_all(&tree).unwrap();
    let payload = b"socket-activated-oci-payload\n".repeat(150);
    fs::write(tree.join("data.bin"), &payload).unwrap();

    build_source_dir(
        &tree,
        &BuildOptions {
            store: "/nix/store".into(),
            cas: src_cas.clone(),
            image: "app.cfs".into(),
            threads: 1,
            mode: BuildMode::Copy,
            native_redirects: false,
            verify_existing: false,
            ..Default::default()
        },
    )
    .unwrap();
    let _ = ensure_default_config(&src_cas, &Default::default()).unwrap();
    let cfg = CfsConfig::load_for_cas(&src_cas).unwrap();
    let (priv_key, _) = ensure_builder_keypair(&src_cas, &cfg).unwrap();
    sign_ref_in_cas(
        &src_cas,
        "app.cfs",
        &SignOptions {
            ed25519_key: Some(priv_key),
            ..Default::default()
        },
    )
    .unwrap();

    let srv = XinetdOciServer::spawn(&src_cas);
    let addr = srv.addr();
    let pub_key_path = src_cas.join("builder.pub");
    let remote_url = format!("http://{addr}/cfs/app");

    // Two concurrent pulls hitting a cold OCI cache simultaneously verify xinetd
    // stdio serving and short-lived cache publication locks.
    let pull1 = Command::new(CFS_OCI)
        .args(["--cas"])
        .arg(&dst_cas)
        .args(["pull", "--pub-key"])
        .arg(&pub_key_path)
        .arg(&remote_url)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let pull2 = Command::new(CFS_OCI)
        .args(["--cas"])
        .arg(&dst_cas_2)
        .args(["pull", "--pub-key"])
        .arg(&pub_key_path)
        .arg(&remote_url)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let pull1_out = pull1.wait_with_output().unwrap();
    let pull2_out = pull2.wait_with_output().unwrap();
    assert!(
        pull1_out.status.success(),
        "concurrent cfs-oci pull #1 failed: {}",
        String::from_utf8_lossy(&pull1_out.stderr)
    );
    assert!(
        pull2_out.status.success(),
        "concurrent cfs-oci pull #2 failed: {}",
        String::from_utf8_lossy(&pull2_out.stderr)
    );

    srv.shutdown_and_assert_ok();

    for (cas_dir, out_dir) in [(dst_cas, checkout_dir), (dst_cas_2, checkout_dir_2)] {
        checkout(&CheckoutOptions {
            cas: cas_dir,
            image: "app".into(),
            dest: out_dir.clone(),
            subpath: None,
            require_verity: false,
            register_nix_db: false,
            force: false,
            print_nix_db: false,
            nix_store_prefix: "/nix/store".into(),
        })
        .unwrap();
        assert_eq!(fs::read(out_dir.join("data.bin")).unwrap(), payload);
    }
}

#[test]
fn oci_serve_and_native_pull_virtual_objects() {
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
            verify_existing: false,
            ..Default::default()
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

    let oci_srv = XinetdOciServer::spawn(&builder_cas);
    let oci_addr = oci_srv.addr();

    let pull_out = Command::new(CFS_OCI)
        .args(["--cas"])
        .arg(&worker_cas)
        .args(["pull", "--native"])
        .arg(&worker_data)
        .args(["--pub-key", &pub_b64])
        .arg(format!("http://{oci_addr}/cfs/oci-pkg"))
        .output()
        .unwrap();
    oci_srv.shutdown_and_assert_ok();
    assert!(
        pull_out.status.success(),
        "OCI pull --native from virtual CAS should succeed:\nclient stderr: {}",
        String::from_utf8_lossy(&pull_out.stderr),
    );

    assert_eq!(count_files_under(&builder_cas.join("objects")), 0);
    assert_eq!(count_files_under(&worker_cas.join("objects")), 0);
    assert!(worker_cas.join("images/refs/oci-pkg.cfs").exists());
    assert!(!worker_cas.join("images/refs/oci-pkg.cfs.basedir").exists());
    assert_eq!(fs::read(worker_data.join("bin/tool")).unwrap(), tool_bytes);
    assert_eq!(fs::read(worker_data.join("etc/cfg")).unwrap(), cfg_bytes);
    assert_eq!(
        fs::metadata(worker_data.join("bin/tool"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o555
    );
    assert_eq!(
        fs::metadata(worker_data.join("etc/cfg"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o444
    );
}

#[test]
fn builder_signer_worker_oci_pull_and_checkout() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let signer_cas = root.join("signer-cas");
    let oci_worker_cas = root.join("oci-worker-cas");

    let target_app = root.join("target/app");
    fs::create_dir_all(target_app.join("bin")).unwrap();
    let payload_bin = b"#!/bin/sh\necho hello-cfs-payload-".repeat(20);
    fs::write(target_app.join("bin/hello"), &payload_bin).unwrap();
    fs::set_permissions(target_app.join("bin/hello"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(target_app.join("VERSION"), b"1.0\n").unwrap();

    build_source_dir(
        &target_app,
        &BuildOptions {
            store: "/nix/store".into(),
            cas: signer_cas.clone(),
            image: "app.cfs".into(),
            threads: 1,
            mode: BuildMode::Copy,
            native_redirects: false,
            verify_existing: false,
            ..Default::default()
        },
    )
    .unwrap();

    // Generate UEFI db RSA cert + ESL in pure Rust and sign `app.cfs`.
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
    fs::write(
        efi_dir.join("db-d719b2cb-3d3a-4596-a3bc-dad00e67656f"),
        &efi_var,
    )
    .unwrap();

    sign_ref_in_cas(
        &signer_cas,
        "app",
        &SignOptions {
            sign_keys_dir: Some(keys_dir),
            replace_sigs: true,
            ..Default::default()
        },
    )
    .unwrap();

    let oci_srv = XinetdOciServer::spawn(&signer_cas);
    let oci_addr = oci_srv.addr();

    fs::create_dir_all(&oci_worker_cas).unwrap();
    fs::write(
        oci_worker_cas.join("config"),
        format!(
            "remote = http://{oci_addr}/cfs\nverify_db = true\nefi_path = {}\n",
            efi_dir.display()
        ),
    )
    .unwrap();

    let pull_out = Command::new(CFS_OCI)
        .args(["--cas"])
        .arg(&oci_worker_cas)
        .args(["pull", "app"])
        .output()
        .unwrap();
    oci_srv.shutdown_and_assert_ok();
    assert!(
        pull_out.status.success(),
        "worker cfs-oci pull failed:\nclient stderr: {}",
        String::from_utf8_lossy(&pull_out.stderr),
    );
    assert!(oci_worker_cas.join("images/refs/app.cfs").exists());

    let checkout_dir = root.join("checked-out");
    checkout(&CheckoutOptions {
        cas: oci_worker_cas,
        image: "app".into(),
        dest: checkout_dir.clone(),
        subpath: None,
        require_verity: false,
        register_nix_db: false,
        force: false,
        print_nix_db: false,
        nix_store_prefix: "/nix/store".into(),
    })
    .unwrap();
    assert_eq!(fs::read(checkout_dir.join("bin/hello")).unwrap(), payload_bin);
    assert_eq!(fs::read(checkout_dir.join("VERSION")).unwrap(), b"1.0\n");
}
