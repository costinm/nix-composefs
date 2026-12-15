//! Pure-Rust EROFS image signing (`ed25519-dalek` `.sig` + RSA `.<key-id>.db.sig`)
//! and builder keypair management (zero OpenSSL).

use std::collections::HashSet;
use std::fs::{self, DirBuilder};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{bail, ensure, Context, Result};
use base64::Engine;
use ed25519_dalek::pkcs8::DecodePrivateKey as DecodeEd25519PrivateKey;
use ed25519_dalek::{Signer, SigningKey};
use rand::rngs::OsRng;
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::{Pkcs1v15Sign, RsaPrivateKey};
use rustix::fs::{fchmod, Mode};
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;

use crate::config::CfsConfig;
use crate::store::CasStore;
use crate::verify::parse_x509_der_or_pem;
use crate::verity::compute_verity;

/// Options for signing an EROFS image (standalone file or CAS ref).
#[derive(Debug, Clone, Default)]
pub struct SignOptions {
    /// Directory containing `db.key`/`db.crt` (plus `<key-id>/db.{key,crt}` rotation subdirs)
    /// and/or `image_key.pem` / `image_key.raw` / `builder.key`.
    pub sign_keys_dir: Option<PathBuf>,
    /// Explicit RSA PKCS#1 / PKCS#8 private key (`db.key`).
    pub db_key: Option<PathBuf>,
    /// Explicit X.509 certificate matching `db_key` (`db.crt`) for `<key-id>`.
    pub db_cert: Option<PathBuf>,
    /// Explicit Ed25519 signing key (`builder.key`, `image_key.raw`, or PKCS#8 PEM).
    pub ed25519_key: Option<PathBuf>,
    /// Remove any prior `.sig`, `.db.sig`, or `.<key-id>.db.sig` sidecars before signing.
    pub replace_sigs: bool,
}

/// Summary of generated detached signatures.
#[derive(Debug, Clone)]
pub struct SignReport {
    pub image_path: PathBuf,
    pub erofs_digest: String,
    pub written_sidecars: Vec<PathBuf>,
}

/// Decode a named PEM block (e.g. `"PRIVATE KEY"` or `"CERTIFICATE"`) from UTF-8 text.
pub fn decode_pem_block(text: &str, label: &str) -> Result<Option<Vec<u8>>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let Some(start) = text.find(&begin) else {
        return Ok(None);
    };
    let rest = &text[start + begin.len()..];
    let stop = rest
        .find(&end)
        .with_context(|| format!("missing PEM {end} marker"))?;
    let b64: String = rest[..stop].chars().filter(|c| !c.is_whitespace()).collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .with_context(|| format!("decoding PEM {label} base64"))?;
    Ok(Some(der))
}

/// Load an Ed25519 private signing key from a raw 32-byte seed, base64 32-byte seed,
/// or PKCS#8 PEM (`-----BEGIN PRIVATE KEY-----`).
pub fn load_ed25519_signing_key(path: &Path) -> Result<SigningKey> {
    let bytes =
        fs::read(path).with_context(|| format!("reading Ed25519 signing key {:?}", path))?;
    if bytes.len() == 32 {
        let seed: [u8; 32] = bytes.try_into().expect("32 bytes");
        return Ok(SigningKey::from_bytes(&seed));
    }
    let text = String::from_utf8(bytes)
        .with_context(|| format!("Ed25519 signing key {:?} is not raw 32 bytes or UTF-8", path))?;
    if let Some(der) = decode_pem_block(&text, "PRIVATE KEY")? {
        return SigningKey::from_pkcs8_der(&der)
            .map_err(|e| anyhow::anyhow!("invalid Ed25519 PKCS#8 key {:?}: {e}", path));
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(text.trim().as_bytes())
        .with_context(|| format!("decoding base64 Ed25519 key {:?}", path))?;
    let seed: [u8; 32] = decoded.try_into().map_err(|v: Vec<u8>| {
        anyhow::anyhow!(
            "Ed25519 key {:?} must decode to 32-byte seed, got {}",
            path,
            v.len()
        )
    })?;
    Ok(SigningKey::from_bytes(&seed))
}

/// Load an RSA private key from PKCS#8 PEM, PKCS#1 PEM, or raw DER.
pub fn load_rsa_private_key(path: &Path) -> Result<RsaPrivateKey> {
    let bytes = fs::read(path).with_context(|| format!("reading RSA private key {:?}", path))?;
    if let Ok(text) = std::str::from_utf8(&bytes) {
        if let Some(der) = decode_pem_block(text, "PRIVATE KEY")? {
            return RsaPrivateKey::from_pkcs8_der(&der)
                .map_err(|e| anyhow::anyhow!("invalid RSA PKCS#8 PEM key {:?}: {e}", path));
        }
        if let Some(der) = decode_pem_block(text, "RSA PRIVATE KEY")? {
            return RsaPrivateKey::from_pkcs1_der(&der)
                .map_err(|e| anyhow::anyhow!("invalid RSA PKCS#1 PEM key {:?}: {e}", path));
        }
    }
    RsaPrivateKey::from_pkcs8_der(&bytes)
        .or_else(|_| RsaPrivateKey::from_pkcs1_der(&bytes))
        .map_err(|e| anyhow::anyhow!("parsing RSA DER private key {:?}: {e}", path))
}

/// Generate a new Ed25519 builder keypair (`priv_path` mode `0600`, `pub_path` mode `0644`).
/// Returns the base64-encoded 32-byte public key.
pub fn generate_ed25519_keypair(priv_path: &Path, pub_path: &Path) -> Result<String> {
    ensure_private_key_parent(priv_path)?;
    if let Some(pub_parent) = pub_path.parent() {
        fs::create_dir_all(pub_parent)
            .with_context(|| format!("creating public key directory {:?}", pub_parent))?;
    }

    let key = SigningKey::generate(&mut OsRng);
    let priv_b64 = format!(
        "{}\n",
        base64::engine::general_purpose::STANDARD.encode(key.to_bytes())
    );
    let pub_b64 = base64::engine::general_purpose::STANDARD.encode(key.verifying_key().as_bytes());
    let pub_text = format!("{pub_b64}\n");

    write_atomic_mode(priv_path, priv_b64.as_bytes(), 0o600)?;
    write_atomic_mode(pub_path, pub_text.as_bytes(), 0o644)?;
    Ok(pub_b64)
}

/// Ensure a builder Ed25519 keypair exists under `cas` (default `keys/builder.key` + `builder.pub`),
/// returning `(priv_key_path, pub_key_b64)`.
pub fn ensure_builder_keypair(cas: &Path, cfg: &CfsConfig) -> Result<(PathBuf, String)> {
    let priv_path = cfg
        .builder_key
        .clone()
        .unwrap_or_else(|| cas.join("keys/builder.key"));
    let pub_path = cfg
        .builder_pub
        .clone()
        .unwrap_or_else(|| cas.join("builder.pub"));

    if priv_path.exists() {
        let key = load_ed25519_signing_key(&priv_path)?;
        let pub_b64 =
            base64::engine::general_purpose::STANDARD.encode(key.verifying_key().as_bytes());
        if !pub_path.exists() {
            if let Some(parent) = pub_path.parent() {
                fs::create_dir_all(parent)?;
            }
            write_atomic_mode(&pub_path, format!("{pub_b64}\n").as_bytes(), 0o644)?;
        }
        return Ok((priv_path, pub_b64));
    }

    let pub_b64 = generate_ed25519_keypair(&priv_path, &pub_path)?;
    Ok((priv_path, pub_b64))
}

/// Sign an EROFS ref inside `<cas>/images/refs/` (accepting `.cfs`, `.composefs`, or a direct file path).
pub fn sign_ref_in_cas(cas: &Path, target: &str, opts: &SignOptions) -> Result<SignReport> {
    let direct = Path::new(target);
    if direct.components().count() > 1 && direct.is_file() {
        return sign_image_file(direct, opts);
    }
    let store = CasStore::open_existing(cas)?;
    if let Some(resolved) = store.resolve_ref_name(target)? {
        let ref_path = store.root().join("images/refs").join(&resolved);
        return sign_image_file(&ref_path, opts);
    }
    if direct.is_file() {
        return sign_image_file(direct, opts);
    }
    bail!(
        "composefs ref {:?} not found under {:?}/images/refs",
        target,
        cas
    );
}

/// Sign an EROFS image file directly, writing detached `.sig` / `.<key-id>.db.sig` sidecars.
pub fn sign_image_file(image_path: &Path, opts: &SignOptions) -> Result<SignReport> {
    let resolved_img = image_path
        .canonicalize()
        .with_context(|| format!("resolving image {:?}", image_path))?;
    let erofs =
        fs::read(&resolved_img).with_context(|| format!("reading EROFS image {:?}", image_path))?;
    let digest = compute_verity(&erofs);

    if opts.replace_sigs {
        remove_existing_sigs(image_path)?;
    }

    let mut written_sidecars = Vec::new();
    let rsa_pairs = collect_rsa_key_pairs(opts)?;
    let mut signed_key_ids = HashSet::new();

    if !rsa_pairs.is_empty() {
        let sha_digest = Sha256::digest(digest);
        for (key_path, cert_path) in rsa_pairs {
            let cert_bytes = fs::read(&cert_path)
                .with_context(|| format!("reading certificate {:?}", cert_path))?;
            let cert = parse_x509_der_or_pem(&cert_bytes)
                .with_context(|| format!("parsing certificate {:?}", cert_path))?;
            if !signed_key_ids.insert(cert.key_id.clone()) {
                continue;
            }
            let priv_key = load_rsa_private_key(&key_path)?;
            let sig = priv_key
                .sign(Pkcs1v15Sign::new::<Sha256>(), &sha_digest)
                .map_err(|e| anyhow::anyhow!("signing with RSA key {:?}: {e}", key_path))?;
            let sig_path = sidecar_path_for(image_path, &format!(".{}.db.sig", cert.key_id));
            write_atomic_mode(&sig_path, &sig, 0o444)?;
            written_sidecars.push(sig_path);
        }
    }

    if let Some(ed_path) = resolve_ed25519_key_path(opts) {
        let key = load_ed25519_signing_key(&ed_path)?;
        let sig = key.sign(&digest).to_bytes();
        let sig_path = sidecar_path_for(image_path, ".sig");
        write_atomic_mode(&sig_path, &sig, 0o444)?;
        written_sidecars.push(sig_path);
    }

    ensure!(
        !written_sidecars.is_empty(),
        "no signing keys found (pass `--keys <DIR>`, `--db-key`/`--db-cert`, or `--ed25519-key`)"
    );

    Ok(SignReport {
        image_path: image_path.to_path_buf(),
        erofs_digest: hex::encode(digest),
        written_sidecars,
    })
}

fn collect_rsa_key_pairs(opts: &SignOptions) -> Result<Vec<(PathBuf, PathBuf)>> {
    let mut pairs = Vec::new();
    match (&opts.db_key, &opts.db_cert) {
        (Some(k), Some(c)) => pairs.push((k.clone(), c.clone())),
        (Some(_), None) => bail!("`--db-key` requires `--db-cert` to derive the certificate key ID"),
        (None, Some(_)) => bail!("`--db-cert` requires `--db-key`"),
        (None, None) => {}
    }

    if let Some(dir) = &opts.sign_keys_dir {
        let primary_key = dir.join("db.key");
        let primary_cert = dir.join("db.crt");
        if primary_key.is_file() {
            ensure!(
                primary_cert.is_file(),
                "found {:?} without matching {:?}",
                primary_key,
                primary_cert
            );
            pairs.push((primary_key, primary_cert));
        }
        if dir.is_dir() {
            let mut subdirs: Vec<PathBuf> = fs::read_dir(dir)?
                .filter_map(|e| e.ok().map(|entry| entry.path()))
                .filter(|p| p.is_dir())
                .collect();
            subdirs.sort();
            for sub in subdirs {
                let k = sub.join("db.key");
                let c = sub.join("db.crt");
                if k.is_file() {
                    ensure!(c.is_file(), "found {:?} without matching {:?}", k, c);
                    pairs.push((k, c));
                }
            }
        }
    }

    Ok(pairs)
}

fn resolve_ed25519_key_path(opts: &SignOptions) -> Option<PathBuf> {
    if let Some(p) = &opts.ed25519_key {
        return Some(p.clone());
    }
    if let Some(dir) = &opts.sign_keys_dir {
        for candidate in ["image_key.pem", "image_key.raw", "builder.key"] {
            let p = dir.join(candidate);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

fn sidecar_path_for(image_path: &Path, suffix: &str) -> PathBuf {
    let mut os = image_path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn remove_existing_sigs(image_path: &Path) -> Result<()> {
    let Some(parent) = image_path.parent() else {
        return Ok(());
    };
    let Some(prefix) = image_path.file_name().and_then(|n| n.to_str()) else {
        return Ok(());
    };
    if !parent.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(parent)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(suffix) = name_str.strip_prefix(prefix) else {
            continue;
        };
        if suffix == ".sig" || suffix == ".db.sig" || (suffix.starts_with('.') && suffix.ends_with(".db.sig")) {
            let _ = fs::remove_file(entry.path());
        }
    }
    Ok(())
}

fn ensure_private_key_parent(priv_path: &Path) -> Result<()> {
    let Some(parent) = priv_path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Ok(());
    };
    let existed = parent.exists();
    if !existed {
        let mut builder = DirBuilder::new();
        builder.recursive(true);
        if parent.file_name().and_then(|n| n.to_str()) == Some("keys") {
            builder.mode(0o700);
        }
        builder
            .create(parent)
            .with_context(|| format!("creating key directory {:?}", parent))?;
    }
    if parent.file_name().and_then(|n| n.to_str()) == Some("keys") {
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn write_atomic_mode(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .with_context(|| format!("creating directory {:?}", parent))?;
    let mut tmp =
        NamedTempFile::new_in(parent).with_context(|| format!("creating temp file in {:?}", parent))?;
    tmp.write_all(bytes)
        .with_context(|| format!("writing {:?}", path))?;
    tmp.as_file()
        .sync_all()
        .with_context(|| format!("syncing {:?}", path))?;
    fchmod(tmp.as_file(), Mode::from_raw_mode(mode))
        .with_context(|| format!("setting permissions {:#o} on {:?}", mode, path))?;
    tmp.persist(path)
        .with_context(|| format!("persisting {:?}", path))?;
    Ok(())
}
