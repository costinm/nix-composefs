//! Pure-Rust detached digest signing (Ed25519 `.sig` and RSA PKCS#1 v1.5
//! `.<key-id>.db.sig`) and keypair generation.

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

use crate::verify::{decode_pem_block, parse_x509_der_or_pem, sidecar_path_for};

/// Options controlling [`sign_digest_sidecars`].
#[derive(Debug, Clone, Default)]
pub struct SignOptions {
    /// Directory containing `db.key`/`db.crt` (plus `<key-id>/db.{key,crt}` rotation
    /// subdirs) and/or `image_key.pem` / `image_key.raw` / `builder.key`.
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

/// Summary of generated detached signature sidecars.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignReport {
    /// Path to the signed image file.
    pub image_path: PathBuf,
    /// Hex-encoded 32-byte digest that was signed.
    pub erofs_digest: String,
    /// Paths to detached signature files written alongside `image_path`.
    pub written_sidecars: Vec<PathBuf>,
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

/// Sign a raw 32-byte digest with an Ed25519 signing key, returning the 64-byte signature.
pub fn sign_ed25519_digest(digest: &[u8; 32], key: &SigningKey) -> [u8; 64] {
    key.sign(digest).to_bytes()
}

/// Sign `SHA256(digest)` with an RSA private key using PKCS#1 v1.5 / SHA-256.
pub fn sign_rsa_digest(digest: &[u8; 32], key: &RsaPrivateKey) -> Result<Vec<u8>> {
    let sha_digest = Sha256::digest(digest);
    key.sign(Pkcs1v15Sign::new::<Sha256>(), &sha_digest)
        .map_err(|e| anyhow::anyhow!("RSA signing failed: {e}"))
}

/// Generate a new Ed25519 builder keypair (`priv_path` mode `0600`, `pub_path` mode `0644`).
/// Returns the base64-encoded 32-byte public key.
pub fn generate_ed25519_keypair(priv_path: &Path, pub_path: &Path) -> Result<String> {
    ensure_private_key_parent(priv_path)?;
    if let Some(pub_parent) = pub_path.parent().filter(|p| !p.as_os_str().is_empty()) {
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

/// Sign a 32-byte `digest` for `image_path`, writing detached `.sig` /
/// `.<key-id>.db.sig` sidecars alongside `image_path`.
pub fn sign_digest_sidecars(
    image_path: &Path,
    digest: &[u8; 32],
    opts: &SignOptions,
) -> Result<SignReport> {
    if opts.replace_sigs {
        remove_existing_sigs(image_path)?;
    }

    let mut written_sidecars = Vec::new();
    let rsa_pairs = collect_rsa_key_pairs(opts)?;
    let mut signed_key_ids = HashSet::new();

    for (key_path, cert_path) in rsa_pairs {
        let cert_bytes = fs::read(&cert_path)
            .with_context(|| format!("reading certificate {:?}", cert_path))?;
        let cert = parse_x509_der_or_pem(&cert_bytes)
            .with_context(|| format!("parsing certificate {:?}", cert_path))?;
        if !signed_key_ids.insert(cert.key_id.clone()) {
            continue;
        }
        let priv_key = load_rsa_private_key(&key_path)?;
        let sig = sign_rsa_digest(digest, &priv_key)
            .with_context(|| format!("signing with RSA key {:?}", key_path))?;
        let sig_path = sidecar_path_for(image_path, &format!(".{}.db.sig", cert.key_id));
        write_atomic_mode(&sig_path, &sig, 0o444)?;
        written_sidecars.push(sig_path);
    }

    if let Some(ed_path) = resolve_ed25519_key_path(opts) {
        let key = load_ed25519_signing_key(&ed_path)?;
        let sig = sign_ed25519_digest(digest, &key);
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
        if suffix == ".sig"
            || suffix == ".db.sig"
            || (suffix.starts_with('.') && suffix.ends_with(".db.sig"))
        {
            let _ = fs::remove_file(entry.path());
        }
    }
    Ok(())
}

fn ensure_private_key_parent(priv_path: &Path) -> Result<()> {
    let Some(parent) = priv_path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Ok(());
    };
    if !parent.exists() {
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

/// Atomically write `bytes` to `path` with POSIX `mode`, fsynced before rename.
pub fn write_atomic_mode(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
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
    fs::File::open(parent)
        .and_then(|dir| dir.sync_all())
        .with_context(|| format!("syncing directory {:?}", parent))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::verify_ed25519_digest;

    #[test]
    fn keygen_and_sign_digest_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let priv_key = tmp.path().join("keys/builder.key");
        let pub_key = tmp.path().join("builder.pub");
        let pub_b64 = generate_ed25519_keypair(&priv_key, &pub_key).unwrap();
        assert_eq!(fs::read_to_string(&pub_key).unwrap().trim(), pub_b64);

        let img = tmp.path().join("app.cfs");
        fs::write(&img, b"dummy").unwrap();
        let digest = [0x2au8; 32];

        let report = sign_digest_sidecars(
            &img,
            &digest,
            &SignOptions {
                ed25519_key: Some(priv_key),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(report.written_sidecars.len(), 1);
        let sig = fs::read(&report.written_sidecars[0]).unwrap();
        verify_ed25519_digest(&digest, &sig, &pub_b64).unwrap();
    }
}
