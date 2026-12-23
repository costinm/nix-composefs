//! Pure-Rust detached digest signing (Ed25519 and RSA PKCS#1 v1.5 / SHA-256
//! X.509, emitting `.<16-hex-key-id>.sig`) and keypair generation.

use std::collections::HashSet;
use std::fs::{self, DirBuilder};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{bail, ensure, Context, Result};
use base64::Engine;
use ed25519_dalek::pkcs8::DecodePrivateKey as DecodeEd25519PrivateKey;
use ed25519_dalek::{Signer, SigningKey};
use rand::rngs::OsRng;
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::{Pkcs1v15Sign, RsaPrivateKey};
use rustix::fs::{fchmod, open, Mode, OFlags};
use rustix::io::Errno;
use sha2::{Digest, Sha256};

use crate::verify::{detached_sig_path, decode_pem_block, parse_x509_der_or_pem, public_key_id};

/// Options controlling [`sign_digest_sidecars`].
#[derive(Debug, Clone, Default)]
pub struct SignOptions {
    /// Directory containing Ed25519 keys (`image_key.pem` / `image_key.raw` / `builder.key`,
    /// plus `<subdir>/image_key.{pem,raw}` rotation subdirs) and/or RSA X.509 key/cert pairs
    /// (`rsa.{key,crt}`, `sign.{key,crt}`, or `db.{key,crt}`, plus `<subdir>/` rotation subdirs).
    pub sign_keys_dir: Option<PathBuf>,
    /// Explicit RSA PKCS#1 / PKCS#8 private key.
    pub rsa_key: Option<PathBuf>,
    /// Explicit X.509 certificate matching `rsa_key` for `<key-id>`.
    pub rsa_cert: Option<PathBuf>,
    /// Explicit Ed25519 signing key (`builder.key`, `image_key.raw`, or PKCS#8 PEM).
    pub ed25519_key: Option<PathBuf>,
    /// Remove any prior `.sig` or `.*.sig` detached signature files before signing.
    pub replace_sigs: bool,
}

/// Summary of generated detached signature files.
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

/// Sign a 32-byte `digest` for `image_path`, writing detached `.<16-hex-key-id>.sig`
/// files alongside `image_path`.
pub fn sign_digest_sidecars(
    image_path: &Path,
    digest: &[u8; 32],
    opts: &SignOptions,
) -> Result<SignReport> {
    let mut pending: Vec<(String, Vec<u8>)> = Vec::new();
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
        pending.push((format!(".{}.sig", cert.key_id), sig));
    }

    for ed_path in collect_ed25519_key_paths(opts)? {
        let key = load_ed25519_signing_key(&ed_path)?;
        let key_id = public_key_id(key.verifying_key().as_bytes());
        if !signed_key_ids.insert(key_id.clone()) {
            continue;
        }
        let sig = sign_ed25519_digest(digest, &key);
        pending.push((format!(".{key_id}.sig"), sig.to_vec()));
    }

    ensure!(
        !pending.is_empty(),
        "no signing keys found (checked `--keys <DIR>`, `~/.config/cfs/signer.conf` (`sign_keys`), and default `~/.config/cfs/keys`)"
    );

    if opts.replace_sigs {
        remove_existing_sigs(image_path)?;
    }

    let mut written_sidecars = Vec::with_capacity(pending.len());
    for (suffix, sig) in pending {
        let sig_path = detached_sig_path(image_path, &suffix);
        write_atomic_mode(&sig_path, &sig, 0o444)?;
        written_sidecars.push(sig_path);
    }

    Ok(SignReport {
        image_path: image_path.to_path_buf(),
        erofs_digest: hex::encode(digest),
        written_sidecars,
    })
}

fn collect_rsa_key_pairs(opts: &SignOptions) -> Result<Vec<(PathBuf, PathBuf)>> {
    const RSA_PAIR_NAMES: &[(&str, &str)] = &[("rsa.key", "rsa.crt")];

    let mut pairs = Vec::new();
    match (&opts.rsa_key, &opts.rsa_cert) {
        (Some(k), Some(c)) => pairs.push((k.clone(), c.clone())),
        (Some(_), None) => bail!("`--rsa-key` requires `--rsa-cert` to derive the certificate key ID"),
        (None, Some(_)) => bail!("`--rsa-cert` requires `--rsa-key`"),
        (None, None) => {}
    }

    if let Some(dir) = &opts.sign_keys_dir {
        for (k_name, c_name) in RSA_PAIR_NAMES {
            let k = dir.join(k_name);
            let c = dir.join(c_name);
            if k.is_file() {
                ensure!(c.is_file(), "found {:?} without matching {:?}", k, c);
                pairs.push((k, c));
            }
        }
        if dir.is_dir() {
            let mut subdirs: Vec<PathBuf> = fs::read_dir(dir)?
                .filter_map(|e| e.ok().map(|entry| entry.path()))
                .filter(|p| p.is_dir())
                .collect();
            subdirs.sort();
            for sub in subdirs {
                for (k_name, c_name) in RSA_PAIR_NAMES {
                    let k = sub.join(k_name);
                    let c = sub.join(c_name);
                    if k.is_file() {
                        ensure!(c.is_file(), "found {:?} without matching {:?}", k, c);
                        pairs.push((k, c));
                    }
                }
            }
        }
    }

    Ok(pairs)
}

fn collect_ed25519_key_paths(opts: &SignOptions) -> Result<Vec<PathBuf>> {
    let mut keys = Vec::new();
    if let Some(p) = &opts.ed25519_key {
        keys.push(p.clone());
    }
    if let Some(dir) = &opts.sign_keys_dir {
        if opts.ed25519_key.is_none() {
            for candidate in ["image_key.pem", "image_key.raw"] {
                let p = dir.join(candidate);
                if p.is_file() {
                    keys.push(p);
                    break;
                }
            }
        }
        if dir.is_dir() {
            let mut subdirs: Vec<PathBuf> = fs::read_dir(dir)?
                .filter_map(|e| e.ok().map(|entry| entry.path()))
                .filter(|p| p.is_dir())
                .collect();
            subdirs.sort();
            for sub in subdirs {
                for candidate in ["image_key.pem", "image_key.raw"] {
                    let p = sub.join(candidate);
                    if p.is_file() {
                        keys.push(p);
                        break;
                    }
                }
            }
        }
    }
    Ok(keys)
}

fn is_hex16(s: &str) -> bool {
    s.len() == 16
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// True for recognized detached signature suffixes belonging to a single image:
/// `.<16-hex-key-id>.sig`, legacy `.sig`, legacy `.db.sig`, and legacy `.<16-hex-key-id>.db.sig`.
pub fn is_recognized_sig_suffix(suffix: &str) -> bool {
    if suffix == ".sig" || suffix == ".db.sig" {
        return true;
    }
    if let Some(mid) = suffix.strip_prefix('.').and_then(|s| s.strip_suffix(".sig")) {
        if is_hex16(mid) {
            return true;
        }
        if let Some(kid) = mid.strip_suffix(".db") {
            return is_hex16(kid);
        }
    }
    false
}

/// Remove recognized detached signature files (`<image>.<16-hex>.sig`, legacy `.sig`,
/// `.db.sig`, and `.<16-hex>.db.sig`) alongside `image_path`.
pub fn remove_existing_sigs(image_path: &Path) -> Result<()> {
    let Some(parent) = image_path
        .parent()
        .map(|p| if p.as_os_str().is_empty() { Path::new(".") } else { p })
    else {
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
        if is_recognized_sig_suffix(suffix) {
            let path = entry.path();
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(e).with_context(|| format!("removing stale signature {:?}", path));
                }
            }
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

struct TempCleanup(Option<PathBuf>);

impl Drop for TempCleanup {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = fs::remove_file(path);
        }
    }
}

/// Atomically write `bytes` to `path` with POSIX `mode`, optionally fsynced before rename.
pub fn write_atomic_mode_sync(path: &Path, bytes: &[u8], mode: u32, sync: bool) -> Result<()> {
    static NEXT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .with_context(|| format!("creating directory {:?}", parent))?;

    let pid = std::process::id();
    let mut created = None;
    for _ in 0..64 {
        let seq = NEXT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".tmp-{pid}-{seq}"));
        match open(
            &tmp_path,
            OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        ) {
            Ok(fd) => {
                created = Some((tmp_path, fd));
                break;
            }
            Err(Errno::EXIST) => continue,
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("creating temp file in {:?}", parent));
            }
        }
    }
    let (tmp_path, fd) =
        created.with_context(|| format!("creating unique temp file in {:?}", parent))?;
    let mut guard = TempCleanup(Some(tmp_path.clone()));

    let mut file = fs::File::from(fd);
    file.write_all(bytes)
        .with_context(|| format!("writing {:?}", path))?;
    if sync {
        file.sync_all()
            .with_context(|| format!("syncing {:?}", path))?;
    }
    fchmod(&file, Mode::from_raw_mode(mode))
        .with_context(|| format!("setting permissions {:#o} on {:?}", mode, path))?;
    drop(file);

    fs::rename(&tmp_path, path)
        .with_context(|| format!("persisting {:?}", path))?;
    guard.0 = None;
    if sync {
        fs::File::open(parent)
            .and_then(|dir| dir.sync_all())
            .with_context(|| format!("syncing directory {:?}", parent))?;
    }
    Ok(())
}

/// Atomically write `bytes` to `path` with POSIX `mode`, fsynced before rename.
pub fn write_atomic_mode(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    write_atomic_mode_sync(path, bytes, mode, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::{ed25519_key_id_from_b64, parse_trusted_public_key};

    #[test]
    fn keygen_and_sign_digest_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let priv_key = tmp.path().join("keys/builder.key");
        let pub_key = tmp.path().join("builder.pub");
        let pub_b64 = generate_ed25519_keypair(&priv_key, &pub_key).unwrap();
        let key_id = ed25519_key_id_from_b64(&pub_b64).unwrap();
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
        assert_eq!(
            report.written_sidecars[0],
            tmp.path().join(format!("app.cfs.{key_id}.sig"))
        );
        let sig = fs::read(&report.written_sidecars[0]).unwrap();
        let parsed = parse_trusted_public_key(fs::read(&pub_key).unwrap().as_slice()).unwrap();
        assert_eq!(parsed.key_id(), key_id);
        parsed.verify_digest(&digest, &sig).unwrap();
    }

    #[test]
    fn replace_sigs_preserves_existing_sidecars_if_no_keys_found() {
        let tmp = tempfile::tempdir().unwrap();
        let img = tmp.path().join("app.cfs");
        let existing_sig = tmp.path().join("app.cfs.sig");
        fs::write(&img, b"dummy").unwrap();
        fs::write(&existing_sig, b"existing-sig").unwrap();

        let err = sign_digest_sidecars(
            &img,
            &[0x11u8; 32],
            &SignOptions {
                replace_sigs: true,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("no signing keys found"), "{err:#}");
        assert_eq!(fs::read(&existing_sig).unwrap(), b"existing-sig");
    }

    #[test]
    fn remove_existing_sigs_only_removes_recognized_suffixes() {
        let tmp = tempfile::tempdir().unwrap();
        let img = tmp.path().join("app.cfs");
        fs::write(&img, b"img").unwrap();

        let kid = "0123456789abcdef";
        let upper_kid = "0123456789ABCDEF";
        let removed = [
            "app.cfs.sig",
            "app.cfs.db.sig",
            &format!("app.cfs.{kid}.sig"),
            &format!("app.cfs.{kid}.db.sig"),
        ];
        let kept = [
            "app.cfs.debug.cfs",
            &format!("app.cfs.debug.cfs.{kid}.sig"),
            "app.cfs.debug.cfs.sig",
            "app.cfs.nothex.sig",
            &format!("app.cfs.{upper_kid}.sig"),
        ];
        for name in removed.iter().chain(kept.iter()) {
            fs::write(tmp.path().join(name), b"x").unwrap();
        }

        remove_existing_sigs(&img).unwrap();

        for name in removed {
            assert!(!tmp.path().join(name).exists(), "expected {name} removed");
        }
        for name in kept {
            assert!(tmp.path().join(name).exists(), "expected {name} preserved");
        }
    }
}
