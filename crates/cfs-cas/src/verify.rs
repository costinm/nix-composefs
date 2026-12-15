//! EROFS signature verification policy (`ed25519`, `rsa`, `x509-cert`, UEFI `db`)
//! with zero OpenSSL.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, ensure, Context, Result};

pub use cfs_sig::verify::{
    default_efi_db_exists, parse_esl_certs, parse_x509_der_or_pem, read_efi_db,
    verify_ed25519_digest, verify_rsa_digest_with_certs, DbCert, DEFAULT_EFI_PATH,
    EFI_IMAGE_SECURITY_DB_GUID,
};

use crate::config::{env_bool, env_list, env_path, resolve_pub_key_b64, CfsConfig};
use crate::store::RefBundle;

/// Verification policy applied before accepting objects (`pull`, `push`, or `mount`).
#[derive(Debug, Clone, Default)]
pub struct VerifyConfig {
    /// Single Base64-encoded 32-byte Ed25519 public key or file path (verifies `.sig`).
    pub pub_key_b64: Option<String>,
    /// Additional Ed25519 public keys (base64 or file paths); passes if any configured key verifies `.sig`.
    pub pub_keys_b64: Vec<String>,
    /// Verify RSA PKCS#1 v1.5 / SHA-256 `.<key-id>.db.sig` against UEFI `db` certs.
    pub verify_db: bool,
    /// EFI variables directory (default `/sys/firmware/efi/efivars`).
    pub efi_path: Option<PathBuf>,
    /// Explicit X.509 certificate files (DER or PEM) to verify `.<key-id>.db.sig` or `.db.sig`.
    pub certs: Vec<PathBuf>,
}

impl VerifyConfig {
    pub fn is_enabled(&self) -> bool {
        self.pub_key_b64.is_some()
            || !self.pub_keys_b64.is_empty()
            || self.verify_db
            || !self.certs.is_empty()
    }
}

/// CLI/caller verification inputs before merging env vars, `<cas>/config`, and UEFI `db` defaults.
#[derive(Debug, Clone, Default)]
pub struct VerifyInput {
    pub pub_keys: Vec<String>,
    pub verify_db: bool,
    pub efi_path: Option<PathBuf>,
    pub certs: Vec<PathBuf>,
}

impl VerifyInput {
    pub fn has_explicit_verifier(&self) -> bool {
        !self.pub_keys.is_empty() || self.verify_db || !self.certs.is_empty()
    }
}

/// Resolve effective verification policy from CLI options, `CFS_*` env vars,
/// `<cas>/config`, and default UEFI `db` detection.
pub fn resolve_verify_config(
    cas: &Path,
    input: &VerifyInput,
    cfg: &CfsConfig,
    cli_unsigned: bool,
    enforce_default_verify: bool,
) -> Result<VerifyConfig> {
    if cli_unsigned {
        return Ok(VerifyConfig::default());
    }
    let env_unsigned = env_bool(&["CFS_UNSIGNED"])?.unwrap_or(false);
    if !input.has_explicit_verifier() && (env_unsigned || cfg.unsigned.unwrap_or(false)) {
        return Ok(VerifyConfig::default());
    }

    let mut pub_keys = input.pub_keys.clone();
    if pub_keys.is_empty() {
        pub_keys.extend(env_list(&["CFS_PUB_KEY"], ','));
    }
    if pub_keys.is_empty() {
        pub_keys.extend(cfg.pub_keys.iter().cloned());
    }

    let mut certs = input.certs.clone();
    if certs.is_empty() {
        certs.extend(cfg.certs.iter().cloned());
    }

    let efi_path = input
        .efi_path
        .clone()
        .or_else(|| env_path(&["CFS_EFI_PATH"]))
        .or_else(|| cfg.efi_path.clone());

    let verify_db = input.verify_db || cfg.verify_db.unwrap_or(false);

    let mut vcfg = VerifyConfig {
        pub_key_b64: None,
        pub_keys_b64: pub_keys,
        verify_db,
        efi_path: efi_path.clone(),
        certs,
    };

    if enforce_default_verify && !vcfg.is_enabled() {
        if default_efi_db_exists(efi_path.as_deref()) {
            vcfg.verify_db = true;
        } else {
            let cfg_path = CfsConfig::path_for_cas(cas);
            bail!(
                "no signing key configured for verification (UEFI db absent at {:?}; configure `pub_key`/`cert`/`verify_db` in {:?}, pass `--pub-key`/`--cert`/`--verify-db`, or pass `--unsigned` for dev/unverified pull)",
                efi_path.as_deref().unwrap_or_else(|| Path::new(DEFAULT_EFI_PATH)),
                cfg_path
            );
        }
    }
    Ok(vcfg)
}

/// Run all configured verification checks against `bundle`.
pub fn verify_bundle(cfg: &VerifyConfig, bundle: &RefBundle) -> Result<()> {
    let mut ed25519_keys = Vec::new();
    if let Some(k) = &cfg.pub_key_b64 {
        ed25519_keys.push(k.as_str());
    }
    for k in &cfg.pub_keys_b64 {
        ed25519_keys.push(k.as_str());
    }
    if !ed25519_keys.is_empty() {
        let mut last_err = None;
        let mut verified = false;
        for spec in ed25519_keys {
            match resolve_pub_key_b64(spec).and_then(|b64| verify_ed25519(&bundle.digest, bundle, &b64)) {
                Ok(()) => {
                    verified = true;
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        if !verified {
            return Err(last_err.expect("ed25519_keys is non-empty"));
        }
    }

    if cfg.verify_db {
        let certs: Vec<DbCert> = read_efi_db(cfg.efi_path.as_deref())?
            .into_iter()
            .filter(|c| !c.rsa_pkcs1_der.is_empty())
            .collect();
        ensure!(!certs.is_empty(), "no X.509 RSA certificates found in UEFI db");
        verify_rsa_certs(&bundle.digest, bundle, &certs, false)
            .context("UEFI db signature verification failed")?;
    }

    if !cfg.certs.is_empty() {
        let mut certs = Vec::with_capacity(cfg.certs.len());
        for path in &cfg.certs {
            let bytes = fs::read(path)
                .with_context(|| format!("reading X.509 certificate {:?}", path))?;
            certs.push(
                parse_x509_der_or_pem(&bytes)
                    .with_context(|| format!("parsing X.509 certificate {:?}", path))?,
            );
        }
        verify_rsa_certs(&bundle.digest, bundle, &certs, true)
            .context("X.509 certificate signature verification failed")?;
    }

    Ok(())
}

/// Verify an Ed25519 `.sig` sidecar over the raw 32-byte EROFS fs-verity digest.
pub fn verify_ed25519(digest: &[u8; 32], bundle: &RefBundle, pub_key_b64: &str) -> Result<()> {
    let sig_sc = bundle
        .sidecars
        .iter()
        .find(|sc| sc.suffix == ".sig")
        .context("missing `.sig` sidecar for Ed25519 verification")?;
    verify_ed25519_digest(digest, &sig_sc.data, pub_key_b64)
}

/// Verify `.<key-id>.db.sig` (or `.db.sig` when `allow_generic_db_sig`) using
/// PKCS#1 v1.5 RSA/SHA-256 over `SHA256(erofs_verity_digest)`.
pub fn verify_rsa_certs(
    digest: &[u8; 32],
    bundle: &RefBundle,
    certs: &[DbCert],
    allow_generic_db_sig: bool,
) -> Result<()> {
    verify_rsa_digest_with_certs(digest, certs, allow_generic_db_sig, |suffix| {
        Ok(bundle
            .sidecars
            .iter()
            .filter(|sc| sc.suffix == suffix)
            .map(|sc| sc.data.clone())
            .collect())
    })
}
