//! InitOS-compatible EROFS signature verification (`ed25519-dalek`, `rsa`, `x509-cert`)
//! and optional `initos verify` / `--verify-cmd` hooks (zero OpenSSL).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{bail, ensure, Context, Result};
use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use rsa::{pkcs1::DecodeRsaPublicKey, Pkcs1v15Sign, RsaPublicKey};
use rustix::fs::{fchmod, Mode};
use sha2::{Digest, Sha256};
use x509_cert::der::oid::ObjectIdentifier;
use x509_cert::der::{Decode, Encode};

use crate::config::{env_bool, env_list, env_path, resolve_pub_key_b64, CfsConfig};
use crate::sign::decode_pem_block;
use crate::store::{validate_ref_name, RefBundle};

const EFI_IMAGE_SECURITY_DB_GUID: &str = "d719b2cb-3d3a-4596-a3bc-dad00e67656f";
const DEFAULT_EFI_PATH: &str = "/sys/firmware/efi/efivars";
const EFI_CERT_X509_GUID: [u8; 16] = [
    0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0,
    0x72,
];
const RSA_ENCRYPTION_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");

/// Verification policy applied before fetching objects (`pull`) or accepting a `push`.
#[derive(Debug, Clone, Default)]
pub struct VerifyConfig {
    /// Single Base64-encoded 32-byte Ed25519 public key or file path (verifies `.sig`).
    pub pub_key_b64: Option<String>,
    /// Additional Ed25519 public keys (base64 or file paths); passes if any configured key verifies `.sig`.
    pub pub_keys_b64: Vec<String>,
    /// Verify RSA PKCS#1 v1.5 / SHA-256 `.<key-id>.db.sig` against UEFI `db` certs.
    pub verify_db: bool,
    /// EFI variables directory (default `/sys/firmware/efi/efivars`, matches `INITOS_EFI_PATH`).
    pub efi_path: Option<PathBuf>,
    /// Explicit X.509 certificate files (DER or PEM) to verify `.<key-id>.db.sig` or `.db.sig`.
    pub certs: Vec<PathBuf>,
    /// Run `<initos> verify <STAGED_IMAGE>` on the staged EROFS + sidecars.
    pub initos_bin: Option<PathBuf>,
    /// Arbitrary verification shell command invoked on staged EROFS + sidecars.
    pub verify_cmd: Option<String>,
}

impl VerifyConfig {
    pub fn is_enabled(&self) -> bool {
        self.pub_key_b64.is_some()
            || !self.pub_keys_b64.is_empty()
            || self.verify_db
            || !self.certs.is_empty()
            || self.initos_bin.is_some()
            || self.verify_cmd.is_some()
    }
}

/// CLI/caller verification inputs before merging env vars, `<cas>/config`, and UEFI `db` defaults.
#[derive(Debug, Clone, Default)]
pub struct VerifyInput {
    pub pub_keys: Vec<String>,
    pub verify_db: bool,
    pub efi_path: Option<PathBuf>,
    pub certs: Vec<PathBuf>,
    pub verify_initos: bool,
    pub initos_bin: Option<PathBuf>,
    pub verify_cmd: Option<String>,
}

impl VerifyInput {
    pub fn has_explicit_verifier(&self) -> bool {
        !self.pub_keys.is_empty()
            || self.verify_db
            || !self.certs.is_empty()
            || self.verify_initos
            || self.initos_bin.is_some()
            || self.verify_cmd.is_some()
    }
}

/// Resolve effective verification policy from CLI options, `CFS_*`/`INITOS_*` env vars,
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

    let initos_bin = input
        .initos_bin
        .clone()
        .or_else(|| input.verify_initos.then(|| PathBuf::from("initos")));

    let mut pub_keys = input.pub_keys.clone();
    if pub_keys.is_empty() {
        pub_keys.extend(env_list(&["CFS_PUB_KEY"], ','));
    }
    if pub_keys.is_empty() {
        pub_keys.extend(cfg.pub_keys.iter().cloned());
    }
    if pub_keys.is_empty() && initos_bin.is_none() {
        pub_keys.extend(env_list(&["INITOS_PUB_KEY"], ','));
    }

    let mut certs = input.certs.clone();
    if certs.is_empty() {
        certs.extend(cfg.certs.iter().cloned());
    }

    let efi_path = input
        .efi_path
        .clone()
        .or_else(|| env_path(&["CFS_EFI_PATH", "INITOS_EFI_PATH"]))
        .or_else(|| cfg.efi_path.clone());

    let verify_cmd = input.verify_cmd.clone();
    let verify_db = input.verify_db || cfg.verify_db.unwrap_or(false);

    let mut vcfg = VerifyConfig {
        pub_key_b64: None,
        pub_keys_b64: pub_keys,
        verify_db,
        efi_path: efi_path.clone(),
        certs,
        initos_bin,
        verify_cmd,
    };

    if enforce_default_verify && !vcfg.is_enabled() {
        if default_efi_db_exists(efi_path.as_deref()) {
            vcfg.verify_db = true;
        } else {
            let cfg_path = CfsConfig::path_for_cas(cas);
            bail!(
                "no signing key configured for verification (UEFI db absent at {:?}; configure `pub_key`/`cert`/`verify_db` in {:?}, pass `--pub-key`/`--cert`/`--verify-db`, or pass `--unsigned` for dev/unverified pull)",
                efi_path.as_deref().unwrap_or_else(|| Path::new("/sys/firmware/efi/efivars")),
                cfg_path
            );
        }
    }
    Ok(vcfg)
}

/// Return true if a UEFI `db` variable file exists under `efi_path` (or `/sys/firmware/efi/efivars`).
pub fn default_efi_db_exists(efi_path: Option<&Path>) -> bool {
    let efi_dir = efi_path.unwrap_or_else(|| Path::new(DEFAULT_EFI_PATH));
    efi_dir
        .join(format!("db-{EFI_IMAGE_SECURITY_DB_GUID}"))
        .is_file()
}

#[derive(Debug, Clone)]
pub struct DbCert {
    pub key_id: String,
    pub rsa_pkcs1_der: Vec<u8>,
}

/// Run all configured verification checks against `bundle`.
pub fn verify_bundle(
    cfg: &VerifyConfig,
    ref_name: &str,
    bundle: &RefBundle,
    cas_hint: Option<&Path>,
) -> Result<()> {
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
        let efi_dir = cfg
            .efi_path
            .as_deref()
            .unwrap_or_else(|| Path::new(DEFAULT_EFI_PATH));
        let db_path = efi_dir.join(format!("db-{EFI_IMAGE_SECURITY_DB_GUID}"));
        let data = fs::read(&db_path)
            .with_context(|| format!("reading UEFI db variable at {:?}", db_path))?;
        ensure!(
            data.len() >= 4,
            "UEFI db variable {:?} too short: {} bytes",
            db_path,
            data.len()
        );
        let certs = parse_esl_certs(&data[4..])?;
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

    if cfg.initos_bin.is_some() || cfg.verify_cmd.is_some() {
        run_external_verify(cfg, ref_name, bundle, cas_hint)?;
    }

    Ok(())
}

/// Verify an InitOS Ed25519 `.sig` signature over the raw 32-byte EROFS fs-verity digest.
pub fn verify_ed25519(digest: &[u8; 32], bundle: &RefBundle, pub_key_b64: &str) -> Result<()> {
    let pub_key_bytes = base64::engine::general_purpose::STANDARD
        .decode(pub_key_b64.trim())
        .context("decoding base64 Ed25519 public key")?;
    let key_arr: [u8; 32] = pub_key_bytes.try_into().map_err(|v: Vec<u8>| {
        anyhow::anyhow!("Ed25519 public key must be 32 bytes, got {}", v.len())
    })?;
    let verifying_key =
        VerifyingKey::from_bytes(&key_arr).context("invalid Ed25519 public key")?;

    let sig_sc = bundle
        .sidecars
        .iter()
        .find(|sc| sc.suffix == ".sig")
        .context("missing `.sig` sidecar for Ed25519 verification")?;
    let sig_arr: [u8; 64] = sig_sc.data.as_slice().try_into().map_err(|_| {
        anyhow::anyhow!(
            "Ed25519 `.sig` signature must be 64 bytes, got {}",
            sig_sc.data.len()
        )
    })?;
    let sig = Signature::from_bytes(&sig_arr);
    verifying_key
        .verify_strict(digest, &sig)
        .context("Ed25519 signature verification failed")
}

/// Parse an EFI Signature List (`db` payload without 4-byte attribute header) into RSA certs.
pub fn parse_esl_certs(data: &[u8]) -> Result<Vec<DbCert>> {
    let mut certs = Vec::new();
    let mut offset = 0usize;

    while offset + 28 <= data.len() {
        let sig_type = &data[offset..offset + 16];
        let list_size =
            u32::from_le_bytes(data[offset + 16..offset + 20].try_into().unwrap()) as usize;
        let header_size =
            u32::from_le_bytes(data[offset + 20..offset + 24].try_into().unwrap()) as usize;
        let sig_size =
            u32::from_le_bytes(data[offset + 24..offset + 28].try_into().unwrap()) as usize;

        if list_size == 0 {
            break;
        }
        ensure!(
            list_size >= 28,
            "malformed ESL: signature list at offset {offset} smaller than 28 bytes"
        );
        let sigs_end = offset
            .checked_add(list_size)
            .filter(|&end| end <= data.len())
            .context("malformed ESL: signature list extends past buffer")?;

        if sig_type != EFI_CERT_X509_GUID {
            offset = sigs_end;
            continue;
        }

        let sigs_start = offset
            .checked_add(28)
            .and_then(|v| v.checked_add(header_size))
            .filter(|&s| sig_size >= 16 && s <= sigs_end)
            .context("malformed ESL: invalid X.509 signature header")?;

        let mut sig_off = sigs_start;
        while let Some(next_off) = sig_off.checked_add(sig_size) {
            if next_off > sigs_end {
                break;
            }
            let der = &data[sig_off + 16..next_off];
            if let Ok(cert) = parse_x509_der(der) {
                if !cert.rsa_pkcs1_der.is_empty() {
                    certs.push(cert);
                }
            }
            sig_off = next_off;
        }
        offset = sigs_end;
    }

    Ok(certs)
}

/// Parse a DER or PEM X.509 certificate, extracting `key_id` and RSA PKCS#1 public key bytes.
pub fn parse_x509_der_or_pem(bytes: &[u8]) -> Result<DbCert> {
    if let Ok(text) = std::str::from_utf8(bytes) {
        if let Some(der) = decode_pem_cert(text)? {
            return parse_x509_der(&der);
        }
    }
    parse_x509_der(bytes)
}

fn decode_pem_cert(text: &str) -> Result<Option<Vec<u8>>> {
    decode_pem_block(text, "CERTIFICATE")
}

fn parse_x509_der(der: &[u8]) -> Result<DbCert> {
    let cert = x509_cert::Certificate::from_der(der)
        .map_err(|e| anyhow::anyhow!("invalid X.509 DER certificate: {e}"))?;
    let spki = &cert.tbs_certificate.subject_public_key_info;
    let spki_der = spki
        .to_der()
        .map_err(|e| anyhow::anyhow!("encoding SubjectPublicKeyInfo DER: {e}"))?;
    let key_id = hex::encode(&Sha256::digest(&spki_der)[..8]);
    let rsa_pkcs1_der = if spki.algorithm.oid == RSA_ENCRYPTION_OID {
        spki.subject_public_key
            .as_bytes()
            .unwrap_or_default()
            .to_vec()
    } else {
        Vec::new()
    };
    Ok(DbCert {
        key_id,
        rsa_pkcs1_der,
    })
}

/// Verify `.<key-id>.db.sig` (or `.db.sig` when `allow_generic_db_sig`) using PKCS#1 v1.5 RSA/SHA-256
/// over `SHA256(erofs_verity_digest)`.
pub fn verify_rsa_certs(
    digest: &[u8; 32],
    bundle: &RefBundle,
    certs: &[DbCert],
    allow_generic_db_sig: bool,
) -> Result<()> {
    let signed_digest = Sha256::digest(digest);
    let mut tried = 0usize;

    for cert in certs {
        if cert.rsa_pkcs1_der.is_empty() {
            continue;
        }
        let Ok(rsa_pub) = RsaPublicKey::from_pkcs1_der(&cert.rsa_pkcs1_der) else {
            continue;
        };
        let key_suffix = format!(".{}.db.sig", cert.key_id);
        let mut candidates = bundle
            .sidecars
            .iter()
            .filter(|sc| sc.suffix == key_suffix)
            .collect::<Vec<_>>();
        if candidates.is_empty() && allow_generic_db_sig {
            candidates = bundle
                .sidecars
                .iter()
                .filter(|sc| sc.suffix == ".db.sig")
                .collect();
        }
        for sc in candidates {
            tried += 1;
            if rsa_pub
                .verify(Pkcs1v15Sign::new::<Sha256>(), &signed_digest, &sc.data)
                .is_ok()
            {
                return Ok(());
            }
        }
    }

    if tried == 0 {
        bail!("no matching `.<key-id>.db.sig` sidecar found for trusted X.509 certificates");
    }
    bail!("RSA signature verification failed against all matching `db.sig` sidecars");
}

fn run_external_verify(
    cfg: &VerifyConfig,
    ref_name: &str,
    bundle: &RefBundle,
    cas_hint: Option<&Path>,
) -> Result<()> {
    let parts = validate_ref_name(ref_name)?;
    let leaf = parts
        .last()
        .expect("validate_ref_name guarantees at least one component");

    let parent_dir = cas_hint
        .filter(|p| p.is_dir())
        .or_else(|| cas_hint.and_then(|p| p.parent()).filter(|p| p.is_dir()));
    let stage_dir = match parent_dir {
        Some(parent) => tempfile::Builder::new()
            .prefix(".composefs-verify-")
            .tempdir_in(parent)
            .context("creating staging directory for verification")?,
        None => tempfile::Builder::new()
            .prefix("composefs-verify-")
            .tempdir()
            .context("creating temporary staging directory for verification")?,
    };

    let erofs_path = stage_dir.path().join(leaf);
    fs::write(&erofs_path, &bundle.erofs)
        .with_context(|| format!("staging EROFS image at {:?}", erofs_path))?;
    if let Ok(f) = fs::File::open(&erofs_path) {
        let _ = fchmod(&f, Mode::from_raw_mode(0o444));
    }

    let mut sig_path = None;
    let mut db_sig_path = None;
    let mut basedir_path = None;
    for sc in &bundle.sidecars {
        let path = stage_dir.path().join(format!("{leaf}{}", sc.suffix));
        fs::write(&path, &sc.data)
            .with_context(|| format!("staging sidecar {:?}", sc.suffix))?;
        if let Ok(f) = fs::File::open(&path) {
            let _ = fchmod(&f, Mode::from_raw_mode(0o444));
        }
        if sc.suffix == ".sig" {
            sig_path = Some(path);
        } else if (sc.suffix == ".db.sig" || sc.suffix.ends_with(".db.sig")) && db_sig_path.is_none()
        {
            db_sig_path = Some(path);
        } else if sc.suffix == ".basedir" {
            basedir_path = Some(path);
        }
    }

    if let Some(bin) = &cfg.initos_bin {
        let mut command = Command::new(bin);
        command
            .arg("verify")
            .arg(&erofs_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(k) = &cfg.pub_key_b64 {
            command.env("INITOS_PUB_KEY", k);
        }
        if let Some(efi) = &cfg.efi_path {
            command.env("INITOS_EFI_PATH", efi);
        }
        run_checked(command, &format!("{:?} verify", bin))?;
    }

    if let Some(cmd) = &cfg.verify_cmd {
        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg(cmd)
            .arg("composefs-sync")
            .arg(&erofs_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env("COMPOSEFS_SYNC_REF", ref_name)
            .env("COMPOSEFS_SYNC_DIGEST", hex::encode(bundle.digest))
            .env("COMPOSEFS_SYNC_IMAGE", &erofs_path)
            .env("COMPOSEFS_SYNC_STAGE_DIR", stage_dir.path())
            .env("CFS_SYNC_REF", ref_name)
            .env("CFS_SYNC_DIGEST", hex::encode(bundle.digest))
            .env("CFS_SYNC_IMAGE", &erofs_path)
            .env("CFS_SYNC_STAGE_DIR", stage_dir.path());
        set_optional_env(&mut command, "COMPOSEFS_SYNC_SIG", sig_path.as_deref());
        set_optional_env(&mut command, "COMPOSEFS_SYNC_DB_SIG", db_sig_path.as_deref());
        set_optional_env(&mut command, "COMPOSEFS_SYNC_BASEDIR", basedir_path.as_deref());
        set_optional_env(&mut command, "CFS_SYNC_SIG", sig_path.as_deref());
        set_optional_env(&mut command, "CFS_SYNC_DB_SIG", db_sig_path.as_deref());
        set_optional_env(&mut command, "CFS_SYNC_BASEDIR", basedir_path.as_deref());
        run_checked(command, &format!("verification command {cmd:?}"))?;
    }

    Ok(())
}

fn run_checked(mut command: Command, label: &str) -> Result<()> {
    let output = command
        .output()
        .with_context(|| format!("spawning {label}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        if detail.is_empty() {
            bail!("{label} failed with {}", output.status);
        }
        bail!("{label} failed with {}: {detail}", output.status);
    }
    Ok(())
}

fn set_optional_env(cmd: &mut Command, key: &str, value: Option<&Path>) {
    match value {
        Some(path) => {
            cmd.env(key, path);
        }
        None => {
            cmd.env_remove(key);
        }
    }
}
