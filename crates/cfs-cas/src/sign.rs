//! CAS-aware EROFS image signing and builder keypair management backed by
//! [`cfs_sig::sign`].

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use base64::Engine;

pub use cfs_sig::decode_pem_block;
pub use cfs_sig::sign::{
    generate_ed25519_keypair, load_ed25519_signing_key, load_rsa_private_key, remove_existing_sigs,
    sign_digest_sidecars, sign_ed25519_digest, sign_rsa_digest, write_atomic_mode, SignOptions,
    SignReport,
};

use crate::config::CfsConfig;
use crate::store::CasStore;
use fs_verity::compute_verity_sha256 as compute_verity;

/// Sign an image file directly using its `fsverity-sha256-12` digest,
/// writing detached `.sig` / `.<key-id>.db.sig` sidecars.
pub fn sign_image_file(image_path: &Path, opts: &SignOptions) -> Result<SignReport> {
    let resolved_img = image_path
        .canonicalize()
        .with_context(|| format!("resolving image {:?}", image_path))?;
    let payload =
        fs::read(&resolved_img).with_context(|| format!("reading image {:?}", image_path))?;
    let digest = compute_verity(&payload);
    sign_digest_sidecars(image_path, &digest, opts)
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

/// Sign an EROFS ref inside `<cas>/images/refs/` (accepting `.cfs`, `.erofs`, or a direct file path).
pub fn sign_ref_in_cas(cas: &Path, target: &str, opts: &SignOptions) -> Result<SignReport> {
    let direct = Path::new(target);
    if direct.components().count() > 1 && direct.is_file() {
        return sign_image_file(direct, opts);
    }
    let store = CasStore::open_existing(cas)?;
    if let Some(resolved) = store.resolve_ref_name(target)? {
        let leaf = store.resolve_leaf_ref(&resolved)?;
        let refs_dir = store.root().join("images/refs");
        let leaf_path = refs_dir.join(&leaf);
        let report = sign_image_file(&leaf_path, opts)?;
        if leaf != resolved && opts.replace_sigs {
            remove_existing_sigs(&refs_dir.join(&resolved))?;
        }
        return Ok(report);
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
