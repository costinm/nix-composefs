//! Key-ID-indexed EROFS detached signature verification (Ed25519 and RSA X.509)
//! in pure Rust.
//!
//! Trust directory resolution:
//! - System mode: `/z/c/initos/trust` if present, else `/run/trust/cfs` if present,
//!   else `<cas>/trust` (no fallback on permission errors, non-dirs, or broken symlinks).
//! - Regular-user mode: `$XDG_CONFIG_HOME/cfs/trust` (`~/.config/cfs/trust`), else `<cas>/trust`.
//!
//! TODO: support signer-issued X.509 builder certificates (with a CN identifying
//! builders) so signers can verify builder outputs without `--unverified`.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::{bail, ensure, Context, Result};
use cfs_sig::verify::parse_trusted_public_key;

use crate::config::{
    default_user_trust_dir, env_bool, CfsConfig, DEFAULT_RUNTIME_TRUST_DIR, DEFAULT_STATE_TRUST_DIR,
    DEFAULT_TRUST_DIR_NAME,
};
use crate::store::{parse_keyed_sig_suffix, RefBundle};

/// Resolve the active trust directory for `cas`, using `runtime_trust_dir`
/// exclusively unless it is definitely absent (`NotFound`). Permission errors,
/// non-directories, and dangling symlinks do not fall back to `<cas>/trust`.
pub fn resolve_trust_dir_with_runtime(cas: &Path, runtime_trust_dir: &Path) -> PathBuf {
    match fs::symlink_metadata(runtime_trust_dir) {
        Err(e) if e.kind() == ErrorKind::NotFound => cas.join(DEFAULT_TRUST_DIR_NAME),
        _ => runtime_trust_dir.to_path_buf(),
    }
}

/// Resolve the active system trust directory in priority order:
/// `state_trust_dir` (`/z/c/initos/trust`) -> `runtime_trust_dir` (`/run/trust/cfs`) -> `<cas>/trust`.
/// Only `ErrorKind::NotFound` falls through; permission errors, non-directories,
/// and dangling symlinks fail closed on the first existing entry.
pub fn resolve_trust_dir_with_defaults(
    cas: &Path,
    state_trust_dir: &Path,
    runtime_trust_dir: &Path,
) -> PathBuf {
    match fs::symlink_metadata(state_trust_dir) {
        Err(e) if e.kind() == ErrorKind::NotFound => {
            resolve_trust_dir_with_runtime(cas, runtime_trust_dir)
        }
        _ => state_trust_dir.to_path_buf(),
    }
}

/// Resolve the active trust directory (`/z/c/initos/trust`, else `/run/trust/cfs`, else `<cas>/trust`).
pub fn resolve_trust_dir(cas: &Path) -> PathBuf {
    resolve_trust_dir_with_defaults(
        cas,
        Path::new(DEFAULT_STATE_TRUST_DIR),
        Path::new(DEFAULT_RUNTIME_TRUST_DIR),
    )
}

/// Resolve the active trust directory for system mode vs regular-user mode.
///
/// - System mode (`user_mode == false`): `/z/c/initos/trust` unless `NotFound`,
///   else `/run/trust/cfs` unless `NotFound`, else `<cas>/trust`.
/// - Regular-user mode (`user_mode == true`): `$XDG_CONFIG_HOME/cfs/trust` / `~/.config/cfs/trust`
///   unless `NotFound`, in which case fall back to `<cas>/trust` only if `<cas>/trust` is not
///   `NotFound` (otherwise return the user config trust path so errors point there).
pub fn resolve_trust_dir_for_mode(cas: &Path, user_mode: bool) -> PathBuf {
    let user_trust = default_user_trust_dir();
    resolve_trust_dir_for_mode_with_dirs(
        cas,
        user_mode,
        Path::new(DEFAULT_STATE_TRUST_DIR),
        Path::new(DEFAULT_RUNTIME_TRUST_DIR),
        user_trust.as_deref(),
    )
}

fn resolve_trust_dir_for_mode_with_dirs(
    cas: &Path,
    user_mode: bool,
    state_trust_dir: &Path,
    runtime_trust_dir: &Path,
    user_config_trust_dir: Option<&Path>,
) -> PathBuf {
    if !user_mode {
        return resolve_trust_dir_with_defaults(cas, state_trust_dir, runtime_trust_dir);
    }
    let cas_trust = cas.join(DEFAULT_TRUST_DIR_NAME);
    if let Some(user_trust) = user_config_trust_dir {
        return match fs::symlink_metadata(user_trust) {
            Err(e) if e.kind() == ErrorKind::NotFound => {
                match fs::symlink_metadata(&cas_trust) {
                    Err(e) if e.kind() == ErrorKind::NotFound => user_trust.to_path_buf(),
                    _ => cas_trust,
                }
            }
            _ => user_trust.to_path_buf(),
        };
    }
    cas_trust
}

/// Verification policy applied before accepting objects (`pull`, `push`, `verify`, or `mount`).
///
/// TODO: add X.509 builder certificate chain verification (matching signer-issued
/// certificates with a builder CN, compatible with `ssh-mesh` and PKI certs).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifyConfig {
    /// Directory containing extensionless `<16-hex-key-id>` public key files;
    /// `None` only in explicit `--unverified` mode.
    pub trust_dir: Option<PathBuf>,
}

impl VerifyConfig {
    /// Enforce signature verification against `dir`.
    pub fn for_dir(dir: impl Into<PathBuf>) -> Self {
        Self {
            trust_dir: Some(dir.into()),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.trust_dir.is_some()
    }
}

fn resolve_unverified_inner(
    cli_verify: bool,
    cli_unverified: bool,
    env_unverified: Option<bool>,
    cfg_unverified: Option<bool>,
    default_unverified: bool,
) -> bool {
    if cli_verify {
        return false;
    }
    if cli_unverified {
        return true;
    }
    if let Some(env_val) = env_unverified {
        return env_val;
    }
    if let Some(cfg_val) = cfg_unverified {
        return cfg_val;
    }
    default_unverified
}

/// Resolve whether signature verification is bypassed, in precedence order:
/// CLI `--verify` -> CLI `--unverified` -> `$CFS_UNVERIFIED` -> `config.unverified` -> `default_unverified`.
pub fn resolve_unverified(
    cli_verify: bool,
    cli_unverified: bool,
    cfg: &CfsConfig,
    default_unverified: bool,
) -> Result<bool> {
    Ok(resolve_unverified_inner(
        cli_verify,
        cli_unverified,
        env_bool(&["CFS_UNVERIFIED"])?,
        cfg.unverified,
        default_unverified,
    ))
}

/// Resolve verification policy for normal CLI commands (`pull`, `serve`, etc.).
pub fn resolve_verify_config(
    cas: &Path,
    cfg: &CfsConfig,
    cli_unverified: bool,
    default_unverified: bool,
) -> Result<VerifyConfig> {
    if resolve_unverified(false, cli_unverified, cfg, default_unverified)? {
        return Ok(VerifyConfig::default());
    }
    Ok(VerifyConfig::for_dir(resolve_trust_dir(cas)))
}

/// Resolve verification policy for `--restricted` service mode, ignoring `CFS_*`
/// environment variables and config `unverified`.
pub fn resolve_restricted_verify_config(cas: &Path) -> VerifyConfig {
    VerifyConfig::for_dir(resolve_trust_dir(cas))
}

/// Verify `bundle` by directly opening `<trust_dir>/<key-id>` for each detached
/// `.<16-hex-key-id>.sig` present on the bundle (no directory scan).
///
/// Missing key files (`ENOENT`) advance to the next detached signature key ID.
/// Once `<trust_dir>/<key-id>` exists, key-ID mismatch, parse error, or signature
/// verification failure fails immediately with no fallback.
pub fn verify_bundle(cfg: &VerifyConfig, bundle: &RefBundle) -> Result<()> {
    let Some(trust_dir) = &cfg.trust_dir else {
        return Ok(());
    };

    let sigs: Vec<(&str, &[u8])> = bundle
        .sidecars
        .iter()
        .filter_map(|sc| parse_keyed_sig_suffix(&sc.suffix).map(|kid| (kid, sc.data.as_slice())))
        .collect();
    ensure!(
        !sigs.is_empty(),
        "image has no detached `.<key-id>.sig` signature"
    );
    match fs::metadata(trust_dir) {
        Ok(meta) => ensure!(
            meta.is_dir(),
            "trusted key path {:?} is not a directory",
            trust_dir
        ),
        Err(e) if e.kind() == ErrorKind::NotFound => bail!(
            "trusted key directory {:?} not found (install extensionless `<key-id>` public keys there)",
            trust_dir
        ),
        Err(e) => {
            return Err(e)
                .with_context(|| format!("accessing trusted key directory {:?}", trust_dir));
        }
    }

    let mut unmatched = Vec::with_capacity(sigs.len());
    for (key_id, sig_bytes) in sigs {
        let key_path = trust_dir.join(key_id);
        let bytes = match fs::read(&key_path) {
            Ok(b) => b,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                unmatched.push(key_id);
                continue;
            }
            Err(e) => {
                return Err(e).with_context(|| format!("reading trusted key {:?}", key_path));
            }
        };
        let key = parse_trusted_public_key(&bytes)
            .with_context(|| format!("parsing trusted key {:?}", key_path))?;
        ensure!(
            key.key_id() == key_id,
            "trusted key {:?} hashes to key ID {}, expected {}",
            key_path,
            key.key_id(),
            key_id
        );
        key.verify_digest(&bundle.digest, sig_bytes)
            .with_context(|| format!("signature verification failed for key {:?}", key_path))?;
        return Ok(());
    }

    bail!(
        "no trusted key in {:?} matched detached signature key ID(s): [{}]",
        trust_dir,
        unmatched.join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use cfs_sig::sign::{sign_ed25519_digest, sign_rsa_digest};
    use cfs_sig::verify::public_key_id;
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;
    use rsa::pkcs1::EncodeRsaPublicKey;
    use rsa::RsaPrivateKey;
    use x509_cert::der::asn1::BitString;
    use x509_cert::der::oid::ObjectIdentifier;
    use x509_cert::der::Encode;
    use x509_cert::name::Name;
    use x509_cert::serial_number::SerialNumber;
    use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
    use x509_cert::time::{Time, Validity};
    use x509_cert::{Certificate, TbsCertificate, Version};

    use crate::store::Sidecar;

    const ED25519_SPKI_PREFIX: [u8; 12] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];

    fn make_bundle(digest: [u8; 32], sigs: Vec<(String, Vec<u8>)>) -> RefBundle {
        RefBundle {
            digest,
            erofs: Vec::new(),
            sidecars: sigs
                .into_iter()
                .map(|(kid, data)| Sidecar {
                    suffix: format!(".{kid}.sig"),
                    data,
                })
                .collect(),
        }
    }

    fn make_rsa_cert() -> (RsaPrivateKey, Vec<u8>, Vec<u8>, String) {
        let priv_key = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
        let pkcs1_der = priv_key.to_public_key().to_pkcs1_der().unwrap();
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
        let key_id = public_key_id(&spki.to_der().unwrap());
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
        let der = cert.to_der().unwrap();
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(&der)
        )
        .into_bytes();
        (priv_key, der, pem, key_id)
    }

    #[test]
    fn runtime_trust_dir_is_exclusive_without_fallback() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let cas = tmp.path().join("cas");
        let cas_trust = cas.join("trust");
        let runtime_trust = tmp.path().join("run-trust");
        fs::create_dir_all(&cas_trust).unwrap();

        let digest = [0x44u8; 32];
        let sk = SigningKey::generate(&mut OsRng);
        let raw = sk.verifying_key().to_bytes();
        let kid = public_key_id(&raw);
        let sig = sign_ed25519_digest(&digest, &sk).to_vec();
        fs::write(cas_trust.join(&kid), raw).unwrap();
        let bundle = make_bundle(digest, vec![(kid, sig)]);

        assert_eq!(resolve_trust_dir_with_runtime(&cas, &runtime_trust), cas_trust);
        verify_bundle(&VerifyConfig::for_dir(resolve_trust_dir_with_runtime(&cas, &runtime_trust)), &bundle).unwrap();

        // Even an empty runtime dir blocks fallback to `<cas>/trust`.
        fs::create_dir_all(&runtime_trust).unwrap();
        assert_eq!(
            resolve_trust_dir_with_runtime(&cas, &runtime_trust),
            runtime_trust
        );
        fs::remove_dir(&runtime_trust).unwrap();

        // Regular file at runtime_trust does not fall back and fails closed.
        fs::write(&runtime_trust, b"not-a-dir").unwrap();
        let resolved_file = resolve_trust_dir_with_runtime(&cas, &runtime_trust);
        assert_eq!(resolved_file, runtime_trust);
        let err = verify_bundle(&VerifyConfig::for_dir(resolved_file), &bundle).unwrap_err();
        assert!(format!("{err:#}").contains("not a directory"), "{err:#}");
        fs::remove_file(&runtime_trust).unwrap();

        // Dangling symlink at runtime_trust does not fall back and fails closed.
        std::os::unix::fs::symlink(tmp.path().join("missing-target"), &runtime_trust).unwrap();
        let resolved_link = resolve_trust_dir_with_runtime(&cas, &runtime_trust);
        assert_eq!(resolved_link, runtime_trust);
        let err = verify_bundle(&VerifyConfig::for_dir(resolved_link), &bundle).unwrap_err();
        assert!(format!("{err:#}").contains("not found"), "{err:#}");
        fs::remove_file(&runtime_trust).unwrap();

        // Inaccessible parent directory (PermissionDenied) does not fall back and fails closed.
        if rustix::process::geteuid().as_raw() != 0 {
            let locked_parent = tmp.path().join("locked");
            let locked_trust = locked_parent.join("cfs");
            fs::create_dir_all(&locked_trust).unwrap();
            struct RestoreMode(PathBuf);
            impl Drop for RestoreMode {
                fn drop(&mut self) {
                    let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
                }
            }
            let _guard = RestoreMode(locked_parent.clone());
            fs::set_permissions(&locked_parent, fs::Permissions::from_mode(0o000)).unwrap();

            let resolved_locked = resolve_trust_dir_with_runtime(&cas, &locked_trust);
            assert_eq!(resolved_locked, locked_trust);
            let err = verify_bundle(&VerifyConfig::for_dir(resolved_locked), &bundle).unwrap_err();
            assert!(
                format!("{err:#}").to_ascii_lowercase().contains("permission denied"),
                "{err:#}"
            );
        }
    }

    #[test]
    fn verify_bundle_direct_key_id_lookup_and_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let trust = tmp.path().join("trust");
        fs::create_dir_all(&trust).unwrap();
        let digest = [0x33u8; 32];

        let ed1 = SigningKey::generate(&mut OsRng);
        let ed1_raw = ed1.verifying_key().to_bytes();
        let ed1_id = public_key_id(&ed1_raw);
        let ed1_sig = sign_ed25519_digest(&digest, &ed1).to_vec();

        let ed2 = SigningKey::generate(&mut OsRng);
        let ed2_raw = ed2.verifying_key().to_bytes();
        let ed2_id = public_key_id(&ed2_raw);
        let ed2_sig = sign_ed25519_digest(&digest, &ed2).to_vec();

        let (rsa_priv, rsa_der, rsa_pem, rsa_id) = make_rsa_cert();
        let rsa_sig = sign_rsa_digest(&digest, &rsa_priv).unwrap();

        let cfg = VerifyConfig::for_dir(&trust);

        // Ed25519 raw, base64, and SPKI PEM encodings verify cleanly.
        let mut ed2_spki = Vec::with_capacity(44);
        ed2_spki.extend_from_slice(&ED25519_SPKI_PREFIX);
        ed2_spki.extend_from_slice(&ed2_raw);
        let ed2_pem = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(&ed2_spki)
        );
        for encoded in [
            ed2_raw.to_vec(),
            format!("{}\n", base64::engine::general_purpose::STANDARD.encode(ed2_raw)).into_bytes(),
            ed2_pem.into_bytes(),
        ] {
            fs::write(trust.join(&ed2_id), encoded).unwrap();
            let rotated = make_bundle(digest, vec![(ed1_id.clone(), ed1_sig.clone()), (ed2_id.clone(), ed2_sig.clone())]);
            verify_bundle(&cfg, &rotated).unwrap();
        }

        // RSA DER and PEM certificates verify cleanly.
        for encoded in [rsa_der.clone(), rsa_pem] {
            fs::write(trust.join(&rsa_id), encoded).unwrap();
            verify_bundle(&cfg, &make_bundle(digest, vec![(rsa_id.clone(), rsa_sig.clone())])).unwrap();
        }

        // Once key file exists for ed1_id, a bad signature fails immediately with no fallback to ed2_id.
        fs::write(trust.join(&ed1_id), ed1_raw).unwrap();
        let mut bad_ed1_sig = ed1_sig.clone();
        bad_ed1_sig[0] ^= 0xff;
        let err = verify_bundle(
            &cfg,
            &make_bundle(digest, vec![(ed1_id.clone(), bad_ed1_sig), (ed2_id.clone(), ed2_sig.clone())]),
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("signature verification failed"), "{err:#}");

        // Misnamed key file (<ed1_id> containing ed2's key) fails immediately with key ID mismatch.
        fs::write(trust.join(&ed1_id), ed2_raw).unwrap();
        let err = verify_bundle(
            &cfg,
            &make_bundle(digest, vec![(ed1_id.clone(), ed1_sig), (ed2_id.clone(), ed2_sig.clone())]),
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("hashes to key ID"), "{err:#}");

        // Algorithm mismatch (RSA key file with 64-byte Ed25519 sig; Ed25519 key file with 256-byte RSA sig).
        assert!(verify_bundle(
            &cfg,
            &make_bundle(digest, vec![(rsa_id, vec![0u8; 64])])
        )
        .is_err());
        assert!(verify_bundle(
            &cfg,
            &make_bundle(digest, vec![(ed2_id, rsa_sig)])
        )
        .is_err());

        // Unverified config bypasses verification.
        verify_bundle(&VerifyConfig::default(), &make_bundle(digest, vec![])).unwrap();
    }

    #[test]
    fn resolve_unverified_precedence_and_defaults() {
        // Default false (root / owner of /nix/var/cfs) verifies by default.
        assert!(!resolve_unverified_inner(false, false, None, None, false));
        // Default true (regular-user mode over authenticated transport) trusts transport by default.
        assert!(resolve_unverified_inner(false, false, None, None, true));
        // Config overrides default.
        assert!(!resolve_unverified_inner(false, false, None, Some(false), true));
        assert!(resolve_unverified_inner(false, false, None, Some(true), false));
        // Env overrides config and default in both directions.
        assert!(!resolve_unverified_inner(false, false, Some(false), Some(true), true));
        assert!(resolve_unverified_inner(false, false, Some(true), Some(false), false));
        // CLI --unverified overrides env=false and config=false.
        assert!(resolve_unverified_inner(false, true, Some(false), Some(false), false));
        // CLI --verify overrides env=true, config=true, and user-mode default=true.
        assert!(!resolve_unverified_inner(true, false, Some(true), Some(true), true));
    }

    #[test]
    fn user_mode_trust_dir_prefers_user_config_then_cas_trust() {
        let tmp = tempfile::tempdir().unwrap();
        let cas = tmp.path().join("cas");
        let cas_trust = cas.join("trust");
        let state_trust = tmp.path().join("state-trust");
        let runtime_trust = tmp.path().join("run-trust");
        let user_trust = tmp.path().join("user-config-trust");

        // None exist: user mode points errors to user_trust; system mode points to cas_trust.
        assert_eq!(
            resolve_trust_dir_for_mode_with_dirs(
                &cas,
                true,
                &state_trust,
                &runtime_trust,
                Some(&user_trust)
            ),
            user_trust
        );
        assert_eq!(
            resolve_trust_dir_for_mode_with_dirs(
                &cas,
                false,
                &state_trust,
                &runtime_trust,
                Some(&user_trust)
            ),
            cas_trust
        );

        // Only cas_trust exists: user mode falls back to cas_trust.
        fs::create_dir_all(&cas_trust).unwrap();
        assert_eq!(
            resolve_trust_dir_for_mode_with_dirs(
                &cas,
                true,
                &state_trust,
                &runtime_trust,
                Some(&user_trust)
            ),
            cas_trust
        );

        // All exist: user mode picks user_trust, system mode prefers state_trust over runtime_trust.
        fs::create_dir_all(&user_trust).unwrap();
        fs::create_dir_all(&state_trust).unwrap();
        fs::create_dir_all(&runtime_trust).unwrap();
        assert_eq!(
            resolve_trust_dir_for_mode_with_dirs(
                &cas,
                true,
                &state_trust,
                &runtime_trust,
                Some(&user_trust)
            ),
            user_trust
        );
        assert_eq!(
            resolve_trust_dir_for_mode_with_dirs(
                &cas,
                false,
                &state_trust,
                &runtime_trust,
                Some(&user_trust)
            ),
            state_trust
        );

        // Without state_trust, system mode falls back to runtime_trust.
        fs::remove_dir(&state_trust).unwrap();
        assert_eq!(
            resolve_trust_dir_for_mode_with_dirs(
                &cas,
                false,
                &state_trust,
                &runtime_trust,
                Some(&user_trust)
            ),
            runtime_trust
        );

        // Non-dir file at user_trust stays pinned (fail closed).
        fs::remove_dir(&user_trust).unwrap();
        fs::write(&user_trust, b"bad").unwrap();
        assert_eq!(
            resolve_trust_dir_for_mode_with_dirs(
                &cas,
                true,
                &state_trust,
                &runtime_trust,
                Some(&user_trust)
            ),
            user_trust
        );

        // Without user_config_trust_dir, user mode uses cas_trust.
        assert_eq!(
            resolve_trust_dir_for_mode_with_dirs(&cas, true, &state_trust, &runtime_trust, None),
            cas_trust
        );
    }
}
