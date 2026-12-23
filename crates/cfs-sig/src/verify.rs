//! Pure-Rust detached signature verification (Ed25519 and RSA PKCS#1 v1.5 /
//! SHA-256 X.509 `.<16-hex-key-id>.sig` signatures).

use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};

use anyhow::{bail, ensure, Context, Result};
use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::{Pkcs1v15Sign, RsaPublicKey};
use sha2::{Digest, Sha256};
use x509_cert::der::asn1::{PrintableStringRef, Utf8StringRef};
use x509_cert::der::oid::db::{rfc4519::CN, rfc5280::ID_CE_SUBJECT_ALT_NAME};
use x509_cert::der::oid::ObjectIdentifier;
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::SubjectAltName;

const RSA_ENCRYPTION_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");

/// RFC 8410 SubjectPublicKeyInfo DER prefix for Ed25519 public keys (12 bytes).
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// Parsed X.509 certificate metadata used for `.<key-id>.sig` verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X509Cert {
    /// First 16 lowercase hex chars (8 bytes) of `SHA-256(SubjectPublicKeyInfo DER)`.
    pub key_id: String,
    /// PKCS#1 RSA public key bytes when the certificate uses `rsaEncryption`, else empty.
    pub rsa_pkcs1_der: Vec<u8>,
    /// Subject Common Name (`CN`), or empty string if absent.
    pub cn: String,
    /// Formatted Subject Alternative Name entries (`DNS:...`, `IP:...`, etc.).
    pub sans: Vec<String>,
}

impl fmt::Display for X509Cert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} CN={}", self.key_id, self.cn)?;
        if !self.sans.is_empty() {
            write!(f, " SAN={}", self.sans.join(","))?;
        }
        Ok(())
    }
}

/// Parsed trusted public key loaded from a key-ID-named file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustedPublicKey {
    /// Ed25519 verifying key identified by `SHA-256(raw)[..8]`.
    Ed25519 {
        /// First 16 lowercase hex chars of `SHA-256(raw)`.
        key_id: String,
        /// Raw 32-byte Ed25519 public key bytes.
        raw: [u8; 32],
    },
    /// RSA X.509 certificate identified by `SHA-256(SubjectPublicKeyInfo DER)[..8]`.
    RsaX509(X509Cert),
}

impl TrustedPublicKey {
    /// Return the 16-hex-character key ID matching the detached signature suffix.
    pub fn key_id(&self) -> &str {
        match self {
            Self::Ed25519 { key_id, .. } => key_id,
            Self::RsaX509(cert) => &cert.key_id,
        }
    }

    /// Verify a detached signature over `digest` using this key's algorithm.
    pub fn verify_digest(
        &self,
        digest: &[u8; 32],
        sig_bytes: &[u8],
    ) -> std::result::Result<(), VerifyError> {
        match self {
            Self::Ed25519 { raw, .. } => verify_ed25519_digest_raw(digest, sig_bytes, raw),
            Self::RsaX509(cert) => verify_rsa_digest_with_cert(digest, sig_bytes, cert),
        }
    }
}

/// Error returned by signature verification primitives, separating malformed
/// inputs from cryptographic verification mismatches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    /// Input key, signature, certificate, or digest encoding/length is malformed.
    InvalidInput(String),
    /// Inputs were well-formed, but signature verification failed.
    InvalidSignature(String),
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(msg) | Self::InvalidSignature(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for VerifyError {}

/// Decode a named PEM block (`-----BEGIN <label>-----` ... `-----END <label>-----`)
/// from UTF-8 text. Returns `Ok(None)` when the begin marker is not present.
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

/// Compute the 16-hex-character key identifier for a public key payload
/// (DER-encoded `SubjectPublicKeyInfo` for X.509 certs, or raw 32-byte key for Ed25519).
pub fn public_key_id(key_bytes: &[u8]) -> String {
    hex::encode(&Sha256::digest(key_bytes)[..8])
}

/// Decode a base64-encoded 32-byte Ed25519 public key and return its 16-hex-character key ID.
pub fn ed25519_key_id_from_b64(pub_key_b64: &str) -> std::result::Result<String, VerifyError> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(pub_key_b64.trim().as_bytes())
        .map_err(|e| VerifyError::InvalidInput(format!("invalid base64 Ed25519 public key: {e}")))?;
    let key: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
        VerifyError::InvalidInput(format!(
            "Ed25519 public key must be 32 bytes, got {}",
            v.len()
        ))
    })?;
    Ok(public_key_id(&key))
}

/// Parse a DER-encoded X.509 certificate, extracting `key_id`, optional RSA PKCS#1
/// public key bytes, subject `CN`, and Subject Alternative Names.
pub fn parse_x509_der(der: &[u8]) -> Result<X509Cert> {
    let cert = x509_cert::Certificate::from_der(der)
        .map_err(|e| anyhow::anyhow!("invalid X.509 DER certificate: {e}"))?;
    let tbs = &cert.tbs_certificate;
    let spki = &tbs.subject_public_key_info;
    let spki_der = spki
        .to_der()
        .map_err(|e| anyhow::anyhow!("encoding SubjectPublicKeyInfo DER: {e}"))?;
    let key_id = public_key_id(&spki_der);
    let rsa_pkcs1_der = if spki.algorithm.oid == RSA_ENCRYPTION_OID {
        spki.subject_public_key
            .as_bytes()
            .unwrap_or_default()
            .to_vec()
    } else {
        Vec::new()
    };
    let cn = extract_cn(&tbs.subject);
    let sans = extract_sans(tbs);
    Ok(X509Cert {
        key_id,
        rsa_pkcs1_der,
        cn,
        sans,
    })
}

/// Parse a DER- or PEM-encoded X.509 certificate.
pub fn parse_x509_der_or_pem(bytes: &[u8]) -> Result<X509Cert> {
    if let Ok(text) = std::str::from_utf8(bytes) {
        if let Some(der) = decode_pem_block(text, "CERTIFICATE")? {
            return parse_x509_der(&der);
        }
    }
    parse_x509_der(bytes)
}

/// Parse a trusted public key file (extensionless `<key-id>`):
/// - Raw 32-byte Ed25519 public key
/// - Base64-encoded 32-byte Ed25519 public key
/// - Ed25519 SPKI PEM (`-----BEGIN PUBLIC KEY-----`)
/// - X.509 RSA certificate in PEM (`-----BEGIN CERTIFICATE-----`) or DER format
pub fn parse_trusted_public_key(bytes: &[u8]) -> Result<TrustedPublicKey> {
    if bytes.len() == 32 {
        let raw: [u8; 32] = bytes.try_into().expect("32 bytes");
        VerifyingKey::from_bytes(&raw)
            .map_err(|e| anyhow::anyhow!("invalid raw Ed25519 public key: {e}"))?;
        return Ok(TrustedPublicKey::Ed25519 {
            key_id: public_key_id(&raw),
            raw,
        });
    }

    if let Ok(text) = std::str::from_utf8(bytes) {
        if text.contains("-----BEGIN CERTIFICATE-----") {
            let cert = parse_x509_der_or_pem(bytes)?;
            ensure!(
                !cert.rsa_pkcs1_der.is_empty(),
                "X.509 certificate key_id={} does not contain an RSA public key",
                cert.key_id
            );
            return Ok(TrustedPublicKey::RsaX509(cert));
        }
        if text.contains("-----BEGIN PUBLIC KEY-----") {
            let der = decode_pem_block(text, "PUBLIC KEY")?
                .context("missing PEM PUBLIC KEY block")?;
            ensure!(
                der.len() == 44 && der[..12] == ED25519_SPKI_PREFIX,
                "PEM PUBLIC KEY must be an RFC 8410 Ed25519 SubjectPublicKeyInfo (44 bytes)"
            );
            let raw: [u8; 32] = der[12..44].try_into().expect("32 bytes");
            VerifyingKey::from_bytes(&raw)
                .map_err(|e| anyhow::anyhow!("invalid Ed25519 SPKI public key: {e}"))?;
            return Ok(TrustedPublicKey::Ed25519 {
                key_id: public_key_id(&raw),
                raw,
            });
        }
        let trimmed = text.trim();
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(trimmed.as_bytes())
            .context("trusted key must be raw 32-byte Ed25519, base64 Ed25519, Ed25519 SPKI PEM, or RSA X.509 DER/PEM")?;
        if decoded.len() == 32 {
            let raw: [u8; 32] = decoded.try_into().expect("32 bytes");
            VerifyingKey::from_bytes(&raw)
                .map_err(|e| anyhow::anyhow!("invalid base64 Ed25519 public key: {e}"))?;
            return Ok(TrustedPublicKey::Ed25519 {
                key_id: public_key_id(&raw),
                raw,
            });
        }
        bail!(
            "unrecognized UTF-8 trusted key format (decoded {} bytes; expected 32-byte Ed25519 key or X.509 PEM certificate)",
            decoded.len()
        );
    }

    let cert = parse_x509_der(bytes)?;
    ensure!(
        !cert.rsa_pkcs1_der.is_empty(),
        "X.509 certificate key_id={} does not contain an RSA public key",
        cert.key_id
    );
    Ok(TrustedPublicKey::RsaX509(cert))
}

fn extract_cn(name: &x509_cert::name::Name) -> String {
    for rdn in name.0.iter() {
        for atv in rdn.0.iter() {
            if atv.oid == CN {
                if let Ok(s) = Utf8StringRef::try_from(&atv.value) {
                    return s.as_str().to_owned();
                }
                if let Ok(s) = PrintableStringRef::try_from(&atv.value) {
                    return s.as_str().to_owned();
                }
                return String::from_utf8_lossy(atv.value.value()).into_owned();
            }
        }
    }
    String::new()
}

fn extract_sans(tbs: &x509_cert::TbsCertificate) -> Vec<String> {
    let Some(extensions) = &tbs.extensions else {
        return Vec::new();
    };
    for ext in extensions.iter() {
        if ext.extn_id == ID_CE_SUBJECT_ALT_NAME {
            if let Ok(san) = SubjectAltName::from_der(ext.extn_value.as_bytes()) {
                return san
                    .0
                    .iter()
                    .map(|gn| match gn {
                        GeneralName::DnsName(dns) => format!("DNS:{}", dns.as_str()),
                        GeneralName::Rfc822Name(email) => format!("email:{}", email.as_str()),
                        GeneralName::UniformResourceIdentifier(uri) => {
                            format!("URI:{}", uri.as_str())
                        }
                        GeneralName::IpAddress(ip) => {
                            let bytes = ip.as_bytes();
                            if bytes.len() == 4 {
                                format!(
                                    "IP:{}.{}.{}.{}",
                                    bytes[0], bytes[1], bytes[2], bytes[3]
                                )
                            } else if bytes.len() == 16 {
                                let parts: Vec<String> = bytes
                                    .chunks(2)
                                    .map(|c| format!("{:x}", u16::from_be_bytes([c[0], c[1]])))
                                    .collect();
                                format!("IP:{}", parts.join(":"))
                            } else {
                                format!("IP:<{} bytes>", bytes.len())
                            }
                        }
                        other => format!("{other:?}"),
                    })
                    .collect();
            }
        }
    }
    Vec::new()
}

/// Verify an Ed25519 signature over raw 32-byte digest bytes using a raw 32-byte public key.
pub fn verify_ed25519_digest_raw(
    digest: &[u8; 32],
    sig_bytes: &[u8],
    pub_key: &[u8; 32],
) -> std::result::Result<(), VerifyError> {
    let verifying_key = VerifyingKey::from_bytes(pub_key)
        .map_err(|e| VerifyError::InvalidInput(format!("invalid Ed25519 public key: {e}")))?;

    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
        VerifyError::InvalidInput(format!(
            "Ed25519 signature must be 64 bytes, got {}",
            sig_bytes.len()
        ))
    })?;
    let sig = Signature::from_bytes(&sig_arr);
    verifying_key.verify_strict(digest, &sig).map_err(|e| {
        VerifyError::InvalidSignature(format!("Ed25519 signature verification failed: {e}"))
    })
}

/// Verify an Ed25519 signature over raw 32-byte digest bytes using strict verification.
pub fn verify_ed25519_digest(
    digest: &[u8; 32],
    sig_bytes: &[u8],
    pub_key_b64: &str,
) -> std::result::Result<(), VerifyError> {
    let pub_key_bytes = base64::engine::general_purpose::STANDARD
        .decode(pub_key_b64.trim())
        .map_err(|e| VerifyError::InvalidInput(format!("decoding base64 Ed25519 public key: {e}")))?;
    let key_arr: [u8; 32] = pub_key_bytes.try_into().map_err(|v: Vec<u8>| {
        VerifyError::InvalidInput(format!(
            "Ed25519 public key must be 32 bytes, got {}",
            v.len()
        ))
    })?;
    verify_ed25519_digest_raw(digest, sig_bytes, &key_arr)
}

/// Verify a single PKCS#1 v1.5 RSA / SHA-256 signature over `SHA256(digest)`
/// against `cert`.
pub fn verify_rsa_digest_with_cert(
    digest: &[u8; 32],
    sig_bytes: &[u8],
    cert: &X509Cert,
) -> std::result::Result<(), VerifyError> {
    if cert.rsa_pkcs1_der.is_empty() {
        return Err(VerifyError::InvalidInput(format!(
            "X.509 certificate key_id={} does not contain an RSA public key",
            cert.key_id
        )));
    }
    let rsa_pub = RsaPublicKey::from_pkcs1_der(&cert.rsa_pkcs1_der).map_err(|e| {
        VerifyError::InvalidInput(format!(
            "invalid RSA PKCS#1 public key {}: {e}",
            cert.key_id
        ))
    })?;
    let signed_digest = Sha256::digest(digest);
    rsa_pub
        .verify(Pkcs1v15Sign::new::<Sha256>(), &signed_digest, sig_bytes)
        .map_err(|e| {
            VerifyError::InvalidSignature(format!("RSA signature verification failed: {e}"))
        })
}

/// Construct a detached signature path `<path><suffix>` without altering filename extensions.
pub fn detached_sig_path(path: &Path, suffix: &str) -> PathBuf {
    let mut os = OsString::from(path.as_os_str());
    os.push(suffix);
    PathBuf::from(os)
}

/// Compatibility alias for [`detached_sig_path`].
pub fn sidecar_path_for(path: &Path, suffix: &str) -> PathBuf {
    detached_sig_path(path, suffix)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use rand::rngs::OsRng;
    use rsa::pkcs1::EncodeRsaPublicKey;
    use rsa::RsaPrivateKey;
    use x509_cert::der::asn1::BitString;
    use x509_cert::name::Name;
    use x509_cert::serial_number::SerialNumber;
    use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
    use x509_cert::time::{Time, Validity};
    use x509_cert::{Certificate, TbsCertificate, Version};

    fn make_rsa_cert() -> (RsaPrivateKey, Vec<u8>, Vec<u8>, String) {
        let priv_key = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
        let pkcs1_der = priv_key.to_public_key().to_pkcs1_der().unwrap();
        let sha256_rsa_oid = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
        let alg = AlgorithmIdentifierOwned {
            oid: sha256_rsa_oid,
            parameters: None,
        };
        let spki = SubjectPublicKeyInfoOwned {
            algorithm: AlgorithmIdentifierOwned {
                oid: RSA_ENCRYPTION_OID,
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
    fn ed25519_verify_valid_and_invalid() {
        let sk = SigningKey::generate(&mut OsRng);
        let pub_b64 = base64::engine::general_purpose::STANDARD.encode(sk.verifying_key().as_bytes());
        let digest = [0x42u8; 32];
        let sig = sk.sign(&digest).to_bytes();

        verify_ed25519_digest(&digest, &sig, &pub_b64).unwrap();

        let mut bad_sig = sig;
        bad_sig[0] ^= 0xff;
        assert!(matches!(
            verify_ed25519_digest(&digest, &bad_sig, &pub_b64),
            Err(VerifyError::InvalidSignature(_))
        ));

        let other = SigningKey::generate(&mut OsRng);
        let other_b64 =
            base64::engine::general_purpose::STANDARD.encode(other.verifying_key().as_bytes());
        assert!(matches!(
            verify_ed25519_digest(&digest, &sig, &other_b64),
            Err(VerifyError::InvalidSignature(_))
        ));
        assert!(matches!(
            verify_ed25519_digest(&digest, &[0u8; 32], &pub_b64),
            Err(VerifyError::InvalidInput(_))
        ));
        assert!(matches!(
            verify_ed25519_digest(&digest, &sig, "!!!not-base64!!!"),
            Err(VerifyError::InvalidInput(_))
        ));
    }

    #[test]
    fn parse_trusted_public_key_formats_and_cross_algorithm_rejection() {
        let digest = [0x55u8; 32];
        let ed = SigningKey::generate(&mut OsRng);
        let ed_raw = ed.verifying_key().to_bytes();
        let ed_key_id = public_key_id(&ed_raw);
        let ed_sig = ed.sign(&digest).to_bytes();
        let ed_b64 = base64::engine::general_purpose::STANDARD.encode(ed_raw);
        let mut ed_spki = Vec::with_capacity(44);
        ed_spki.extend_from_slice(&ED25519_SPKI_PREFIX);
        ed_spki.extend_from_slice(&ed_raw);
        let ed_pem = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(&ed_spki)
        );

        let parsed_ed_raw = parse_trusted_public_key(&ed_raw).unwrap();
        let parsed_ed_b64 = parse_trusted_public_key(format!("{ed_b64}\n").as_bytes()).unwrap();
        let parsed_ed_pem = parse_trusted_public_key(ed_pem.as_bytes()).unwrap();
        for parsed in [&parsed_ed_raw, &parsed_ed_b64, &parsed_ed_pem] {
            assert_eq!(parsed.key_id(), ed_key_id);
            parsed.verify_digest(&digest, &ed_sig).unwrap();
        }

        let (rsa_priv, rsa_der, rsa_pem, rsa_key_id) = make_rsa_cert();
        let rsa_sig = rsa_priv
            .sign(Pkcs1v15Sign::new::<Sha256>(), &Sha256::digest(digest))
            .unwrap();
        assert_eq!(rsa_sig.len(), 256);

        let parsed_rsa_der = parse_trusted_public_key(&rsa_der).unwrap();
        let parsed_rsa_pem = parse_trusted_public_key(&rsa_pem).unwrap();
        for parsed in [&parsed_rsa_der, &parsed_rsa_pem] {
            assert_eq!(parsed.key_id(), rsa_key_id);
            parsed.verify_digest(&digest, &rsa_sig).unwrap();
            assert!(parsed.verify_digest(&digest, &ed_sig).is_err());
        }
        assert!(matches!(
            parsed_ed_raw.verify_digest(&digest, &rsa_sig),
            Err(VerifyError::InvalidInput(_))
        ));

        let cert = X509Cert {
            key_id: "0123456789abcdef".into(),
            rsa_pkcs1_der: Vec::new(),
            cn: "Test CN".into(),
            sans: vec!["DNS:example.com".into()],
        };
        assert_eq!(
            cert.to_string(),
            "0123456789abcdef CN=Test CN SAN=DNS:example.com"
        );
    }
}
