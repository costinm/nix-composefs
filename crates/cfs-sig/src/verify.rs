//! Pure-Rust detached signature verification (Ed25519 `.sig`, RSA PKCS#1 v1.5 /
//! SHA-256 `.<key-id>.db.sig`, X.509 DER/PEM, and UEFI `db` ESL parsing).

use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

use anyhow::{ensure, Context, Result};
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

/// UEFI `db` variable GUID (`EFI_IMAGE_SECURITY_DATABASE_GUID`).
pub const EFI_IMAGE_SECURITY_DB_GUID: &str = "d719b2cb-3d3a-4596-a3bc-dad00e67656f";
/// Default sysfs directory exposing EFI variables on Linux.
pub const DEFAULT_EFI_PATH: &str = "/sys/firmware/efi/efivars";
/// UEFI `EFI_CERT_X509_GUID` identifying X.509 DER certificates inside ESL lists.
pub const EFI_CERT_X509_GUID: [u8; 16] = [
    0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0,
    0x72,
];

const RSA_ENCRYPTION_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");

/// Parsed X.509 certificate metadata used for `.<key-id>.db.sig` verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbCert {
    /// First 16 lowercase hex chars (8 bytes) of `SHA-256(SubjectPublicKeyInfo DER)`.
    pub key_id: String,
    /// PKCS#1 RSA public key bytes when the certificate uses `rsaEncryption`, else empty.
    pub rsa_pkcs1_der: Vec<u8>,
    /// Subject Common Name (`CN`), or empty string if absent.
    pub cn: String,
    /// Formatted Subject Alternative Name entries (`DNS:...`, `IP:...`, etc.).
    pub sans: Vec<String>,
}

impl fmt::Display for DbCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} CN={}", self.key_id, self.cn)?;
        if !self.sans.is_empty() {
            write!(f, " SAN={}", self.sans.join(","))?;
        }
        Ok(())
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

/// Diagnostic for an X.509 entry inside an EFI Signature List that failed
/// DER parsing and was skipped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedEslCert {
    /// Byte offset of the signature entry within the ESL payload (after the 4-byte efivars header).
    pub offset: usize,
    /// X.509 DER parse error description.
    pub error: String,
}

/// Parsed EFI Signature List result containing valid certificates and any
/// skipped X.509 entries that failed DER parsing.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EslParseReport {
    /// Successfully parsed X.509 certificates.
    pub certs: Vec<DbCert>,
    /// X.509 entries skipped due to DER parse errors.
    pub skipped: Vec<SkippedEslCert>,
}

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

/// Compute the 16-hex-character key identifier for a DER-encoded `SubjectPublicKeyInfo`.
pub fn public_key_id(spki_der: &[u8]) -> String {
    hex::encode(&Sha256::digest(spki_der)[..8])
}

/// Return `true` if a UEFI `db` variable file exists under `efi_path`
/// (or [`DEFAULT_EFI_PATH`]).
pub fn default_efi_db_exists(efi_path: Option<&Path>) -> bool {
    let efi_dir = efi_path.unwrap_or_else(|| Path::new(DEFAULT_EFI_PATH));
    efi_dir
        .join(format!("db-{EFI_IMAGE_SECURITY_DB_GUID}"))
        .is_file()
}

/// Parse a DER-encoded X.509 certificate, extracting `key_id`, optional RSA PKCS#1
/// public key bytes, subject `CN`, and Subject Alternative Names.
pub fn parse_x509_der(der: &[u8]) -> Result<DbCert> {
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
    Ok(DbCert {
        key_id,
        rsa_pkcs1_der,
        cn,
        sans,
    })
}

/// Parse a DER- or PEM-encoded X.509 certificate.
pub fn parse_x509_der_or_pem(bytes: &[u8]) -> Result<DbCert> {
    if let Ok(text) = std::str::from_utf8(bytes) {
        if let Some(der) = decode_pem_block(text, "CERTIFICATE")? {
            return parse_x509_der(&der);
        }
    }
    parse_x509_der(bytes)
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

/// Parse an EFI Signature List (`db` payload without the 4-byte efivars attribute
/// header) into X.509 [`DbCert`] entries, recording any unparseable X.509 entries.
pub fn parse_esl_certs_with_diagnostics(data: &[u8]) -> Result<EslParseReport> {
    let mut report = EslParseReport::default();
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
            "malformed ESL: signature list at offset {offset} smaller than 28-byte header (size={list_size})"
        );
        let sigs_end = offset
            .checked_add(list_size)
            .context("malformed ESL: signature list size overflow")?;
        ensure!(
            sigs_end <= data.len(),
            "malformed ESL: signature list at offset {offset} extends past buffer size {}",
            data.len()
        );

        if sig_type != EFI_CERT_X509_GUID {
            offset = sigs_end;
            continue;
        }

        let sigs_start = offset
            .checked_add(28)
            .and_then(|v| v.checked_add(header_size))
            .context("malformed ESL: signature header size overflow")?;
        ensure!(
            sig_size >= 16 && sigs_start <= sigs_end,
            "malformed ESL: invalid X.509 list at offset {offset} header_size={header_size} sig_size={sig_size}"
        );

        let mut sig_off = sigs_start;
        while let Some(next_off) = sig_off.checked_add(sig_size) {
            if next_off > sigs_end {
                break;
            }
            let der = &data[sig_off + 16..next_off];
            match parse_x509_der(der) {
                Ok(cert) => report.certs.push(cert),
                Err(e) => report.skipped.push(SkippedEslCert {
                    offset: sig_off,
                    error: e.to_string(),
                }),
            }
            sig_off = next_off;
        }
        offset = sigs_end;
    }

    Ok(report)
}

/// Parse an EFI Signature List (`db` payload without the 4-byte efivars attribute
/// header) into X.509 [`DbCert`] entries.
pub fn parse_esl_certs(data: &[u8]) -> Result<Vec<DbCert>> {
    Ok(parse_esl_certs_with_diagnostics(data)?.certs)
}

/// Read and parse X.509 certificates from the UEFI `db` efivars file under
/// `efi_path` (or [`DEFAULT_EFI_PATH`]), recording any skipped unparseable entries.
pub fn read_efi_db_with_diagnostics(efi_path: Option<&Path>) -> Result<EslParseReport> {
    let efi_dir = efi_path.unwrap_or_else(|| Path::new(DEFAULT_EFI_PATH));
    let db_path = efi_dir.join(format!("db-{EFI_IMAGE_SECURITY_DB_GUID}"));
    let data = fs::read(&db_path)
        .with_context(|| format!("reading UEFI db variable at {:?}", db_path))?;
    ensure!(
        data.len() >= 4,
        "UEFI db variable {:?} too short: {} bytes",
        db_path,
        data.len()
    );
    parse_esl_certs_with_diagnostics(&data[4..])
}

/// Read and parse X.509 certificates from the UEFI `db` efivars file under
/// `efi_path` (or [`DEFAULT_EFI_PATH`]).
pub fn read_efi_db(efi_path: Option<&Path>) -> Result<Vec<DbCert>> {
    Ok(read_efi_db_with_diagnostics(efi_path)?.certs)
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
    let verifying_key = VerifyingKey::from_bytes(&key_arr)
        .map_err(|e| VerifyError::InvalidInput(format!("invalid Ed25519 public key: {e}")))?;

    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
        VerifyError::InvalidInput(format!(
            "Ed25519 `.sig` signature must be 64 bytes, got {}",
            sig_bytes.len()
        ))
    })?;
    let sig = Signature::from_bytes(&sig_arr);
    verifying_key.verify_strict(digest, &sig).map_err(|e| {
        VerifyError::InvalidSignature(format!("Ed25519 signature verification failed: {e}"))
    })
}

/// Verify a single PKCS#1 v1.5 RSA / SHA-256 signature over `SHA256(digest)`
/// against `cert`.
pub fn verify_rsa_digest_with_cert(
    digest: &[u8; 32],
    sig_bytes: &[u8],
    cert: &DbCert,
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

/// Verify a 32-byte digest against `certs` by querying `lookup_sigs` with each
/// candidate suffix (`".<key-id>.db.sig"` and optionally `".db.sig"`), returning
/// the matching [`DbCert`].
pub fn verify_rsa_digest_with_certs<F>(
    digest: &[u8; 32],
    certs: &[DbCert],
    allow_generic_db_sig: bool,
    mut lookup_sigs: F,
) -> Result<DbCert>
where
    F: FnMut(&str) -> Result<Vec<Vec<u8>>>,
{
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
        let mut candidates = lookup_sigs(&key_suffix)?;
        if candidates.is_empty() && allow_generic_db_sig {
            candidates = lookup_sigs(".db.sig")?;
        }
        for sig in candidates {
            tried += 1;
            if rsa_pub
                .verify(Pkcs1v15Sign::new::<Sha256>(), &signed_digest, &sig)
                .is_ok()
            {
                return Ok(cert.clone());
            }
        }
    }

    if tried == 0 {
        return Err(VerifyError::InvalidSignature(
            "no matching `.<key-id>.db.sig` signature found for trusted X.509 certificates".into(),
        )
        .into());
    }
    Err(VerifyError::InvalidSignature(
        "RSA signature verification failed against all matching `db.sig` signatures".into(),
    )
    .into())
}

/// Construct a detached sidecar path `<path><suffix>` without altering filename extensions.
pub fn sidecar_path_for(path: &Path, suffix: &str) -> PathBuf {
    let mut os = OsString::from(path.as_os_str());
    os.push(suffix);
    PathBuf::from(os)
}

/// Verify `<image_path>.sig` against `pub_key_b64` using pre-computed `digest`.
pub fn verify_sidecar_ed25519(
    digest: &[u8; 32],
    image_path: &Path,
    pub_key_b64: &str,
) -> Result<()> {
    let sig_path = sidecar_path_for(image_path, ".sig");
    let sig_bytes = fs::read(&sig_path)
        .with_context(|| format!("reading signature file {:?}", sig_path))?;
    verify_ed25519_digest(digest, &sig_bytes, pub_key_b64)?;
    Ok(())
}

/// Verify `<image_path>.<key-id>.db.sig` against X.509 RSA certificates in UEFI `db`
/// using pre-computed `digest`, returning the matching [`DbCert`].
pub fn verify_sidecar_db(
    digest: &[u8; 32],
    image_path: &Path,
    efi_path: Option<&Path>,
) -> Result<DbCert> {
    let certs = read_efi_db(efi_path)?;
    let rsa_certs: Vec<DbCert> = certs
        .into_iter()
        .filter(|c| !c.rsa_pkcs1_der.is_empty())
        .collect();
    if rsa_certs.is_empty() {
        return Err(VerifyError::InvalidSignature(
            "no X.509 RSA certificates found in UEFI db".into(),
        )
        .into());
    }

    verify_rsa_digest_with_certs(digest, &rsa_certs, false, |suffix| {
        let sig_path = sidecar_path_for(image_path, suffix);
        match fs::read(&sig_path) {
            Ok(bytes) => Ok(vec![bytes]),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e).with_context(|| format!("reading db signature file {:?}", sig_path)),
        }
    })
}

/// Open `image_path` read-only, compute its 32-byte digest from the exact opened
/// file descriptor via `measure_digest` (preventing path-swap TOCTOU races),
/// verify detached sidecars, and return the `File`.
///
/// If `pub_key_b64` is `Some` and non-empty, Ed25519 verification against `.sig`
/// is performed. Otherwise, if `require_verified` is `true`, UEFI `db` verification
/// against `.<key-id>.db.sig` is enforced. When `require_verified` is `false` and
/// no `pub_key_b64` is given, `measure_digest` is not called and the file is opened
/// without signature checks.
pub fn open_and_verify<F, E>(
    image_path: &Path,
    pub_key_b64: Option<&str>,
    require_verified: bool,
    efi_path: Option<&Path>,
    measure_digest: F,
) -> Result<File>
where
    F: FnOnce(&File) -> std::result::Result<[u8; 32], E>,
    E: Into<anyhow::Error>,
{
    let file = File::open(image_path)
        .with_context(|| format!("opening image {:?}", image_path))?;

    let key = pub_key_b64.map(str::trim).filter(|k| !k.is_empty());
    if key.is_some() || require_verified {
        let digest = measure_digest(&file)
            .map_err(Into::into)
            .with_context(|| format!("measuring digest on {:?}", image_path))?;
        if let Some(key) = key {
            verify_sidecar_ed25519(&digest, image_path, key)?;
        } else {
            verify_sidecar_db(&digest, image_path, efi_path)?;
        }
    }

    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use rand::rngs::OsRng;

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
    fn open_and_verify_ed25519_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let img = tmp.path().join("test.img");
        std::fs::write(&img, b"image-bytes").unwrap();
        let digest = [0x17u8; 32];

        let sk = SigningKey::generate(&mut OsRng);
        let pub_b64 = base64::engine::general_purpose::STANDARD.encode(sk.verifying_key().as_bytes());
        std::fs::write(sidecar_path_for(&img, ".sig"), sk.sign(&digest).to_bytes()).unwrap();

        let f = open_and_verify(&img, Some(&pub_b64), true, None, |_| Ok::<_, io::Error>(digest)).unwrap();
        assert!(f.metadata().unwrap().is_file());

        assert!(open_and_verify(&img, Some(&pub_b64), true, None, |_| Ok::<_, io::Error>([0x99u8; 32])).is_err());
    }

    #[test]
    fn esl_parser_reports_skipped_unparseable_certs_and_db_cert_displays() {
        // X.509 list at offset 0: header=28, owner=16 + 4 invalid DER bytes => sig_size=20, list_size=48.
        let mut esl = vec![0u8; 48];
        esl[..16].copy_from_slice(&EFI_CERT_X509_GUID);
        esl[16..20].copy_from_slice(&48u32.to_le_bytes());
        esl[24..28].copy_from_slice(&20u32.to_le_bytes());
        esl[44..48].copy_from_slice(&[0xff, 0x01, 0x02, 0x03]);

        let report = parse_esl_certs_with_diagnostics(&esl).unwrap();
        assert!(report.certs.is_empty());
        assert_eq!(report.skipped.len(), 1);
        assert_eq!(report.skipped[0].offset, 28);
        assert!(!report.skipped[0].error.is_empty());

        let cert = DbCert {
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

    #[test]
    fn esl_parser_rejects_malformed_lists_and_accepts_empty() {
        assert!(parse_esl_certs(&[]).unwrap().is_empty());

        // Valid zero-terminated list
        assert!(parse_esl_certs(&[0u8; 28]).unwrap().is_empty());

        // Non-X509 GUID list skipped cleanly
        let mut non_x509 = vec![0u8; 32];
        non_x509[0] = 0x11;
        non_x509[16..20].copy_from_slice(&32u32.to_le_bytes());
        assert!(parse_esl_certs(&non_x509).unwrap().is_empty());

        // list_size < 28 rejected
        let mut too_small = vec![0u8; 28];
        too_small[16..20].copy_from_slice(&10u32.to_le_bytes());
        assert!(parse_esl_certs(&too_small).is_err());

        // list_size past buffer rejected
        let mut past_end = vec![0u8; 28];
        past_end[16..20].copy_from_slice(&128u32.to_le_bytes());
        assert!(parse_esl_certs(&past_end).is_err());

        // X.509 list with sig_size < 16 rejected
        let mut bad_sig_sz = vec![0u8; 44];
        bad_sig_sz[..16].copy_from_slice(&EFI_CERT_X509_GUID);
        bad_sig_sz[16..20].copy_from_slice(&44u32.to_le_bytes());
        bad_sig_sz[24..28].copy_from_slice(&8u32.to_le_bytes());
        assert!(parse_esl_certs(&bad_sig_sz).is_err());
    }
}
