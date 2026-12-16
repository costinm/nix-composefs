//! Hash value types and trait definitions for fs-verity.
//!
//! This module defines [`FsVerityHashValue`] (usable without `sha2`), the
//! `merkle`-gated [`FsVerityDigest`] extension trait, concrete hash value types
//! ([`Sha256HashValue`], [`Sha512HashValue`]), and [`Algorithm`].

use core::{fmt, hash::Hash, mem::size_of, str::FromStr};

use hex::FromHexError;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

/// Trait for fs-verity hash value types supporting SHA-256 and SHA-512.
///
/// This trait defines the digest representation and serialization interface
/// (hex strings, object store pathnames, zerocopy byte casts) without requiring
/// userspace hashing dependencies.
pub trait FsVerityHashValue
where
    Self: Clone,
    Self: FromBytes + Immutable + IntoBytes + KnownLayout + Unaligned,
    Self: Hash + Eq,
    Self: fmt::Debug,
    Self: Send + Sync + Unpin + 'static,
{
    /// The fs-verity algorithm for this hash type.
    const ALGORITHM: Algorithm;
    /// An empty hash value with all bytes set to zero.
    const EMPTY: Self;

    /// Parse a hash value from a hexadecimal string.
    fn from_hex(hex: impl AsRef<[u8]>) -> Result<Self, FromHexError> {
        let mut value = Self::EMPTY;
        hex::decode_to_slice(hex.as_ref(), value.as_mut_bytes())?;
        Ok(value)
    }

    /// Parse a hash value from an object store directory number and basename.
    fn from_object_dir_and_basename(
        dirnum: u8,
        basename: impl AsRef<[u8]>,
    ) -> Result<Self, FromHexError> {
        let expected_size = 2 * (size_of::<Self>() - 1);
        let bytes = basename.as_ref();
        if bytes.len() != expected_size {
            return Err(FromHexError::InvalidStringLength);
        }
        let mut result = Self::EMPTY;
        result.as_mut_bytes()[0] = dirnum;
        hex::decode_to_slice(bytes, &mut result.as_mut_bytes()[1..])?;
        Ok(result)
    }

    /// Parse a hash value from a full object pathname (`[.../]<xx>/<hex>`).
    fn from_object_pathname(pathname: impl AsRef<[u8]>) -> Result<Self, FromHexError> {
        let min_size = 2 * size_of::<Self>() + 1;
        let bytes = pathname.as_ref();
        if bytes.len() < min_size {
            return Err(FromHexError::InvalidStringLength);
        }

        let trailing = &bytes[bytes.len() - min_size..];
        let mut result = Self::EMPTY;
        hex::decode_to_slice(&trailing[0..2], &mut result.as_mut_bytes()[0..1])?;
        if trailing[2] != b'/' {
            return Err(FromHexError::InvalidHexCharacter {
                c: trailing[2] as char,
                index: 2,
            });
        }
        hex::decode_to_slice(&trailing[3..], &mut result.as_mut_bytes()[1..])?;
        Ok(result)
    }

    /// Convert the hash value to an object pathname (`xx/yyyyyy`).
    fn to_object_pathname(&self) -> String {
        format!(
            "{:02x}/{}",
            self.as_bytes()[0],
            hex::encode(&self.as_bytes()[1..])
        )
    }

    /// Returns just the first byte of the hash as a two-character hex string.
    fn to_object_dir(&self) -> String {
        format!("{:02x}", self.as_bytes()[0])
    }

    /// Convert the hash value to a lowercase hexadecimal string.
    fn to_hex(&self) -> String {
        hex::encode(self.as_bytes())
    }

    /// Convert the hash value to `<algorithm>:<hex>`.
    fn to_id(&self) -> String {
        format!("{}:{}", Self::ALGORITHM.hash_name(), self.to_hex())
    }
}

/// Extension of [`FsVerityHashValue`] binding a concrete userspace hash
/// implementation for Merkle tree computation.
#[cfg(feature = "merkle")]
pub trait FsVerityDigest:
    FsVerityHashValue + From<crate::digest::Output<Self::Digest>>
{
    /// The underlying cryptographic hash digest algorithm type.
    type Digest: crate::digest::Digest + crate::digest::FixedOutputReset + fmt::Debug;
}

/// A 32-byte SHA-256 hash value for fs-verity operations.
#[derive(Clone, Eq, FromBytes, Hash, Immutable, IntoBytes, KnownLayout, PartialEq, Unaligned)]
#[repr(C)]
pub struct Sha256HashValue([u8; 32]);

impl fmt::Debug for Sha256HashValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", Self::ALGORITHM.hash_name(), self.to_hex())
    }
}

impl From<[u8; 32]> for Sha256HashValue {
    fn from(value: [u8; 32]) -> Self {
        Self(value)
    }
}

impl From<Sha256HashValue> for [u8; 32] {
    fn from(value: Sha256HashValue) -> Self {
        value.0
    }
}

impl FsVerityHashValue for Sha256HashValue {
    const ALGORITHM: Algorithm = Algorithm::SHA256;
    const EMPTY: Self = Self([0; 32]);
}

#[cfg(feature = "merkle")]
impl FsVerityDigest for Sha256HashValue {
    type Digest = crate::digest::Sha256;
}

/// A 64-byte SHA-512 hash value for fs-verity operations.
#[derive(Clone, Eq, FromBytes, Hash, Immutable, IntoBytes, KnownLayout, PartialEq, Unaligned)]
#[repr(C)]
pub struct Sha512HashValue([u8; 64]);

impl fmt::Debug for Sha512HashValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", Self::ALGORITHM.hash_name(), self.to_hex())
    }
}

impl From<[u8; 64]> for Sha512HashValue {
    fn from(value: [u8; 64]) -> Self {
        Self(value)
    }
}

impl From<Sha512HashValue> for [u8; 64] {
    fn from(value: Sha512HashValue) -> Self {
        value.0
    }
}

impl FsVerityHashValue for Sha512HashValue {
    const ALGORITHM: Algorithm = Algorithm::SHA512;
    const EMPTY: Self = Self([0; 64]);
}

#[cfg(feature = "merkle")]
impl FsVerityDigest for Sha512HashValue {
    type Digest = crate::digest::Sha512;
}

/// Format a 32-byte digest as a composefs CAS relative path `xx/<62-hex>`.
pub fn digest_to_object_pathname(digest: &[u8; 32]) -> String {
    Sha256HashValue::from(*digest).to_object_pathname()
}

/// Parse a trailing lowercase `<xx>/<rest>` object pathname into a digest `H`.
///
/// Requires `path` either to be the exact pathname length (`2 * size_of::<H>() + 1`)
/// or to have `'/'` immediately before the trailing pathname, with strictly lowercase
/// hex digits (`0-9a-f`) and `'/'` at index 2.
pub fn parse_strict_object_pathname<H: FsVerityHashValue>(path: &[u8]) -> Option<H> {
    let min_len = 2 * core::mem::size_of::<H>() + 1;
    if path.len() < min_len {
        return None;
    }
    let tail = &path[path.len() - min_len..];
    if path.len() > min_len && path[path.len() - min_len - 1] != b'/' {
        return None;
    }
    if tail[2] != b'/'
        || !tail[..2]
            .iter()
            .chain(&tail[3..])
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        return None;
    }
    H::from_object_pathname(tail).ok()
}

/// Parse a trailing lowercase `xx/<62-hex>` CAS object pathname into a 32-byte digest.
///
/// Requires `path` either to be exactly 65 bytes (`xx/<62-hex>`) or to have `'/'`
/// immediately before the `xx/<62-hex>` suffix, with strictly lowercase hex digits.
pub fn parse_object_pathname(path: &[u8]) -> Option<[u8; 32]> {
    parse_strict_object_pathname::<Sha256HashValue>(path).map(Into::into)
}

/// Return `true` when `hex` is a 64-character lowercase hexadecimal SHA-256 digest.
pub fn is_valid_sha256_hex(hex: &str) -> bool {
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Strip a `"sha256:"` prefix and return the validated 64-character lowercase hex digest.
pub fn parse_sha256_digest(digest: &str) -> Option<&str> {
    digest
        .strip_prefix("sha256:")
        .filter(|hex| is_valid_sha256_hex(hex))
}

/// Default log2 block size for fs-verity (4096 bytes).
pub const DEFAULT_LG_BLOCKSIZE: u8 = 12;

/// An fs-verity algorithm identifier (`fsverity-sha256-12` or `fsverity-sha512-12`).
///
/// ```
/// use fs_verity::{Algorithm, Sha256HashValue};
///
/// let alg: Algorithm = "fsverity-sha512-12".parse().unwrap();
/// assert_eq!(alg.hash_name(), "sha512");
/// assert_eq!(alg.lg_blocksize(), 12);
/// assert_eq!(alg.kernel_id(), 2);
/// assert_eq!(alg.to_string(), "fsverity-sha512-12");
///
/// let alg = Algorithm::for_hash::<Sha256HashValue>();
/// assert_eq!(alg.to_string(), "fsverity-sha256-12");
/// assert_eq!(alg.kernel_id(), 1);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Algorithm {
    /// SHA-256 with the given log2 block size.
    Sha256 {
        /// Log2 of the Merkle tree block size (e.g. 12 for 4096 bytes).
        lg_blocksize: u8,
    },
    /// SHA-512 with the given log2 block size.
    Sha512 {
        /// Log2 of the Merkle tree block size (e.g. 12 for 4096 bytes).
        lg_blocksize: u8,
    },
}

/// Errors from parsing an [`Algorithm`] string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlgorithmParseError {
    /// The string does not start with `fsverity-`.
    MissingPrefix,
    /// The hash-blocksize separator is missing.
    MissingSeparator,
    /// The hash name is not recognised.
    UnknownHash(String),
    /// The log2 block size is not a valid number.
    InvalidBlockSize(String),
    /// The log2 block size value is not currently supported.
    UnsupportedBlockSize(u8),
}

impl fmt::Display for AlgorithmParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingPrefix => write!(f, "algorithm must start with 'fsverity-'"),
            Self::MissingSeparator => {
                write!(f, "algorithm must be 'fsverity-<hash>-<lg_blocksize>'")
            }
            Self::UnknownHash(h) => {
                write!(
                    f,
                    "unsupported hash algorithm '{h}' (expected sha256 or sha512)"
                )
            }
            Self::InvalidBlockSize(s) => write!(f, "invalid lg_blocksize '{s}'"),
            Self::UnsupportedBlockSize(n) => write!(
                f,
                "unsupported lg_blocksize {n} (only {DEFAULT_LG_BLOCKSIZE} is currently supported)"
            ),
        }
    }
}

impl std::error::Error for AlgorithmParseError {}

impl Algorithm {
    /// SHA-256 with the default block size (convenience constant).
    pub const SHA256: Self = Self::Sha256 {
        lg_blocksize: DEFAULT_LG_BLOCKSIZE,
    };

    /// SHA-512 with the default block size (convenience constant).
    pub const SHA512: Self = Self::Sha512 {
        lg_blocksize: DEFAULT_LG_BLOCKSIZE,
    };

    /// Build the algorithm identifier for a given [`FsVerityHashValue`] type.
    pub fn for_hash<H: FsVerityHashValue>() -> Self {
        H::ALGORITHM
    }

    /// The hash algorithm name (e.g. `"sha256"` or `"sha512"`).
    pub const fn hash_name(&self) -> &'static str {
        match self {
            Self::Sha256 { .. } => "sha256",
            Self::Sha512 { .. } => "sha512",
        }
    }

    /// The Linux kernel `FS_VERITY_HASH_ALGORITHM_*` identifier.
    ///
    /// Returns 1 for SHA-256, 2 for SHA-512.
    pub const fn kernel_id(&self) -> u8 {
        match self {
            Self::Sha256 { .. } => 1,
            Self::Sha512 { .. } => 2,
        }
    }

    /// The log2 block size (e.g. `12` for 4096-byte blocks).
    pub const fn lg_blocksize(&self) -> u8 {
        match self {
            Self::Sha256 { lg_blocksize } | Self::Sha512 { lg_blocksize } => *lg_blocksize,
        }
    }

    /// Check whether this algorithm is compatible with the given hash type.
    pub fn is_compatible<H: FsVerityHashValue>(&self) -> bool {
        std::mem::discriminant(self) == std::mem::discriminant(&H::ALGORITHM)
    }

    /// The suffix `<hash>-<lg_blocksize>` used in kernel cmdline kargs.
    pub fn verity_suffix(&self) -> String {
        format!("{}-{}", self.hash_name(), self.lg_blocksize())
    }
}

impl FromStr for Algorithm {
    type Err = AlgorithmParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let rest = s
            .strip_prefix("fsverity-")
            .ok_or(AlgorithmParseError::MissingPrefix)?;
        let (hash, lg_bs) = rest
            .rsplit_once('-')
            .ok_or(AlgorithmParseError::MissingSeparator)?;

        let lg_blocksize: u8 = lg_bs
            .parse()
            .map_err(|_| AlgorithmParseError::InvalidBlockSize(lg_bs.to_owned()))?;
        if lg_blocksize != DEFAULT_LG_BLOCKSIZE {
            return Err(AlgorithmParseError::UnsupportedBlockSize(lg_blocksize));
        }

        match hash {
            "sha256" => Ok(Self::Sha256 { lg_blocksize }),
            "sha512" => Ok(Self::Sha512 { lg_blocksize }),
            other => Err(AlgorithmParseError::UnknownHash(other.to_owned())),
        }
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "fsverity-{}-{}", self.hash_name(), self.lg_blocksize())
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for Algorithm {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for Algorithm {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    fn test_fsverity_hash<H: FsVerityHashValue>() {
        let len = size_of::<H>();
        let hexlen = len * 2;

        let hex = H::EMPTY.to_hex();
        assert_eq!(hex.as_bytes(), vec![b'0'; hexlen]);

        assert_eq!(
            H::EMPTY.to_id(),
            format!("{}:{}", H::ALGORITHM.hash_name(), hex)
        );
        assert_eq!(
            format!("{:?}", H::EMPTY),
            format!("{}:{}", H::ALGORITHM.hash_name(), hex)
        );

        assert_eq!(H::from_hex(&hex), Ok(H::EMPTY));
        assert_eq!(H::from_hex("lol"), Err(FromHexError::OddLength));
        assert_eq!(H::from_hex("lolo"), Err(FromHexError::InvalidStringLength));
        assert_eq!(
            H::from_hex(vec![b'l'; hexlen]),
            Err(FromHexError::InvalidHexCharacter { c: 'l', index: 0 })
        );

        assert_eq!(H::from_object_dir_and_basename(0, &hex[2..]), Ok(H::EMPTY));
        assert_eq!(
            H::from_object_dir_and_basename(0, "lol"),
            Err(FromHexError::InvalidStringLength)
        );
        assert_eq!(
            H::from_object_dir_and_basename(0, vec![b'l'; hexlen - 2]),
            Err(FromHexError::InvalidHexCharacter { c: 'l', index: 0 })
        );

        assert_eq!(
            H::from_object_pathname(format!("{}/{}", &hex[0..2], &hex[2..])),
            Ok(H::EMPTY)
        );
        assert_eq!(
            H::from_object_pathname(format!("../this/is/ignored/{}/{}", &hex[0..2], &hex[2..])),
            Ok(H::EMPTY)
        );
        assert_eq!(
            H::from_object_pathname(&hex),
            Err(FromHexError::InvalidStringLength)
        );
        assert_eq!(
            H::from_object_pathname("lol"),
            Err(FromHexError::InvalidStringLength)
        );
        assert_eq!(
            H::from_object_pathname(vec![b'l'; hexlen + 1]),
            Err(FromHexError::InvalidHexCharacter { c: 'l', index: 0 })
        );
        assert_eq!(
            H::from_object_pathname(format!("{}0{}", &hex[0..2], &hex[2..])),
            Err(FromHexError::InvalidHexCharacter { c: '0', index: 2 })
        );
    }

    #[test]
    fn test_sha256hashvalue() {
        test_fsverity_hash::<Sha256HashValue>();
    }

    #[test]
    fn test_sha512hashvalue() {
        test_fsverity_hash::<Sha512HashValue>();
    }

    #[test]
    fn test_parse_object_pathname_formats() {
        let digest = [0xabu8; 32];
        let rel = digest_to_object_pathname(&digest);
        assert_eq!(parse_object_pathname(rel.as_bytes()), Some(digest));
        assert_eq!(
            parse_object_pathname(format!("/objects/{rel}").as_bytes()),
            Some(digest)
        );
        assert_eq!(
            parse_object_pathname(format!("prefix{rel}").as_bytes()),
            None
        );
        assert_eq!(
            parse_object_pathname(rel.to_ascii_uppercase().as_bytes()),
            None
        );
        assert_eq!(parse_object_pathname(b"ab/short"), None);
    }

    #[test]
    fn test_algorithm_for_hash() {
        let a256 = Algorithm::for_hash::<Sha256HashValue>();
        assert_eq!(a256.hash_name(), "sha256");
        assert_eq!(a256.kernel_id(), 1);
        assert_eq!(a256.lg_blocksize(), 12);
        assert_eq!(a256.to_string(), "fsverity-sha256-12");
        assert!(a256.is_compatible::<Sha256HashValue>());
        assert!(!a256.is_compatible::<Sha512HashValue>());

        let a512 = Algorithm::for_hash::<Sha512HashValue>();
        assert_eq!(a512.hash_name(), "sha512");
        assert_eq!(a512.kernel_id(), 2);
        assert_eq!(a512.to_string(), "fsverity-sha512-12");
        assert!(a512.is_compatible::<Sha512HashValue>());
        assert!(!a512.is_compatible::<Sha256HashValue>());
    }

    #[test]
    fn test_algorithm_parse_roundtrip() {
        for s in ["fsverity-sha256-12", "fsverity-sha512-12"] {
            let alg: Algorithm = s.parse().unwrap();
            assert_eq!(alg.to_string(), s);
        }
    }

    #[test]
    fn test_algorithm_parse_errors() {
        let cases = [
            ("sha256-12", AlgorithmParseError::MissingPrefix),
            ("garbage", AlgorithmParseError::MissingPrefix),
            ("fsverity-sha256", AlgorithmParseError::MissingSeparator),
            (
                "fsverity-sha1-12",
                AlgorithmParseError::UnknownHash("sha1".to_owned()),
            ),
            (
                "fsverity-sha256-abc",
                AlgorithmParseError::InvalidBlockSize("abc".to_owned()),
            ),
            (
                "fsverity-sha256-16",
                AlgorithmParseError::UnsupportedBlockSize(16),
            ),
        ];
        for (input, expected) in cases {
            let err = input.parse::<Algorithm>().unwrap_err();
            assert_eq!(err, expected, "input: {input}");
        }
    }

    #[test]
    fn test_algorithm_equality() {
        let a: Algorithm = "fsverity-sha512-12".parse().unwrap();
        let b = Algorithm::for_hash::<Sha512HashValue>();
        assert_eq!(a, b);
    }

    #[test]
    fn test_sha256_hex_and_strict_object_pathname() {
        let hex256 = "ab".to_owned() + &"0123456789abcdef".repeat(3) + &"01".repeat(7);
        assert_eq!(hex256.len(), 64);
        assert!(is_valid_sha256_hex(&hex256));
        assert!(!is_valid_sha256_hex(&hex256.to_ascii_uppercase()));
        assert!(!is_valid_sha256_hex("short"));

        let prefixed = format!("sha256:{hex256}");
        assert_eq!(parse_sha256_digest(&prefixed), Some(hex256.as_str()));
        assert_eq!(parse_sha256_digest(&prefixed.to_ascii_uppercase()), None);
        assert_eq!(parse_sha256_digest("sha512:00"), None);

        let obj256 = format!("/objects/{}/{}", &hex256[..2], &hex256[2..]);
        let parsed256 = parse_strict_object_pathname::<Sha256HashValue>(obj256.as_bytes()).unwrap();
        assert_eq!(parsed256.to_hex(), hex256);
        assert_eq!(
            parse_object_pathname(obj256.as_bytes()),
            Some(<[u8; 32]>::from(parsed256))
        );
        assert_eq!(
            parse_strict_object_pathname::<Sha256HashValue>(
                obj256.to_ascii_uppercase().as_bytes()
            ),
            None
        );

        let hex512 = "cd".to_owned() + &"01".repeat(63);
        let obj512 = format!("{}/{}", &hex512[..2], &hex512[2..]);
        let parsed512 = parse_strict_object_pathname::<Sha512HashValue>(obj512.as_bytes()).unwrap();
        assert_eq!(parsed512.to_hex(), hex512);
    }
}
