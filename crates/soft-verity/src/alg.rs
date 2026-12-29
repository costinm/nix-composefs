//! Hash algorithms, fixed-size digests, and Linux `fsverity_descriptor` hashing.

use core::fmt;

use sha2::Digest as _;

/// Size in bytes of the Linux `struct fsverity_descriptor`.
pub const DESCRIPTOR_SIZE: usize = 256;

/// A 32-byte SHA-256 fs-verity digest.
pub type Digest32 = [u8; 32];

/// Supported Linux fs-verity hash algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HashAlgorithm {
    /// SHA-256 (`FS_VERITY_HASH_ALGORITHM_SHA256`, kernel id 1).
    Sha256,
    /// SHA-512 (`FS_VERITY_HASH_ALGORITHM_SHA512`, kernel id 2).
    Sha512,
}

impl HashAlgorithm {
    /// Linux kernel `FS_VERITY_HASH_ALGORITHM_*` identifier.
    #[inline]
    pub const fn kernel_id(self) -> u8 {
        match self {
            Self::Sha256 => 1,
            Self::Sha512 => 2,
        }
    }

    /// Parse a Linux kernel `FS_VERITY_HASH_ALGORITHM_*` identifier.
    #[inline]
    pub const fn from_kernel_id(id: u8) -> Option<Self> {
        match id {
            1 => Some(Self::Sha256),
            2 => Some(Self::Sha512),
            _ => None,
        }
    }

    /// Digest output length in bytes (32 for SHA-256, 64 for SHA-512).
    #[inline]
    pub const fn digest_size(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha512 => 64,
        }
    }

    /// All-zero empty root hash for this algorithm (used when `data_size == 0`).
    #[inline]
    pub const fn empty_digest(self) -> DigestBytes {
        match self {
            Self::Sha256 => DigestBytes::Sha256([0u8; 32]),
            Self::Sha512 => DigestBytes::Sha512([0u8; 64]),
        }
    }

    /// Hash `data` zero-padded up to `block_size` bytes.
    ///
    /// Callers must pass `data.len() <= block_size`.
    pub fn hash_block_padded(self, data: &[u8], block_size: usize) -> DigestBytes {
        debug_assert!(data.len() <= block_size);
        let pad = block_size.saturating_sub(data.len());
        match self {
            Self::Sha256 => {
                let mut h = sha2::Sha256::new();
                h.update(data);
                update_zeros(&mut h, pad);
                let out: [u8; 32] = h.finalize().into();
                DigestBytes::Sha256(out)
            }
            Self::Sha512 => {
                let mut h = sha2::Sha512::new();
                h.update(data);
                update_zeros(&mut h, pad);
                let out: [u8; 64] = h.finalize().into();
                DigestBytes::Sha512(out)
            }
        }
    }

    /// Hash raw bytes without zero-padding.
    pub fn hash_raw(self, data: &[u8]) -> DigestBytes {
        match self {
            Self::Sha256 => {
                let out: [u8; 32] = sha2::Sha256::digest(data).into();
                DigestBytes::Sha256(out)
            }
            Self::Sha512 => {
                let out: [u8; 64] = sha2::Sha512::digest(data).into();
                DigestBytes::Sha512(out)
            }
        }
    }

    /// Compute the Linux fs-verity file digest by hashing the 256-byte
    /// `fsverity_descriptor` (salt_size = 0, version = 1).
    pub fn hash_descriptor(self, data_size: u64, lg_blocksize: u8, root_hash: &[u8]) -> DigestBytes {
        debug_assert_eq!(root_hash.len(), self.digest_size());
        let mut desc = [0u8; DESCRIPTOR_SIZE];
        desc[0] = 1; // version
        desc[1] = self.kernel_id(); // hash_algorithm
        desc[2] = lg_blocksize; // log_blocksize
        desc[3] = 0; // salt_size
        // desc[4..8] reserved = 0
        desc[8..16].copy_from_slice(&data_size.to_le_bytes());
        let copy_len = root_hash.len().min(64);
        desc[16..16 + copy_len].copy_from_slice(&root_hash[..copy_len]);
        // desc[80..112] salt = 0, desc[112..256] reserved = 0
        self.hash_raw(&desc)
    }
}

const ZERO_CHUNK: [u8; 256] = [0u8; 256];

fn update_zeros<D: sha2::Digest>(hasher: &mut D, mut remaining: usize) {
    while remaining > 0 {
        let n = remaining.min(ZERO_CHUNK.len());
        hasher.update(&ZERO_CHUNK[..n]);
        remaining -= n;
    }
}

/// Stack-allocated fs-verity digest for SHA-256 or SHA-512.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum DigestBytes {
    /// 32-byte SHA-256 digest.
    Sha256([u8; 32]),
    /// 64-byte SHA-512 digest.
    Sha512([u8; 64]),
}

impl DigestBytes {
    /// Algorithm corresponding to this digest variant.
    #[inline]
    pub const fn algorithm(&self) -> HashAlgorithm {
        match self {
            Self::Sha256(_) => HashAlgorithm::Sha256,
            Self::Sha512(_) => HashAlgorithm::Sha512,
        }
    }

    /// Borrow the raw digest bytes (`32` or `64` bytes).
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::Sha256(b) => b.as_slice(),
            Self::Sha512(b) => b.as_slice(),
        }
    }

    /// Construct a [`DigestBytes`] from raw bytes matching `algo`.
    pub fn from_slice(algo: HashAlgorithm, bytes: &[u8]) -> Option<Self> {
        match algo {
            HashAlgorithm::Sha256 => {
                let arr: [u8; 32] = bytes.try_into().ok()?;
                Some(Self::Sha256(arr))
            }
            HashAlgorithm::Sha512 => {
                let arr: [u8; 64] = bytes.try_into().ok()?;
                Some(Self::Sha512(arr))
            }
        }
    }

    /// Return the underlying 32-byte array when this is a SHA-256 digest.
    #[inline]
    pub const fn as_sha256(&self) -> Option<&[u8; 32]> {
        match self {
            Self::Sha256(b) => Some(b),
            Self::Sha512(_) => None,
        }
    }
}

impl From<[u8; 32]> for DigestBytes {
    #[inline]
    fn from(value: [u8; 32]) -> Self {
        Self::Sha256(value)
    }
}

impl From<[u8; 64]> for DigestBytes {
    #[inline]
    fn from(value: [u8; 64]) -> Self {
        Self::Sha512(value)
    }
}

impl fmt::Debug for DigestBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sha256(b) => {
                f.write_str("sha256:")?;
                write_hex(f, b)
            }
            Self::Sha512(b) => {
                f.write_str("sha512:")?;
                write_hex(f, b)
            }
        }
    }
}

impl fmt::Display for DigestBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_hex(f, self.as_slice())
    }
}

fn write_hex(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in bytes {
        let hi = HEX[(b >> 4) as usize] as char;
        let lo = HEX[(b & 0x0f) as usize] as char;
        fmt::Write::write_char(f, hi)?;
        fmt::Write::write_char(f, lo)?;
    }
    Ok(())
}

#[cfg(feature = "std")]
impl From<fs_verity::Sha256HashValue> for DigestBytes {
    fn from(v: fs_verity::Sha256HashValue) -> Self {
        Self::Sha256(v.into())
    }
}

#[cfg(feature = "std")]
impl From<fs_verity::Sha512HashValue> for DigestBytes {
    fn from(v: fs_verity::Sha512HashValue) -> Self {
        Self::Sha512(v.into())
    }
}
