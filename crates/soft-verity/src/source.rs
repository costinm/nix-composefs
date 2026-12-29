//! Pure async byte-source traits and error types for soft fs-verity verification.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::future::Future;

use crate::alg::DigestBytes;
use crate::pool::{BufferPool, OwnedBuf};

/// Errors produced by geometry checks, Merkle verification, pack parsing, or backing reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    /// Invalid block size, digest algorithm, or overflowing Merkle geometry.
    InvalidGeometry(&'static str),
    /// Backing file or Merkle tree length did not match the expected size.
    SizeMismatch { expected: u64, actual: u64 },
    /// Computed fs-verity descriptor digest did not match the trusted expected digest.
    DigestMismatch {
        expected: DigestBytes,
        actual: DigestBytes,
    },
    /// A Merkle tree block failed verification against its parent level or root hash.
    MerkleBlockMismatch { level: u8, block_index: u64 },
    /// A data block failed verification against its verified level-0 Merkle hash.
    DataBlockMismatch { block_index: u64 },
    /// Backing source returned fewer bytes than requested before EOF.
    Truncated {
        offset: u64,
        expected: usize,
        actual: usize,
    },
    /// Malformed `.sverity` pack header, fanout table, or TOC.
    PackFormat(&'static str),
    /// Underlying source I/O or transport error.
    Source(String),
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidGeometry(msg) => write!(f, "invalid merkle geometry: {msg}"),
            Self::SizeMismatch { expected, actual } => {
                write!(f, "size mismatch: expected {expected} bytes, got {actual}")
            }
            Self::DigestMismatch { expected, actual } => {
                write!(f, "fs-verity digest mismatch: expected {expected}, got {actual}")
            }
            Self::MerkleBlockMismatch { level, block_index } => {
                write!(f, "merkle block mismatch at level {level} block {block_index}")
            }
            Self::DataBlockMismatch { block_index } => {
                write!(f, "data block mismatch at block {block_index}")
            }
            Self::Truncated {
                offset,
                expected,
                actual,
            } => write!(
                f,
                "truncated read at offset {offset}: expected {expected} bytes, got {actual}"
            ),
            Self::PackFormat(msg) => write!(f, "invalid soft-verity pack: {msg}"),
            Self::Source(msg) => write!(f, "source error: {msg}"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for VerifyError {}

/// Runtime-agnostic async random-access byte source backed by a caller-supplied [`BufferPool`].
pub trait AsyncByteSource<P: BufferPool>: Send + Sync {
    /// Total byte length of this source.
    fn len(&self) -> u64;

    /// Returns `true` when [`Self::len`] is zero.
    #[inline]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Read exact `len` bytes starting at `offset` into a buffer acquired from `pool`.
    fn read_at<'a>(
        &'a self,
        offset: u64,
        len: usize,
        pool: &'a P,
    ) -> impl Future<Output = Result<P::Buf, VerifyError>> + Send + 'a;
}

impl<P: BufferPool> AsyncByteSource<P> for Arc<[u8]> {
    #[inline]
    fn len(&self) -> u64 {
        (**self).len() as u64
    }

    async fn read_at<'a>(
        &'a self,
        offset: u64,
        len: usize,
        pool: &'a P,
    ) -> Result<P::Buf, VerifyError> {
        read_slice_into_pool(self.as_ref(), offset, len, pool)
    }
}

impl<P: BufferPool> AsyncByteSource<P> for Vec<u8> {
    #[inline]
    fn len(&self) -> u64 {
        Vec::len(self) as u64
    }

    async fn read_at<'a>(
        &'a self,
        offset: u64,
        len: usize,
        pool: &'a P,
    ) -> Result<P::Buf, VerifyError> {
        read_slice_into_pool(self.as_slice(), offset, len, pool)
    }
}

fn read_slice_into_pool<P: BufferPool>(
    slice: &[u8],
    offset: u64,
    len: usize,
    pool: &P,
) -> Result<P::Buf, VerifyError> {
    if len == 0 {
        return Ok(pool.acquire(0));
    }
    let start = usize::try_from(offset).map_err(|_| VerifyError::Truncated {
        offset,
        expected: len,
        actual: 0,
    })?;
    let end = start.checked_add(len).ok_or(VerifyError::Truncated {
        offset,
        expected: len,
        actual: 0,
    })?;
    let data = slice.get(start..end).ok_or_else(|| {
        let actual = slice.len().saturating_sub(start);
        VerifyError::Truncated {
            offset,
            expected: len,
            actual,
        }
    })?;
    let mut buf = pool.acquire(len);
    buf.as_mut_slice().copy_from_slice(data);
    Ok(buf)
}

/// View restricting an [`AsyncByteSource`] to `[base .. base + len)`.
#[derive(Debug, Clone)]
pub struct SubSliceSource<S> {
    inner: S,
    base: u64,
    len: u64,
}

impl<S> SubSliceSource<S> {
    /// Wrap `inner` starting at `base` with exact byte length `len`.
    pub fn new(inner: S, base: u64, len: u64) -> Result<Self, VerifyError> {
        if base.checked_add(len).is_none() {
            return Err(VerifyError::InvalidGeometry("sub-slice overflow"));
        }
        Ok(Self { inner, base, len })
    }

    /// Empty sub-slice (used for files `<= block_size` which store 0 Merkle bytes).
    pub fn empty(inner: S) -> Self {
        Self {
            inner,
            base: 0,
            len: 0,
        }
    }

    /// Starting offset in the inner source.
    #[inline]
    pub fn base(&self) -> u64 {
        self.base
    }
}

impl<S: AsyncByteSource<P>, P: BufferPool> AsyncByteSource<P> for SubSliceSource<S> {
    #[inline]
    fn len(&self) -> u64 {
        self.len
    }

    async fn read_at<'a>(
        &'a self,
        offset: u64,
        len: usize,
        pool: &'a P,
    ) -> Result<P::Buf, VerifyError> {
        if len == 0 {
            return Ok(pool.acquire(0));
        }
        let end = offset.checked_add(len as u64).ok_or(VerifyError::Truncated {
            offset,
            expected: len,
            actual: 0,
        })?;
        if end > self.len {
            let actual = self.len.saturating_sub(offset) as usize;
            return Err(VerifyError::Truncated {
                offset,
                expected: len,
                actual,
            });
        }
        self.inner.read_at(self.base + offset, len, pool).await
    }
}
