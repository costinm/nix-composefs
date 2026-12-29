//! Reusable buffer pool abstraction with optional zero-cost `cfs-9p::BufPool` integration.

#[cfg(feature = "cfs-9p")]
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

/// Owned contiguous byte buffer supporting O(1) front/back trimming without copying.
pub trait OwnedBuf: AsRef<[u8]> + Send + 'static {
    /// Immutable view of the active payload bytes.
    fn as_slice(&self) -> &[u8];

    /// Mutable view of the active payload bytes.
    fn as_mut_slice(&mut self) -> &mut [u8];

    /// Active payload length in bytes.
    fn len(&self) -> usize;

    /// Returns `true` when the active payload is empty.
    #[inline]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Drop `n` bytes from the front of the active view without copying.
    fn advance(&mut self, n: usize);

    /// Shrink the active view length to `len` without reallocating.
    fn truncate(&mut self, len: usize);
}

/// Thread-safe byte buffer pool.
pub trait BufferPool: Send + Sync {
    /// Buffer type returned by [`Self::acquire`].
    type Buf: OwnedBuf;

    /// Acquire a writable buffer whose active slice has exact length `len`.
    fn acquire(&self, len: usize) -> Self::Buf;
}

/// Simple `#![no_std]` + `alloc` owned buffer backed by `Vec<u8>`.
#[derive(Debug, Clone)]
pub struct VecBuf {
    buf: Vec<u8>,
    start: usize,
    end: usize,
}

impl VecBuf {
    /// Allocate a zeroed buffer of exact length `len`.
    pub fn zeroed(len: usize) -> Self {
        Self {
            buf: vec![0u8; len],
            start: 0,
            end: len,
        }
    }

    /// Wrap an existing `Vec<u8>`.
    pub fn from_vec(buf: Vec<u8>) -> Self {
        let end = buf.len();
        Self { buf, start: 0, end }
    }
}

impl AsRef<[u8]> for VecBuf {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.buf[self.start..self.end]
    }
}

impl AsMut<[u8]> for VecBuf {
    #[inline]
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.buf[self.start..self.end]
    }
}

impl OwnedBuf for VecBuf {
    #[inline]
    fn as_slice(&self) -> &[u8] {
        &self.buf[self.start..self.end]
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.buf[self.start..self.end]
    }

    #[inline]
    fn len(&self) -> usize {
        self.end - self.start
    }

    #[inline]
    fn advance(&mut self, n: usize) {
        debug_assert!(self.start + n <= self.end);
        self.start = (self.start + n).min(self.end);
    }

    #[inline]
    fn truncate(&mut self, len: usize) {
        debug_assert!(self.start + len <= self.end);
        self.end = (self.start + len).min(self.end);
    }
}

/// Zero-dependency allocating [`BufferPool`] for standalone `#![no_std]` + `alloc` users.
#[derive(Debug, Default, Clone, Copy)]
pub struct AllocPool;

impl BufferPool for AllocPool {
    type Buf = VecBuf;

    #[inline]
    fn acquire(&self, len: usize) -> Self::Buf {
        VecBuf::zeroed(len)
    }
}

#[cfg(feature = "cfs-9p")]
impl OwnedBuf for cfs_9p::PooledBuf {
    #[inline]
    fn as_slice(&self) -> &[u8] {
        cfs_9p::PooledBuf::as_slice(self)
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        cfs_9p::PooledBuf::as_mut_slice(self)
    }

    #[inline]
    fn len(&self) -> usize {
        cfs_9p::PooledBuf::len(self)
    }

    #[inline]
    fn advance(&mut self, n: usize) {
        cfs_9p::PooledBuf::advance(self, n);
    }

    #[inline]
    fn truncate(&mut self, len: usize) {
        cfs_9p::PooledBuf::truncate(self, len);
    }
}

#[cfg(feature = "cfs-9p")]
impl BufferPool for cfs_9p::BufPool {
    type Buf = cfs_9p::PooledBuf;

    #[inline]
    fn acquire(&self, len: usize) -> Self::Buf {
        cfs_9p::BufPool::acquire(self, len)
    }
}

#[cfg(feature = "cfs-9p")]
impl BufferPool for Arc<cfs_9p::BufPool> {
    type Buf = cfs_9p::PooledBuf;

    #[inline]
    fn acquire(&self, len: usize) -> Self::Buf {
        cfs_9p::BufPool::acquire(self, len)
    }
}
