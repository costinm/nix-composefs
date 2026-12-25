//! Configurable two-tier reusable buffer pool for zero-copy `9P2000.L` framing.
//!
//! Slots are zero-initialized once upon first allocation and never shrunk or cleared on
//! reuse; active payload bounds are tracked solely via `start..end`.

#![forbid(unsafe_code)]

use std::ops::Deref;
use std::sync::{Arc, Mutex};

pub const SMALL_SLOT_SIZE: usize = 1024;
pub const SMALL_MAX_CACHED: usize = 64;
pub const DEFAULT_MAX_LARGE: usize = 48;

struct PoolBucket {
    slot_size: usize,
    max_cached: usize,
    free: Mutex<Vec<Vec<u8>>>,
}

impl PoolBucket {
    fn new(slot_size: usize, max_cached: usize) -> Self {
        Self {
            slot_size,
            max_cached,
            free: Mutex::new(Vec::new()),
        }
    }

    fn acquire(self: &Arc<Self>, len: usize) -> PooledBuf {
        debug_assert!(len <= self.slot_size);
        let popped = self.free.lock().unwrap_or_else(|e| e.into_inner()).pop();
        let buf = popped.unwrap_or_else(|| vec![0u8; self.slot_size]);
        PooledBuf {
            buf,
            start: 0,
            end: len,
            bucket: Some(Arc::clone(self)),
        }
    }

    fn release(&self, buf: Vec<u8>) {
        if buf.len() != self.slot_size {
            return;
        }
        let mut free = self.free.lock().unwrap_or_else(|e| e.into_inner());
        if free.len() < self.max_cached {
            free.push(buf);
        }
    }

    fn cached(&self) -> usize {
        self.free.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// Two-tier thread-safe buffer pool with configurable large slot size and retention cap.
#[derive(Clone)]
pub struct BufPool {
    small: Arc<PoolBucket>,
    large: Arc<PoolBucket>,
}

impl BufPool {
    /// Create a pool with `large_slot` bytes per data buffer and up to `max_large` cached slots.
    pub fn new(large_slot: usize, max_large: usize) -> Self {
        Self {
            small: Arc::new(PoolBucket::new(SMALL_SLOT_SIZE, SMALL_MAX_CACHED)),
            large: Arc::new(PoolBucket::new(large_slot.max(SMALL_SLOT_SIZE), max_large)),
        }
    }

    /// Acquire a buffer whose active slice has exact length `len`.
    ///
    /// Falls back to an unpooled owned `Vec` if `len > large_slot_size()`.
    pub fn acquire(&self, len: usize) -> PooledBuf {
        if len <= self.small.slot_size {
            self.small.acquire(len)
        } else if len <= self.large.slot_size {
            self.large.acquire(len)
        } else {
            PooledBuf {
                buf: vec![0u8; len],
                start: 0,
                end: len,
                bucket: None,
            }
        }
    }

    /// Acquire a zero-length cursor buffer positioned at `0..0` inside a slot of at least `cap`.
    /// Use `push`/`extend_from_slice` or `set_range`/`as_mut_slice` without reallocation.
    pub fn acquire_cap(&self, cap: usize) -> PooledBuf {
        let mut b = self.acquire(cap);
        b.end = 0;
        b
    }

    /// Configured byte capacity of each large (data) slot.
    pub fn large_slot_size(&self) -> usize {
        self.large.slot_size
    }

    /// Number of idle large (data) buffers currently retained in the pool.
    pub fn cached_large(&self) -> usize {
        self.large.cached()
    }

    /// Number of idle small (control) buffers currently retained in the pool.
    pub fn cached_small(&self) -> usize {
        self.small.cached()
    }
}

/// Owned view over a pooled or fallback buffer. Returns storage to its pool on `Drop`.
pub struct PooledBuf {
    buf: Vec<u8>,
    start: usize,
    end: usize,
    bucket: Option<Arc<PoolBucket>>,
}

impl PooledBuf {
    /// Wrap an arbitrary owned `Vec<u8>` without returning it to a pool on drop.
    pub fn owned(buf: Vec<u8>) -> Self {
        let end = buf.len();
        Self {
            buf,
            start: 0,
            end,
            bucket: None,
        }
    }

    /// Active payload view as an immutable slice.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf[self.start..self.end]
    }

    /// Active payload view as a mutable slice.
    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.buf[self.start..self.end]
    }

    /// Total backing capacity of the underlying slot.
    #[inline]
    pub fn slot_len(&self) -> usize {
        self.buf.len()
    }

    /// Active payload length in bytes.
    #[inline]
    pub fn len(&self) -> usize {
        self.end - self.start
    }

    /// Whether the active payload is empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.start == self.end
    }

    /// Strip `n` bytes from the front of the active view in O(1) without copying.
    #[inline]
    pub fn advance(&mut self, n: usize) {
        debug_assert!(self.start + n <= self.end);
        self.start = (self.start + n).min(self.end);
    }

    /// Shrink the active view length to `len` without shrinking or clearing the underlying `Vec`.
    #[inline]
    pub fn truncate(&mut self, len: usize) {
        debug_assert!(self.start + len <= self.end);
        self.end = (self.start + len).min(self.end);
    }

    /// Explicitly set the active view range `start..end` within the underlying slot.
    #[inline]
    pub fn set_range(&mut self, start: usize, end: usize) {
        assert!(start <= end && end <= self.buf.len());
        self.start = start;
        self.end = end;
    }

    /// Append bytes into unused backing slot space after `self.end`.
    #[inline]
    pub fn append_slice(&mut self, data: &[u8]) {
        let new_end = self.end + data.len();
        assert!(new_end <= self.buf.len(), "PooledBuf slot overflow");
        self.buf[self.end..new_end].copy_from_slice(data);
        self.end = new_end;
    }

    /// Append one byte into unused backing slot space after `self.end`.
    #[inline]
    pub fn push_byte(&mut self, b: u8) {
        assert!(self.end < self.buf.len(), "PooledBuf slot overflow");
        self.buf[self.end] = b;
        self.end += 1;
    }

    /// Raw pointer to the underlying slot allocation (for reuse assertions in tests).
    pub fn slot_ptr(&self) -> *const u8 {
        self.buf.as_ptr()
    }
}

impl Deref for PooledBuf {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl AsRef<[u8]> for PooledBuf {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl Drop for PooledBuf {
    fn drop(&mut self) {
        if let Some(bucket) = self.bucket.take() {
            let buf = std::mem::take(&mut self.buf);
            bucket.release(buf);
        }
    }
}
