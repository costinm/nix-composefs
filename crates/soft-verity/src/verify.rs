//! Async block-level fs-verity verifier with batch-amortized Merkle chain validation
//! and an optional bounded verified Merkle block cache.

#[cfg(feature = "std")]
use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::alg::{DigestBytes, HashAlgorithm};
use crate::geometry::MerkleGeometry;
use crate::pool::{BufferPool, OwnedBuf};
use crate::source::{AsyncByteSource, VerifyError};

/// Lightweight atomic verification counters.
#[derive(Debug, Default)]
pub struct VerifyStats {
    /// Data blocks verified against their level-0 hash (or root descriptor for 1-block files).
    pub data_blocks_verified: AtomicU64,
    /// Merkle tree blocks fetched and verified against their parent or root hash.
    pub merkle_blocks_verified: AtomicU64,
    /// Verified Merkle blocks served from [`MerkleBlockCache`].
    pub merkle_cache_hits: AtomicU64,
    /// Verified Merkle blocks missed in [`MerkleBlockCache`].
    pub merkle_cache_misses: AtomicU64,
    /// Verification failures returned to callers.
    pub verify_errors: AtomicU64,
}

impl VerifyStats {
    /// Create zeroed counters.
    #[inline]
    pub fn new() -> Self {
        Self::default()
    }
}

#[cfg(feature = "std")]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct CacheKey {
    digest: [u8; 32],
    level: u8,
    block_idx: u64,
}

#[cfg(feature = "std")]
struct CacheInner {
    map: BTreeMap<CacheKey, Arc<[u8]>>,
    order: VecDeque<CacheKey>,
    used_bytes: usize,
    max_bytes: usize,
}

/// Optional thread-safe byte-bounded cache of **already-verified** Merkle blocks.
///
/// Setting `max_bytes == 0` disables caching completely (zero retained heap).
#[cfg(feature = "std")]
pub struct MerkleBlockCache {
    inner: std::sync::Mutex<CacheInner>,
}

#[cfg(feature = "std")]
impl fmt::Debug for MerkleBlockCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        f.debug_struct("MerkleBlockCache")
            .field("used_bytes", &guard.used_bytes)
            .field("max_bytes", &guard.max_bytes)
            .field("entries", &guard.map.len())
            .finish()
    }
}

#[cfg(feature = "std")]
impl MerkleBlockCache {
    /// Create a cache capped at `max_bytes` (`0` disables retention).
    pub fn new(max_bytes: usize) -> Self {
        Self {
            inner: std::sync::Mutex::new(CacheInner {
                map: BTreeMap::new(),
                order: VecDeque::new(),
                used_bytes: 0,
                max_bytes,
            }),
        }
    }

    fn key(digest: &DigestBytes, level: u8, block_idx: u64) -> Option<CacheKey> {
        // Cache key uses SHA-256 digests directly (composefs standard); skip caching for SHA-512.
        digest.as_sha256().map(|d| CacheKey {
            digest: *d,
            level,
            block_idx,
        })
    }

    fn get(&self, digest: &DigestBytes, level: u8, block_idx: u64) -> Option<Arc<[u8]>> {
        let key = Self::key(digest, level, block_idx)?;
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.max_bytes == 0 {
            return None;
        }
        guard.map.get(&key).cloned()
    }

    /// Insert a Merkle block **only after** its chain has been verified up to `root_hash`.
    fn insert_verified(&self, digest: &DigestBytes, level: u8, block_idx: u64, block: Arc<[u8]>) {
        let Some(key) = Self::key(digest, level, block_idx) else {
            return;
        };
        let len = (*block).len();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.max_bytes == 0 || len > guard.max_bytes {
            return;
        }
        if guard.map.contains_key(&key) {
            return;
        }
        while guard.used_bytes + len > guard.max_bytes {
            let Some(oldest) = guard.order.pop_front() else {
                break;
            };
            if let Some(removed) = guard.map.remove(&oldest) {
                guard.used_bytes = guard.used_bytes.saturating_sub((*removed).len());
            }
        }
        guard.used_bytes += len;
        guard.order.push_back(key.clone());
        guard.map.insert(key, block);
    }
}

/// No-op cache placeholder for `#![no_std]` builds without `std`.
#[cfg(not(feature = "std"))]
#[derive(Debug, Default)]
pub struct MerkleBlockCache {
    _private: (),
}

#[cfg(not(feature = "std"))]
impl MerkleBlockCache {
    /// Create a disabled cache placeholder.
    pub fn new(_max_bytes: usize) -> Self {
        Self { _private: () }
    }

    fn get(&self, _digest: &DigestBytes, _level: u8, _block_idx: u64) -> Option<Arc<[u8]>> {
        None
    }

    fn insert_verified(
        &self,
        _digest: &DigestBytes,
        _level: u8,
        _block_idx: u64,
        _block: Arc<[u8]>,
    ) {
    }
}

/// Async block-verified reader backed by a data source, a trimmed-tail Merkle source,
/// and a caller-supplied [`BufferPool`].
pub struct VerifiedReader<D, M, P> {
    data: D,
    merkle: M,
    pool: P,
    algo: HashAlgorithm,
    geometry: MerkleGeometry,
    expected_digest: DigestBytes,
    root_hash: Option<DigestBytes>,
    cache: Option<Arc<MerkleBlockCache>>,
}

impl<D, M, P> fmt::Debug for VerifiedReader<D, M, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedReader")
            .field("algo", &self.algo)
            .field("data_size", &self.geometry.data_size())
            .field("levels", &self.geometry.num_levels())
            .field("expected_digest", &self.expected_digest)
            .finish_non_exhaustive()
    }
}

impl<D, M, P> VerifiedReader<D, M, P>
where
    D: AsyncByteSource<P>,
    M: AsyncByteSource<P>,
    P: BufferPool,
{
    /// Open and anchor a file against `expected_digest`.
    ///
    /// For files `> block_size`, reads and verifies only the single top-level Merkle block
    /// (`<= block_size` bytes) against `expected_digest` (`1` read + `2` hashes even for
    /// multi-GiB files). For files `<= block_size`, `merkle` must be empty and the single
    /// data block is verified lazily on first read.
    #[allow(clippy::too_many_arguments)]
    pub async fn open(
        data: D,
        merkle: M,
        pool: P,
        algo: HashAlgorithm,
        lg_blocksize: u8,
        expected_digest: DigestBytes,
        expected_size: Option<u64>,
        cache: Option<Arc<MerkleBlockCache>>,
    ) -> Result<Self, VerifyError> {
        if expected_digest.algorithm() != algo {
            return Err(VerifyError::InvalidGeometry(
                "expected_digest algorithm does not match hash algorithm",
            ));
        }
        let actual_size = data.len();
        if let Some(exp) = expected_size {
            if actual_size != exp {
                return Err(VerifyError::SizeMismatch {
                    expected: exp,
                    actual: actual_size,
                });
            }
        }
        let geometry = MerkleGeometry::new(actual_size, algo, lg_blocksize)?;
        if merkle.len() != geometry.total_bytes() {
            return Err(VerifyError::SizeMismatch {
                expected: geometry.total_bytes(),
                actual: merkle.len(),
            });
        }

        let root_hash = if actual_size == 0 {
            let empty_root = algo.empty_digest();
            let actual_digest = algo.hash_descriptor(0, lg_blocksize, empty_root.as_slice());
            if actual_digest != expected_digest {
                return Err(VerifyError::DigestMismatch {
                    expected: expected_digest,
                    actual: actual_digest,
                });
            }
            Some(empty_root)
        } else if let Some((top_off, top_len)) = geometry.top_block_range() {
            let top_buf = merkle.read_at(top_off, top_len, &pool).await?;
            if top_buf.len() != top_len {
                return Err(VerifyError::Truncated {
                    offset: top_off,
                    expected: top_len,
                    actual: top_buf.len(),
                });
            }
            let root = algo.hash_block_padded(top_buf.as_ref(), geometry.block_size());
            let actual_digest = algo.hash_descriptor(actual_size, lg_blocksize, root.as_slice());
            if actual_digest != expected_digest {
                return Err(VerifyError::DigestMismatch {
                    expected: expected_digest,
                    actual: actual_digest,
                });
            }
            if let Some(c) = &cache {
                let top_level = (geometry.num_levels() - 1) as u8;
                c.insert_verified(
                    &expected_digest,
                    top_level,
                    0,
                    Arc::from(top_buf.as_ref()),
                );
            }
            Some(root)
        } else {
            None
        };

        Ok(Self {
            data,
            merkle,
            pool,
            algo,
            geometry,
            expected_digest,
            root_hash,
            cache,
        })
    }

    /// File size in bytes.
    #[inline]
    pub fn size(&self) -> u64 {
        self.geometry.data_size()
    }

    /// Trusted fs-verity digest anchoring this reader.
    #[inline]
    pub fn digest(&self) -> &DigestBytes {
        &self.expected_digest
    }

    /// Computed Merkle geometry.
    #[inline]
    pub fn geometry(&self) -> &MerkleGeometry {
        &self.geometry
    }

    /// Verify an aligned slice of data blocks starting at `start_block` without reading `self.data`.
    ///
    /// Designed for both local reads and future on-demand 9P fetches (verify before committing
    /// blocks to a sparse local cache).
    pub async fn verify_aligned_blocks(
        &self,
        start_block: u64,
        data: &[u8],
        stats: Option<&VerifyStats>,
    ) -> Result<(), VerifyError> {
        let res = self.verify_aligned_blocks_inner(start_block, data, stats).await;
        if res.is_err() {
            if let Some(s) = stats {
                s.verify_errors.fetch_add(1, Ordering::Relaxed);
            }
        }
        res
    }

    async fn verify_aligned_blocks_inner(
        &self,
        start_block: u64,
        data: &[u8],
        stats: Option<&VerifyStats>,
    ) -> Result<(), VerifyError> {
        let data_size = self.geometry.data_size();
        if data_size == 0 {
            if start_block == 0 && data.is_empty() {
                return Ok(());
            }
            return Err(VerifyError::InvalidGeometry("non-empty read on empty file"));
        }

        let block_size = self.geometry.block_size();
        let block_size_u64 = block_size as u64;
        let start_off = start_block
            .checked_mul(block_size_u64)
            .ok_or(VerifyError::InvalidGeometry("block offset overflow"))?;
        if start_off >= data_size {
            return Err(VerifyError::InvalidGeometry("start_block past EOF"));
        }
        let max_len = data_size - start_off;
        if data.len() as u64 > max_len {
            return Err(VerifyError::SizeMismatch {
                expected: max_len,
                actual: data.len() as u64,
            });
        }
        let end_off = start_off + data.len() as u64;
        // Every call must end on a block boundary or exactly at EOF.
        if end_off != data_size && !data.len().is_multiple_of(block_size) {
            return Err(VerifyError::InvalidGeometry(
                "data length is not block-aligned and does not end at EOF",
            ));
        }

        if data.is_empty() {
            return Ok(());
        }

        // Single-block file (1..=block_size): no stored Merkle tree; verify directly against descriptor.
        if self.geometry.num_levels() == 0 {
            if start_block != 0 || data.len() as u64 != data_size {
                return Err(VerifyError::SizeMismatch {
                    expected: data_size,
                    actual: data.len() as u64,
                });
            }
            let h0 = self.algo.hash_block_padded(data, block_size);
            let actual_digest =
                self.algo
                    .hash_descriptor(data_size, self.geometry.lg_blocksize(), h0.as_slice());
            if actual_digest != self.expected_digest {
                return Err(VerifyError::DataBlockMismatch { block_index: 0 });
            }
            if let Some(s) = stats {
                s.data_blocks_verified.fetch_add(1, Ordering::Relaxed);
            }
            return Ok(());
        }

        let digest_size = self.algo.digest_size();
        let hpb = self.geometry.hashes_per_block();
        let mut cursor = 0usize;
        let mut blk_idx = start_block;
        let mut cached_l0: Option<(u64, Arc<[u8]>)> = None;

        while cursor < data.len() {
            let chunk_len = (data.len() - cursor).min(block_size);
            let l0_idx = blk_idx / hpb;
            let slot = (blk_idx % hpb) as usize;

            let need_fetch = match &cached_l0 {
                Some((idx, _)) => *idx != l0_idx,
                None => true,
            };
            if need_fetch {
                let verified_l0 = self.fetch_verified_merkle_block(0, l0_idx, stats).await?;
                cached_l0 = Some((l0_idx, verified_l0));
            }
            let l0_bytes = cached_l0.as_ref().expect("l0 populated").1.as_ref();
            let h_off = slot * digest_size;
            let expected_hash = l0_bytes
                .get(h_off..h_off + digest_size)
                .ok_or(VerifyError::MerkleBlockMismatch {
                    level: 0,
                    block_index: l0_idx,
                })?;

            let actual_hash = self
                .algo
                .hash_block_padded(&data[cursor..cursor + chunk_len], block_size);
            if actual_hash.as_slice() != expected_hash {
                return Err(VerifyError::DataBlockMismatch {
                    block_index: blk_idx,
                });
            }
            if let Some(s) = stats {
                s.data_blocks_verified.fetch_add(1, Ordering::Relaxed);
            }

            cursor += chunk_len;
            blk_idx += 1;
        }

        Ok(())
    }

    async fn fetch_verified_merkle_block(
        &self,
        target_level: usize,
        target_idx: u64,
        stats: Option<&VerifyStats>,
    ) -> Result<Arc<[u8]>, VerifyError> {
        // Walk upward iteratively until we hit a cached verified block or the top level.
        let top_level = self.geometry.num_levels() - 1;
        let hpb = self.geometry.hashes_per_block();
        let digest_size = self.algo.digest_size();
        let block_size = self.geometry.block_size();

        let mut chain: Vec<(usize, u64)> = Vec::new();
        let mut lvl = target_level;
        let mut idx = target_idx;
        let mut anchor: Option<Arc<[u8]>> = None;

        loop {
            if let Some(c) = &self.cache {
                if let Some(hit) = c.get(&self.expected_digest, lvl as u8, idx) {
                    if let Some(s) = stats {
                        s.merkle_cache_hits.fetch_add(1, Ordering::Relaxed);
                    }
                    anchor = Some(hit);
                    break;
                }
                if let Some(s) = stats {
                    s.merkle_cache_misses.fetch_add(1, Ordering::Relaxed);
                }
            }
            chain.push((lvl, idx));
            if lvl == top_level {
                break;
            }
            lvl += 1;
            idx /= hpb;
        }

        // Verify downward from anchor (or root_hash if we reached top_level).
        let mut parent_bytes = anchor;
        while let Some((cur_lvl, cur_idx)) = chain.pop() {
            let (off, len) = self
                .geometry
                .level_block_range(cur_lvl, cur_idx)
                .ok_or(VerifyError::MerkleBlockMismatch {
                    level: cur_lvl as u8,
                    block_index: cur_idx,
                })?;
            let raw = self.merkle.read_at(off, len, &self.pool).await?;
            if raw.len() != len {
                return Err(VerifyError::Truncated {
                    offset: off,
                    expected: len,
                    actual: raw.len(),
                });
            }
            let computed = self.algo.hash_block_padded(raw.as_ref(), block_size);

            if let Some(parent) = &parent_bytes {
                let slot = (cur_idx % hpb) as usize;
                let h_off = slot * digest_size;
                let expected = parent.get(h_off..h_off + digest_size).ok_or(
                    VerifyError::MerkleBlockMismatch {
                        level: cur_lvl as u8,
                        block_index: cur_idx,
                    },
                )?;
                if computed.as_slice() != expected {
                    return Err(VerifyError::MerkleBlockMismatch {
                        level: cur_lvl as u8,
                        block_index: cur_idx,
                    });
                }
            } else {
                let root = self.root_hash.as_ref().ok_or(VerifyError::InvalidGeometry(
                    "missing root hash for multi-block file",
                ))?;
                if computed.as_slice() != root.as_slice() {
                    return Err(VerifyError::MerkleBlockMismatch {
                        level: cur_lvl as u8,
                        block_index: cur_idx,
                    });
                }
            }

            if let Some(s) = stats {
                s.merkle_blocks_verified.fetch_add(1, Ordering::Relaxed);
            }
            let verified: Arc<[u8]> = Arc::from(raw.as_ref());
            if let Some(c) = &self.cache {
                c.insert_verified(&self.expected_digest, cur_lvl as u8, cur_idx, Arc::clone(&verified));
            }
            parent_bytes = Some(verified);
        }

        parent_bytes.ok_or(VerifyError::MerkleBlockMismatch {
            level: target_level as u8,
            block_index: target_idx,
        })
    }

    /// Read and verify `[offset .. offset + len)` (clamped at EOF), returning a trimmed
    /// buffer acquired from the pool. On verification failure, the buffer is dropped and
    /// zero unverified bytes are ever exposed to the caller.
    pub async fn read_at(
        &self,
        offset: u64,
        len: usize,
        stats: Option<&VerifyStats>,
    ) -> Result<P::Buf, VerifyError> {
        let data_size = self.geometry.data_size();
        if offset >= data_size || len == 0 {
            return Ok(self.pool.acquire(0));
        }
        let read_len = (len as u64).min(data_size - offset) as usize;
        let block_size = self.geometry.block_size() as u64;
        let start_block = offset / block_size;
        let end_off = offset + read_len as u64;
        let end_block = end_off.div_ceil(block_size);
        let aligned_off = start_block * block_size;
        let aligned_end = (end_block * block_size).min(data_size);
        let aligned_len = (aligned_end - aligned_off) as usize;

        let mut buf = self.data.read_at(aligned_off, aligned_len, &self.pool).await?;
        if buf.len() != aligned_len {
            return Err(VerifyError::Truncated {
                offset: aligned_off,
                expected: aligned_len,
                actual: buf.len(),
            });
        }
        self.verify_aligned_blocks(start_block, buf.as_ref(), stats).await?;

        let lead = (offset - aligned_off) as usize;
        if lead > 0 {
            buf.advance(lead);
        }
        if buf.len() > read_len {
            buf.truncate(read_len);
        }
        Ok(buf)
    }
}
