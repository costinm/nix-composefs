//! Deterministic trimmed-tail bottom-up Merkle tree geometry.
//!
//! Unlike kernel on-disk fs-verity (which pads every level to a 4 KiB block boundary),
//! trimmed-tail layout stores exactly `num_hashes * digest_size` bytes per level:
//! `[level_0 | level_1 | ... | level_{L-1}]`. Only the final partial block of each
//! level is zero-padded in memory when hashed, keeping overhead ~0.79% for SHA-256
//! across all file sizes. Files with `data_size <= block_size` need 0 Merkle bytes.

use alloc::vec::Vec;

use crate::alg::HashAlgorithm;
use crate::source::VerifyError;

/// Default log2 Merkle block size (`12` = 4096 bytes).
pub const DEFAULT_LG_BLOCKSIZE: u8 = 12;

/// Default Merkle block size in bytes (4096).
pub const DEFAULT_BLOCK_SIZE: usize = 1 << DEFAULT_LG_BLOCKSIZE;

/// Byte layout of a single Merkle tree level inside the trimmed-tail blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LevelDesc {
    /// Starting byte offset of this level within the trimmed-tail Merkle blob.
    pub offset: u64,
    /// Exact stored byte length (`num_hashes * digest_size`).
    pub byte_len: u64,
    /// Number of hash entries in this level.
    pub num_hashes: u64,
    /// Number of `block_size` blocks (last block may be shorter than `block_size`).
    pub num_blocks: u64,
}

/// Deterministic geometry for a trimmed-tail fs-verity Merkle tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleGeometry {
    data_size: u64,
    algo: HashAlgorithm,
    lg_blocksize: u8,
    block_size: usize,
    hashes_per_block: u64,
    num_data_blocks: u64,
    levels: Vec<LevelDesc>,
    total_bytes: u64,
}

impl MerkleGeometry {
    /// Compute the Merkle tree geometry for `(data_size, algo, lg_blocksize)`.
    pub fn new(
        data_size: u64,
        algo: HashAlgorithm,
        lg_blocksize: u8,
    ) -> Result<Self, VerifyError> {
        if !(12..=16).contains(&lg_blocksize) {
            return Err(VerifyError::InvalidGeometry(
                "lg_blocksize must be in 12..=16",
            ));
        }
        let block_size = 1usize << lg_blocksize;
        let digest_size = algo.digest_size();
        if block_size < 2 * digest_size {
            return Err(VerifyError::InvalidGeometry(
                "block_size must hold at least two digests",
            ));
        }
        let hashes_per_block = (block_size / digest_size) as u64;
        let block_size_u64 = block_size as u64;
        let num_data_blocks = if data_size == 0 {
            0
        } else {
            data_size.div_ceil(block_size_u64)
        };

        let mut levels = Vec::new();
        let mut total_bytes = 0u64;

        if num_data_blocks >= 2 {
            let digest_size_u64 = digest_size as u64;
            let mut count = num_data_blocks;
            loop {
                let byte_len = count
                    .checked_mul(digest_size_u64)
                    .ok_or(VerifyError::InvalidGeometry("merkle level size overflow"))?;
                let num_blocks = count.div_ceil(hashes_per_block);
                levels.push(LevelDesc {
                    offset: total_bytes,
                    byte_len,
                    num_hashes: count,
                    num_blocks,
                });
                total_bytes = total_bytes
                    .checked_add(byte_len)
                    .ok_or(VerifyError::InvalidGeometry("merkle total size overflow"))?;
                if num_blocks == 1 {
                    break;
                }
                count = num_blocks;
            }
        }

        Ok(Self {
            data_size,
            algo,
            lg_blocksize,
            block_size,
            hashes_per_block,
            num_data_blocks,
            levels,
            total_bytes,
        })
    }

    /// Data file size in bytes.
    #[inline]
    pub fn data_size(&self) -> u64 {
        self.data_size
    }

    /// Hash algorithm.
    #[inline]
    pub fn algorithm(&self) -> HashAlgorithm {
        self.algo
    }

    /// Log2 block size.
    #[inline]
    pub fn lg_blocksize(&self) -> u8 {
        self.lg_blocksize
    }

    /// Block size in bytes.
    #[inline]
    pub fn block_size(&self) -> usize {
        self.block_size
    }

    /// Number of child digests per Merkle block (128 for SHA-256/4K, 64 for SHA-512/4K).
    #[inline]
    pub fn hashes_per_block(&self) -> u64 {
        self.hashes_per_block
    }

    /// Total number of data blocks (`ceil(data_size / block_size)`).
    #[inline]
    pub fn num_data_blocks(&self) -> u64 {
        self.num_data_blocks
    }

    /// Number of stored Merkle tree levels (`0` when `data_size <= block_size`).
    #[inline]
    pub fn num_levels(&self) -> usize {
        self.levels.len()
    }

    /// Stored level descriptors, bottom-up (`levels[0]` hashes data blocks).
    #[inline]
    pub fn levels(&self) -> &[LevelDesc] {
        &self.levels
    }

    /// Exact total byte length of the trimmed-tail Merkle blob.
    #[inline]
    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// Byte `(offset, len)` of Merkle block `block_idx` inside `level`.
    ///
    /// The final block of a level may have `len < block_size` (and must be zero-padded
    /// in memory when hashed).
    pub fn level_block_range(&self, level: usize, block_idx: u64) -> Option<(u64, usize)> {
        let desc = self.levels.get(level)?;
        if block_idx >= desc.num_blocks {
            return None;
        }
        let rel_off = block_idx.checked_mul(self.block_size as u64)?;
        let rem = desc.byte_len.checked_sub(rel_off)?;
        let len = rem.min(self.block_size as u64) as usize;
        Some((desc.offset + rel_off, len))
    }

    /// Byte `(offset, len)` of the single top-level Merkle block (`level == L - 1, block == 0`).
    ///
    /// Returns `None` when `data_size <= block_size` (`num_levels == 0`).
    pub fn top_block_range(&self) -> Option<(u64, usize)> {
        let top = self.levels.len().checked_sub(1)?;
        self.level_block_range(top, 0)
    }

    /// Expected byte range `(offset, len)` of a single data block.
    pub fn data_block_range(&self, block_idx: u64) -> Option<(u64, usize)> {
        if block_idx >= self.num_data_blocks {
            return None;
        }
        let off = block_idx.checked_mul(self.block_size as u64)?;
        let rem = self.data_size.checked_sub(off)?;
        Some((off, rem.min(self.block_size as u64) as usize))
    }
}
