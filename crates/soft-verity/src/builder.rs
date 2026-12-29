//! Streaming 1-pass builder for trimmed-tail fs-verity Merkle trees.
//!
//! Level-0 hashes stream directly to the caller's sink in O(1) RAM; only upper levels
//! (`1..L-1`, ~64 KiB for a 1 GiB SHA-256 file) are buffered and appended at EOF.

#[cfg(feature = "std")]
use alloc::vec;
use alloc::vec::Vec;

use crate::alg::{DigestBytes, HashAlgorithm};
use crate::geometry::MerkleGeometry;
use crate::source::VerifyError;

/// Completed Merkle tree summary returned by [`MerkleBuilder::finish`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltMerkle {
    /// Linux fs-verity file digest (`H(fsverity_descriptor)`).
    pub digest: DigestBytes,
    /// Root hash stored inside the descriptor (`[0; D]` when `data_size == 0`).
    pub root_hash: DigestBytes,
    /// Total input data length in bytes.
    pub data_size: u64,
    /// Total bytes emitted to the Merkle sink (`0` when `data_size <= block_size`).
    pub tree_len: u64,
}

/// Streaming 1-pass builder for a trimmed-tail fs-verity Merkle tree.
#[derive(Debug)]
pub struct MerkleBuilder {
    algo: HashAlgorithm,
    lg_blocksize: u8,
    block_size: usize,
    digest_size: usize,
    data_size: u64,
    partial: Vec<u8>,
    /// If we've only hashed 1 block so far, hold it here so single-block files emit 0 tree bytes.
    first_block_hash: Option<DigestBytes>,
    /// Whether we transitioned past 1 block and started streaming level 0 to the sink.
    streaming_l0: bool,
    /// Pending level-0 hash bytes waiting to fill one `block_size` block to feed level 1.
    l0_pending: Vec<u8>,
    /// Accumulated bytes for upper levels (`levels[0]` here is tree level 1, etc.).
    upper_levels: Vec<Vec<u8>>,
    /// Bytes already emitted to the level-0 sink.
    emitted_l0_bytes: u64,
    wrote_final_block: bool,
}

impl MerkleBuilder {
    /// Create a new streaming Merkle builder.
    pub fn new(algo: HashAlgorithm, lg_blocksize: u8) -> Result<Self, VerifyError> {
        // Validate parameters via MerkleGeometry.
        let _ = MerkleGeometry::new(0, algo, lg_blocksize)?;
        let block_size = 1usize << lg_blocksize;
        let digest_size = algo.digest_size();
        Ok(Self {
            algo,
            lg_blocksize,
            block_size,
            digest_size,
            data_size: 0,
            partial: Vec::with_capacity(block_size),
            first_block_hash: None,
            streaming_l0: false,
            l0_pending: Vec::with_capacity(block_size),
            upper_levels: Vec::new(),
            emitted_l0_bytes: 0,
            wrote_final_block: false,
        })
    }

    /// Feed arbitrary bytes, streaming completed level-0 hashes to `sink` as full blocks arrive.
    pub fn update<E>(
        &mut self,
        mut data: &[u8],
        sink: &mut impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        if !self.partial.is_empty() {
            let space = self.block_size - self.partial.len();
            let n = data.len().min(space);
            self.partial.extend_from_slice(&data[..n]);
            data = &data[n..];
            if self.partial.len() == self.block_size {
                let block = core::mem::take(&mut self.partial);
                self.push_block(&block, sink)?;
                self.partial = block;
                self.partial.clear();
            }
        }
        while data.len() >= self.block_size {
            self.push_block(&data[..self.block_size], sink)?;
            data = &data[self.block_size..];
        }
        if !data.is_empty() {
            self.partial.extend_from_slice(data);
        }
        Ok(())
    }

    fn push_block<E>(
        &mut self,
        block: &[u8],
        sink: &mut impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        assert!(
            !self.wrote_final_block,
            "cannot add data after a partial block"
        );
        if block.len() < self.block_size {
            self.wrote_final_block = true;
        }
        let h = self.algo.hash_block_padded(block, self.block_size);
        self.data_size += block.len() as u64;

        if !self.streaming_l0 {
            if let Some(first) = self.first_block_hash.take() {
                self.streaming_l0 = true;
                self.emit_l0_hash(first.as_slice(), sink)?;
                self.emit_l0_hash(h.as_slice(), sink)?;
            } else {
                self.first_block_hash = Some(h);
            }
        } else {
            self.emit_l0_hash(h.as_slice(), sink)?;
        }
        Ok(())
    }

    fn emit_l0_hash<E>(
        &mut self,
        hash_bytes: &[u8],
        sink: &mut impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        sink(hash_bytes)?;
        self.emitted_l0_bytes += hash_bytes.len() as u64;
        self.l0_pending.extend_from_slice(hash_bytes);
        if self.l0_pending.len() == self.block_size {
            let parent_hash = self.algo.hash_block_padded(&self.l0_pending, self.block_size);
            self.l0_pending.clear();
            self.push_upper_hash(0, parent_hash.as_slice());
        }
        Ok(())
    }

    fn push_upper_hash(&mut self, upper_idx: usize, hash_bytes: &[u8]) {
        if self.upper_levels.len() <= upper_idx {
            self.upper_levels.push(Vec::new());
        }
        self.upper_levels[upper_idx].extend_from_slice(hash_bytes);
        let level_len = self.upper_levels[upper_idx].len();
        if level_len % self.block_size == 0 {
            let start = level_len - self.block_size;
            let parent_hash = self
                .algo
                .hash_block_padded(&self.upper_levels[upper_idx][start..], self.block_size);
            self.push_upper_hash(upper_idx + 1, parent_hash.as_slice());
        }
    }

    /// Flush any trailing partial block, emit upper levels `1..L-1`, and return [`BuiltMerkle`].
    pub fn finish<E>(
        mut self,
        sink: &mut impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<BuiltMerkle, E> {
        if !self.partial.is_empty() {
            let block = core::mem::take(&mut self.partial);
            self.push_block(&block, sink)?;
        }

        // Empty file: 0 tree bytes, empty root hash.
        if self.data_size == 0 {
            let root_hash = self.algo.empty_digest();
            let digest = self
                .algo
                .hash_descriptor(0, self.lg_blocksize, root_hash.as_slice());
            return Ok(BuiltMerkle {
                digest,
                root_hash,
                data_size: 0,
                tree_len: 0,
            });
        }

        // Single-block file (1..=block_size): 0 tree bytes, root hash is H(block_0 || 0-pad).
        if !self.streaming_l0 {
            let root_hash = self
                .first_block_hash
                .expect("non-empty single-block file has first_block_hash");
            let digest =
                self.algo
                    .hash_descriptor(self.data_size, self.lg_blocksize, root_hash.as_slice());
            return Ok(BuiltMerkle {
                digest,
                root_hash,
                data_size: self.data_size,
                tree_len: 0,
            });
        }

        // Multi-block file: finish level 0 into level 1 if partial block remains (or if
        // level 0 fit strictly inside one block).
        let root_hash = if self.emitted_l0_bytes <= self.block_size as u64 {
            // Exactly 1 level (level 0 only).
            let h = self.algo.hash_block_padded(&self.l0_pending, self.block_size);
            if self.l0_pending.is_empty() {
                // Exactly block_size bytes already flushed to upper_levels[0] (one hash).
                DigestBytes::from_slice(self.algo, &self.upper_levels[0][..self.digest_size])
                    .expect("valid digest len")
            } else {
                h
            }
        } else {
            if !self.l0_pending.is_empty() {
                let parent_hash = self.algo.hash_block_padded(&self.l0_pending, self.block_size);
                self.l0_pending.clear();
                self.push_upper_hash(0, parent_hash.as_slice());
            }
            // Walk up upper levels; each level that has a partial final block hashes into the next.
            // Stop once the current level fits in a single block (that level is the top level).
            let mut idx = 0;
            loop {
                let len = self.upper_levels[idx].len();
                if len <= self.block_size {
                    break self
                        .algo
                        .hash_block_padded(&self.upper_levels[idx], self.block_size);
                }
                let rem = len % self.block_size;
                if rem != 0 {
                    let tail = &self.upper_levels[idx][len - rem..];
                    let parent = self.algo.hash_block_padded(tail, self.block_size);
                    self.push_upper_hash(idx + 1, parent.as_slice());
                }
                idx += 1;
            }
        };

        let mut tree_len = self.emitted_l0_bytes;
        // Only emit upper levels if there are >= 2 levels (emitted_l0_bytes > block_size).
        if self.emitted_l0_bytes > self.block_size as u64 {
            for level in &self.upper_levels {
                sink(level)?;
                tree_len += level.len() as u64;
                if level.len() <= self.block_size {
                    break;
                }
            }
        }

        let digest =
            self.algo
                .hash_descriptor(self.data_size, self.lg_blocksize, root_hash.as_slice());
        Ok(BuiltMerkle {
            digest,
            root_hash,
            data_size: self.data_size,
            tree_len,
        })
    }
}

/// Build a trimmed-tail Merkle tree for an in-memory byte slice.
pub fn build_vec(
    algo: HashAlgorithm,
    lg_blocksize: u8,
    data: &[u8],
) -> Result<(BuiltMerkle, Vec<u8>), VerifyError> {
    let mut builder = MerkleBuilder::new(algo, lg_blocksize)?;
    let mut tree = Vec::new();
    let _ = builder.update::<core::convert::Infallible>(data, &mut |chunk| {
        tree.extend_from_slice(chunk);
        Ok(())
    });
    let built = builder
        .finish::<core::convert::Infallible>(&mut |chunk| {
            tree.extend_from_slice(chunk);
            Ok(())
        })
        .expect("infallible vec sink");
    Ok((built, tree))
}

/// Stream from `reader`, writing the trimmed-tail Merkle tree to `merkle_out`.
#[cfg(feature = "std")]
pub fn build_from_reader(
    algo: HashAlgorithm,
    lg_blocksize: u8,
    reader: &mut (impl std::io::Read + ?Sized),
    merkle_out: &mut (impl std::io::Write + ?Sized),
) -> std::io::Result<BuiltMerkle> {
    let mut builder = MerkleBuilder::new(algo, lg_blocksize)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        builder.update(&buf[..n], &mut |chunk| merkle_out.write_all(chunk))?;
    }
    builder.finish(&mut |chunk| merkle_out.write_all(chunk))
}
