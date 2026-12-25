//! Userspace fs-verity digest computation.
//!
//! This module implements the fs-verity Merkle tree algorithm in userspace,
//! allowing computation of fs-verity digests without kernel support.

use core::mem::size_of;
use std::fs::File;
use std::io::{self, BufRead, BufReader, ErrorKind, Read};
use std::os::fd::AsFd;

use crate::digest::{Digest, FixedOutputReset};

use super::{FsVerityDigest, Sha256HashValue};

const STREAM_BUF_CAPACITY: usize = 64 * 1024;
const ZERO_BLOCK: [u8; 4096] = [0u8; 4096];

#[derive(Debug)]
struct FsVerityLayer<H: FsVerityDigest, const LG_BLKSZ: u8 = 12> {
    context: H::Digest,
    remaining: usize,
}

impl<H: FsVerityDigest, const LG_BLKSZ: u8> FsVerityLayer<H, LG_BLKSZ> {
    fn new() -> Self {
        Self {
            context: H::Digest::new(),
            remaining: 1 << LG_BLKSZ,
        }
    }

    fn add_data(&mut self, data: &[u8]) {
        self.context.update(data);
        self.remaining -= data.len();
    }

    fn complete(&mut self) -> H {
        let mut rem = self.remaining;
        while rem > 0 {
            let chunk = rem.min(ZERO_BLOCK.len());
            self.context.update(&ZERO_BLOCK[..chunk]);
            rem -= chunk;
        }
        self.remaining = 1 << LG_BLKSZ;
        self.context.finalize_reset().into()
    }
}

/// Incremental fs-verity digest computation.
///
/// This hasher allows computing fs-verity digests incrementally by feeding
/// data in chunks. The data must be provided in block-aligned chunks (4KB by default)
/// except for the final chunk which may be smaller. Prefer [`std::io::Write`].
#[derive(Debug)]
pub struct FsVerityHasher<H: FsVerityDigest, const LG_BLKSZ: u8 = 12> {
    layers: Vec<FsVerityLayer<H, LG_BLKSZ>>,
    value: Option<H>,
    n_bytes: u64,
    partial: Vec<u8>,
    wrote_final_block: bool,
}

impl<H: FsVerityDigest, const LG_BLKSZ: u8> FsVerityHasher<H, LG_BLKSZ> {
    /// The block size in bytes used for fs-verity Merkle tree computation.
    pub const BLOCK_SIZE: usize = 1 << LG_BLKSZ;

    /// Hash a complete buffer and return the fs-verity digest.
    pub fn hash(buffer: &[u8]) -> H {
        use std::io::Write;

        let mut hasher = Self::new();
        hasher.write_all(buffer).expect("infallible write");
        hasher.digest()
    }

    /// Create a new incremental fs-verity hasher.
    pub fn new() -> Self {
        Self {
            layers: vec![],
            value: None,
            n_bytes: 0,
            partial: Vec::new(),
            wrote_final_block: false,
        }
    }

    fn add_block_from_partial(&mut self) {
        Self::add_block_inner(
            &mut self.layers,
            &mut self.value,
            &mut self.n_bytes,
            &mut self.wrote_final_block,
            &self.partial,
        );
        self.partial.clear();
    }

    fn add_block_inner(
        layers: &mut Vec<FsVerityLayer<H, LG_BLKSZ>>,
        value_slot: &mut Option<H>,
        n_bytes: &mut u64,
        wrote_final_block: &mut bool,
        data: &[u8],
    ) {
        assert!(!*wrote_final_block, "cannot add data after a partial block");
        if data.len() < Self::BLOCK_SIZE {
            *wrote_final_block = true;
        }

        if let Some(value) = value_slot.take() {
            let mut new_layer = FsVerityLayer::new();
            new_layer.add_data(value.as_bytes());
            layers.push(new_layer);
        }

        let mut context = FsVerityLayer::<H, LG_BLKSZ>::new();
        context.add_data(data);
        let mut value = context.complete();
        *n_bytes += data.len() as u64;

        for layer in layers.iter_mut() {
            layer.add_data(value.as_bytes());
            if layer.remaining != 0 {
                return;
            }
            value = layer.complete();
        }

        *value_slot = Some(value);
    }

    /// Add a complete block of data to the hasher.
    ///
    /// The data must be exactly `BLOCK_SIZE` bytes, except for the
    /// final block which may be smaller. Prefer the [`std::io::Write`]
    /// impl which handles buffering automatically.
    pub fn add_block(&mut self, data: &[u8]) {
        Self::add_block_inner(
            &mut self.layers,
            &mut self.value,
            &mut self.n_bytes,
            &mut self.wrote_final_block,
            data,
        );
    }

    fn root_hash(&mut self) -> H {
        if let Some(value) = &self.value {
            value.clone()
        } else {
            let mut value = H::EMPTY;

            for layer in self.layers.iter_mut() {
                if value != H::EMPTY {
                    layer.add_data(value.as_bytes());
                }
                if layer.remaining != (1 << LG_BLKSZ) {
                    value = layer.complete();
                } else {
                    value = H::EMPTY;
                }
            }

            self.value = Some(value.clone());

            value
        }
    }

    /// Finalize and return the fs-verity digest.
    ///
    /// Flushes any buffered partial block and computes the final digest.
    pub fn digest(&mut self) -> H {
        if !self.partial.is_empty() {
            self.add_block_from_partial();
        }

        let mut context = H::Digest::new();
        context.update(1u8.to_le_bytes()); // version
        context.update(H::ALGORITHM.kernel_id().to_le_bytes()); // hash_algorithm
        context.update(LG_BLKSZ.to_le_bytes()); // log_blocksize
        context.update(0u8.to_le_bytes()); // salt_size
        context.update([0; 4]); // reserved
        context.update(self.n_bytes.to_le_bytes());
        context.update(self.root_hash().as_bytes());
        context.update(&ZERO_BLOCK[..64 - size_of::<H>()]);
        context.update([0; 32]); // salt
        context.update([0; 144]); // reserved
        context.finalize().into()
    }
}

impl<H: FsVerityDigest, const LG_BLKSZ: u8> io::Write for FsVerityHasher<H, LG_BLKSZ> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let len = data.len();
        let mut remaining = data;
        if !self.partial.is_empty() {
            let space = Self::BLOCK_SIZE - self.partial.len();
            let n = remaining.len().min(space);
            self.partial.extend_from_slice(&remaining[..n]);
            remaining = &remaining[n..];
            if self.partial.len() == Self::BLOCK_SIZE {
                self.add_block_from_partial();
            }
        }
        while remaining.len() >= Self::BLOCK_SIZE {
            self.add_block(&remaining[..Self::BLOCK_SIZE]);
            remaining = &remaining[Self::BLOCK_SIZE..];
        }
        if !remaining.is_empty() {
            if self.partial.capacity() < Self::BLOCK_SIZE {
                self.partial.reserve(Self::BLOCK_SIZE - self.partial.len());
            }
            self.partial.extend_from_slice(remaining);
        }
        Ok(len)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<H: FsVerityDigest, const LG_BLKSZ: u8> Default for FsVerityHasher<H, LG_BLKSZ> {
    fn default() -> Self {
        Self::new()
    }
}

/// Compute the fs-verity digest for a byte slice in userspace.
pub fn compute_verity<H: FsVerityDigest>(data: &[u8]) -> H {
    FsVerityHasher::<H, 12>::hash(data)
}

/// Compute the raw 32-byte `fsverity-sha256-12` digest of `data` in userspace.
pub fn compute_verity_sha256(data: &[u8]) -> [u8; 32] {
    compute_verity::<Sha256HashValue>(data).into()
}

/// Stream from `reader` block-by-block and return `(digest, bytes_read)`.
pub fn compute_verity_from_reader<H: FsVerityDigest>(
    reader: impl Read,
) -> io::Result<(H, u64)> {
    let mut buf_reader = BufReader::with_capacity(STREAM_BUF_CAPACITY, reader);
    let mut hasher = FsVerityHasher::<H>::new();
    let mut total = 0u64;
    loop {
        let buf = buf_reader.fill_buf()?;
        if buf.is_empty() {
            break;
        }
        let chunk_len = buf.len().min(FsVerityHasher::<H>::BLOCK_SIZE);
        hasher.add_block(&buf[..chunk_len]);
        total += chunk_len as u64;
        buf_reader.consume(chunk_len);
    }
    Ok((hasher.digest(), total))
}

/// Stream from `fd` block-by-block in userspace, optionally validating `expected_size`.
pub fn compute_verity_from_fd<H: FsVerityDigest>(
    fd: impl AsFd,
    expected_size: Option<u64>,
) -> io::Result<H> {
    let owned = fd.as_fd().try_clone_to_owned()?;
    let (digest, total) = compute_verity_from_reader::<H>(File::from(owned))?;
    if let Some(expected) = expected_size {
        if total != expected {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!("object size mismatch: expected {expected}, read {total}"),
            ));
        }
    }
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;
    use crate::{
        digest_to_object_pathname, parse_object_pathname, FsVerityHashValue, Sha256HashValue,
        Sha512HashValue,
    };

    #[test]
    fn test_digest() {
        assert_eq!(
            FsVerityHasher::<Sha256HashValue, 12>::hash(b"hello world").to_hex(),
            "1e2eaa4202d750a41174ee454970b92c1bc2f925b1e35076d8c7d5f56362ba64"
        );

        assert_eq!(
            FsVerityHasher::<Sha512HashValue, 12>::hash(b"hello world").to_hex(),
            "18430270729d162d4e469daca123ae61893db4b0583d8f7081e3bf4f92b88ba514e7982f10733fb6aa895195c5ae8fd2eb2c47a8be05513ce5a0c51a6f570409"
        );
    }

    #[test]
    fn test_parse_object_pathname_with_merkle() {
        let digest = compute_verity_sha256(b"hello world");
        let rel = digest_to_object_pathname(&digest);
        assert_eq!(parse_object_pathname(rel.as_bytes()), Some(digest));
    }

    #[test]
    fn test_compute_verity_from_reader_and_fd() {
        let mut f = tempfile::tempfile().unwrap();
        let data: Vec<u8> = (0..10_000).map(|i| (i & 0xff) as u8).collect();
        f.write_all(&data).unwrap();
        use std::io::Seek;
        f.rewind().unwrap();

        let d1 = compute_verity_from_fd::<Sha256HashValue>(&f, Some(data.len() as u64)).unwrap();
        assert_eq!(d1, compute_verity::<Sha256HashValue>(&data));

        f.rewind().unwrap();
        let err = compute_verity_from_fd::<Sha256HashValue>(&f, Some(42)).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
    }

    #[test]
    fn test_write_unaligned_and_aligned_chunks_match_hash() {
        let data: Vec<u8> = (0..30_000).map(|i| ((i * 31 + 7) & 0xff) as u8).collect();
        let expected = FsVerityHasher::<Sha256HashValue, 12>::hash(&data);

        for chunk_size in [777usize, 4096, 8192] {
            let mut hasher = FsVerityHasher::<Sha256HashValue, 12>::new();
            for chunk in data.chunks(chunk_size) {
                hasher.write_all(chunk).unwrap();
            }
            assert_eq!(hasher.digest(), expected, "chunk_size={chunk_size}");
        }

        let mut hasher = FsVerityHasher::<Sha256HashValue, 12>::new();
        hasher.write_all(&data[..1]).unwrap();
        hasher.write_all(&data[1..10_001]).unwrap();
        hasher.write_all(&data[10_001..]).unwrap();
        assert_eq!(hasher.digest(), expected, "1 + 10000 + rest");
    }
}
