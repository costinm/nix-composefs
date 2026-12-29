//! Deterministic flat indexed `.sverity` pack format storing trimmed-tail Merkle trees
//! for an EROFS image and all its external regular files (`> block_size`).
//!
//! Binary layout (little-endian, zero-copy via `zerocopy`):
//! ```text
//! [0..64]                            PackHeader (64 B)
//! [64..toc_offset]                   Concatenated Merkle blobs in ascending digest order
//! [toc_offset..toc_offset + 1024]    256 × u32 LE first-byte prefix fanout table
//! [toc_offset + 1024..]              entry_count × PackTocEntry (56 B each, sorted by digest)
//! ```
//!
//! The pack is untrusted metadata: every entry is anchored to a trusted `expected_digest`
//! (the signed EROFS digest or the EROFS inode's `trusted.overlay.metacopy` digest).

#[cfg(feature = "std")]
use alloc::vec::Vec;
use core::mem::size_of;

use zerocopy::{
    little_endian::{U32, U64},
    FromBytes, Immutable, IntoBytes, KnownLayout,
};

use crate::alg::{Digest32, DigestBytes, HashAlgorithm};
use crate::geometry::MerkleGeometry;
use crate::pool::BufferPool;
use crate::source::{AsyncByteSource, SubSliceSource, VerifyError};

/// Magic header identifying a `soft-verity` pack file (`"CFSSVER1"`).
pub const PACK_MAGIC: [u8; 8] = *b"CFSSVER1";

/// Current pack format version.
pub const PACK_VERSION: u32 = 1;

/// Exact byte length of [`PackHeader`].
pub const PACK_HEADER_SIZE: usize = 64;

/// Number of entries in the first-byte prefix fanout table.
pub const FANOUT_ENTRIES: usize = 256;

/// Exact byte length of the fanout table (`256 * 4`).
pub const FANOUT_BYTES: usize = FANOUT_ENTRIES * size_of::<u32>();

/// Exact byte length of [`PackTocEntry`].
pub const PACK_TOC_ENTRY_SIZE: usize = 56;

/// 64-byte header at offset 0 of a `.sverity` pack file.
#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct PackHeader {
    /// Magic bytes (`PACK_MAGIC`).
    pub magic: [u8; 8],
    /// Format version (`PACK_VERSION`).
    pub version: U32,
    /// Reserved flags (must be 0).
    pub flags: U32,
    /// Linux kernel hash algorithm ID (1 = SHA-256).
    pub hash_algo: u8,
    /// Log2 Merkle block size (e.g. 12 = 4096 bytes).
    pub lg_blocksize: u8,
    /// Reserved padding (must be 0).
    pub reserved: [u8; 2],
    /// Number of entries in the sorted TOC.
    pub entry_count: U32,
    /// Trusted `fsverity-sha256-12` digest of the EROFS image this pack covers.
    pub erofs_digest: Digest32,
    /// Byte offset of the 256-entry `u32` fanout table (immediately followed by the TOC).
    pub toc_offset: U64,
}

const _: () = assert!(size_of::<PackHeader>() == PACK_HEADER_SIZE);

/// 56-byte sorted TOC entry mapping a 32-byte digest to its Merkle blob span.
#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct PackTocEntry {
    /// 32-byte `fsverity-sha256-*` digest.
    pub digest: Digest32,
    /// Original file length in bytes.
    pub data_size: U64,
    /// Byte offset of the trimmed-tail Merkle blob within the pack file.
    pub tree_offset: U64,
    /// Exact byte length of the trimmed-tail Merkle blob.
    pub tree_len: U64,
}

const _: () = assert!(size_of::<PackTocEntry>() == PACK_TOC_ENTRY_SIZE);

/// Metadata extracted from one pack TOC entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackEntryInfo {
    /// Original data length in bytes.
    pub data_size: u64,
    /// Byte offset of the Merkle blob inside the pack file.
    pub tree_offset: u64,
    /// Exact byte length of the Merkle blob.
    pub tree_len: u64,
}

/// Zero-copy lookup result from [`PackView`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackEntryRef<'a> {
    /// Original data length in bytes.
    pub data_size: u64,
    /// Borrowed slice of trimmed-tail Merkle tree bytes.
    pub tree: &'a [u8],
}

fn validate_header_and_fanout(
    header: &PackHeader,
    fanout: &[U32; FANOUT_ENTRIES],
    total_len: u64,
    expected_erofs_digest: Option<&Digest32>,
) -> Result<(HashAlgorithm, u8, u32, u64, u64), VerifyError> {
    if header.magic != PACK_MAGIC {
        return Err(VerifyError::PackFormat("bad magic"));
    }
    if header.version.get() != PACK_VERSION {
        return Err(VerifyError::PackFormat("unsupported version"));
    }
    if header.flags.get() != 0 || header.reserved != [0; 2] {
        return Err(VerifyError::PackFormat("non-zero reserved header fields"));
    }
    let algo = HashAlgorithm::from_kernel_id(header.hash_algo)
        .ok_or(VerifyError::PackFormat("unsupported hash algorithm"))?;
    if algo != HashAlgorithm::Sha256 {
        return Err(VerifyError::PackFormat("pack v1 supports SHA-256 only"));
    }
    let lg_blocksize = header.lg_blocksize;
    let _ = MerkleGeometry::new(0, algo, lg_blocksize)?;
    if let Some(expected) = expected_erofs_digest {
        if &header.erofs_digest != expected {
            return Err(VerifyError::DigestMismatch {
                expected: DigestBytes::Sha256(*expected),
                actual: DigestBytes::Sha256(header.erofs_digest),
            });
        }
    }
    let entry_count = header.entry_count.get();
    let toc_offset = header.toc_offset.get();
    if toc_offset < PACK_HEADER_SIZE as u64 {
        return Err(VerifyError::PackFormat("toc_offset overlaps header"));
    }
    let toc_entries_off = toc_offset
        .checked_add(FANOUT_BYTES as u64)
        .ok_or(VerifyError::PackFormat("toc_offset overflow"))?;
    let toc_bytes = (entry_count as u64)
        .checked_mul(PACK_TOC_ENTRY_SIZE as u64)
        .ok_or(VerifyError::PackFormat("toc size overflow"))?;
    let expected_end = toc_entries_off
        .checked_add(toc_bytes)
        .ok_or(VerifyError::PackFormat("pack end overflow"))?;
    if expected_end > total_len {
        return Err(VerifyError::PackFormat("pack truncated before TOC end"));
    }
    let mut prev = 0u32;
    for slot in fanout {
        let cur = slot.get();
        if cur < prev || cur > entry_count {
            return Err(VerifyError::PackFormat("non-monotonic fanout table"));
        }
        prev = cur;
    }
    if prev != entry_count {
        return Err(VerifyError::PackFormat("fanout[255] != entry_count"));
    }
    Ok((algo, lg_blocksize, entry_count, toc_offset, toc_entries_off))
}

fn fanout_range(fanout: &[U32; FANOUT_ENTRIES], first_byte: u8) -> (usize, usize) {
    let start = if first_byte == 0 {
        0
    } else {
        fanout[(first_byte - 1) as usize].get() as usize
    };
    let end = fanout[first_byte as usize].get() as usize;
    (start, end)
}

fn validate_toc_entry(
    entry: &PackTocEntry,
    algo: HashAlgorithm,
    lg_blocksize: u8,
    toc_offset: u64,
) -> Result<PackEntryInfo, VerifyError> {
    let data_size = entry.data_size.get();
    let tree_offset = entry.tree_offset.get();
    let tree_len = entry.tree_len.get();
    let geom = MerkleGeometry::new(data_size, algo, lg_blocksize)?;
    if tree_len != geom.total_bytes() {
        return Err(VerifyError::PackFormat("TOC tree_len disagrees with data_size"));
    }
    let end = tree_offset
        .checked_add(tree_len)
        .ok_or(VerifyError::PackFormat("TOC tree offset overflow"))?;
    if tree_offset < PACK_HEADER_SIZE as u64 || end > toc_offset {
        return Err(VerifyError::PackFormat("TOC tree span outside data region"));
    }
    Ok(PackEntryInfo {
        data_size,
        tree_offset,
        tree_len,
    })
}

/// Zero-copy view over a complete `.sverity` pack slice (e.g. from `mmap`).
#[derive(Debug, Clone, Copy)]
pub struct PackView<'a> {
    bytes: &'a [u8],
    header: &'a PackHeader,
    algo: HashAlgorithm,
    lg_blocksize: u8,
    toc_offset: u64,
    fanout: &'a [U32; FANOUT_ENTRIES],
    toc: &'a [PackTocEntry],
}

impl<'a> PackView<'a> {
    /// Parse and validate header, fanout bounds, and TOC slice bounds.
    pub fn parse(
        bytes: &'a [u8],
        expected_erofs_digest: Option<&Digest32>,
    ) -> Result<Self, VerifyError> {
        let header = PackHeader::ref_from_bytes(
            bytes
                .get(..PACK_HEADER_SIZE)
                .ok_or(VerifyError::PackFormat("pack shorter than header"))?,
        )
        .map_err(|_| VerifyError::PackFormat("header alignment/size error"))?;

        let toc_off_usize = usize::try_from(header.toc_offset.get())
            .map_err(|_| VerifyError::PackFormat("toc_offset overflows usize"))?;
        let fanout_slice = bytes
            .get(toc_off_usize..toc_off_usize.saturating_add(FANOUT_BYTES))
            .ok_or(VerifyError::PackFormat("fanout table out of bounds"))?;
        let fanout = <[U32; FANOUT_ENTRIES]>::ref_from_bytes(fanout_slice)
            .map_err(|_| VerifyError::PackFormat("fanout table alignment/size error"))?;

        let (algo, lg_blocksize, entry_count, toc_offset, toc_entries_off) =
            validate_header_and_fanout(header, fanout, bytes.len() as u64, expected_erofs_digest)?;

        let toc_start = usize::try_from(toc_entries_off)
            .map_err(|_| VerifyError::PackFormat("toc offset overflows usize"))?;
        let toc_len = (entry_count as usize)
            .checked_mul(PACK_TOC_ENTRY_SIZE)
            .ok_or(VerifyError::PackFormat("toc length overflow"))?;
        let toc_bytes = bytes
            .get(toc_start..toc_start + toc_len)
            .ok_or(VerifyError::PackFormat("TOC entries out of bounds"))?;
        let toc = <[PackTocEntry]>::ref_from_bytes(toc_bytes)
            .map_err(|_| VerifyError::PackFormat("TOC alignment/size error"))?;

        Ok(Self {
            bytes,
            header,
            algo,
            lg_blocksize,
            toc_offset,
            fanout,
            toc,
        })
    }

    /// Pack header.
    #[inline]
    pub fn header(&self) -> &PackHeader {
        self.header
    }

    /// Hash algorithm recorded in header.
    #[inline]
    pub fn algorithm(&self) -> HashAlgorithm {
        self.algo
    }

    /// Log2 block size recorded in header.
    #[inline]
    pub fn lg_blocksize(&self) -> u8 {
        self.lg_blocksize
    }

    /// Number of entries in the pack TOC.
    #[inline]
    pub fn entry_count(&self) -> usize {
        self.toc.len()
    }

    /// Look up a 32-byte digest in O(1) fanout + binary search.
    pub fn lookup(&self, digest: &Digest32) -> Result<Option<PackEntryRef<'a>>, VerifyError> {
        let (start, end) = fanout_range(self.fanout, digest[0]);
        let bucket = self
            .toc
            .get(start..end)
            .ok_or(VerifyError::PackFormat("fanout range out of bounds"))?;
        let Ok(rel_idx) = bucket.binary_search_by(|e| e.digest.cmp(digest)) else {
            return Ok(None);
        };
        let entry = &bucket[rel_idx];
        let info = validate_toc_entry(entry, self.algo, self.lg_blocksize, self.toc_offset)?;
        let off = usize::try_from(info.tree_offset)
            .map_err(|_| VerifyError::PackFormat("tree_offset overflows usize"))?;
        let len = usize::try_from(info.tree_len)
            .map_err(|_| VerifyError::PackFormat("tree_len overflows usize"))?;
        let tree = self
            .bytes
            .get(off..off + len)
            .ok_or(VerifyError::PackFormat("tree slice out of bounds"))?;
        Ok(Some(PackEntryRef {
            data_size: info.data_size,
            tree,
        }))
    }
}

/// Async random-access `.sverity` pack reader (reads only header + 1 KiB fanout on open,
/// and only the matching first-byte bucket during lookup). Works over `pread`, `mmap`, or 9P.
#[derive(Debug)]
pub struct AsyncPackReader<S, P> {
    source: S,
    pool: P,
    header: PackHeader,
    algo: HashAlgorithm,
    lg_blocksize: u8,
    toc_offset: u64,
    toc_entries_off: u64,
    fanout: [u32; FANOUT_ENTRIES],
}

impl<S, P> AsyncPackReader<S, P>
where
    S: AsyncByteSource<P> + Clone,
    P: BufferPool,
{
    /// Open and validate the header + fanout table from `source`.
    pub async fn open(
        source: S,
        pool: P,
        expected_erofs_digest: Option<&Digest32>,
    ) -> Result<Self, VerifyError> {
        let total_len = source.len();
        if total_len < PACK_HEADER_SIZE as u64 {
            return Err(VerifyError::PackFormat("pack shorter than header"));
        }
        let hdr_buf = source.read_at(0, PACK_HEADER_SIZE, &pool).await?;
        let header = PackHeader::read_from_bytes(hdr_buf.as_ref())
            .map_err(|_| VerifyError::PackFormat("header decode error"))?;

        let toc_offset = header.toc_offset.get();
        if toc_offset
            .checked_add(FANOUT_BYTES as u64)
            .is_none_or(|end| end > total_len)
        {
            return Err(VerifyError::PackFormat("fanout table out of bounds"));
        }
        let fanout_buf = source.read_at(toc_offset, FANOUT_BYTES, &pool).await?;
        let fanout_le = <[U32; FANOUT_ENTRIES]>::read_from_bytes(fanout_buf.as_ref())
            .map_err(|_| VerifyError::PackFormat("fanout decode error"))?;
        let (algo, lg_blocksize, _count, toc_offset, toc_entries_off) =
            validate_header_and_fanout(&header, &fanout_le, total_len, expected_erofs_digest)?;
        let mut fanout = [0u32; FANOUT_ENTRIES];
        for (dst, src) in fanout.iter_mut().zip(fanout_le.iter()) {
            *dst = src.get();
        }
        Ok(Self {
            source,
            pool,
            header,
            algo,
            lg_blocksize,
            toc_offset,
            toc_entries_off,
            fanout,
        })
    }

    /// Pack header.
    #[inline]
    pub fn header(&self) -> &PackHeader {
        &self.header
    }

    /// Hash algorithm recorded in header.
    #[inline]
    pub fn algorithm(&self) -> HashAlgorithm {
        self.algo
    }

    /// Log2 block size recorded in header.
    #[inline]
    pub fn lg_blocksize(&self) -> u8 {
        self.lg_blocksize
    }

    /// Look up `digest` and return its entry metadata plus a [`SubSliceSource`] over its tree.
    pub async fn lookup(
        &self,
        digest: &Digest32,
    ) -> Result<Option<(PackEntryInfo, SubSliceSource<S>)>, VerifyError> {
        let start = if digest[0] == 0 {
            0
        } else {
            self.fanout[(digest[0] - 1) as usize] as usize
        };
        let end = self.fanout[digest[0] as usize] as usize;
        if start == end {
            return Ok(None);
        }
        let read_off = self.toc_entries_off + (start as u64) * (PACK_TOC_ENTRY_SIZE as u64);
        let read_len = (end - start) * PACK_TOC_ENTRY_SIZE;
        let buf = self.source.read_at(read_off, read_len, &self.pool).await?;
        let entries = <[PackTocEntry]>::ref_from_bytes(buf.as_ref())
            .map_err(|_| VerifyError::PackFormat("TOC bucket decode error"))?;
        let Ok(rel_idx) = entries.binary_search_by(|e| e.digest.cmp(digest)) else {
            return Ok(None);
        };
        let info =
            validate_toc_entry(&entries[rel_idx], self.algo, self.lg_blocksize, self.toc_offset)?;
        let sub = SubSliceSource::new(self.source.clone(), info.tree_offset, info.tree_len)?;
        Ok(Some((info, sub)))
    }
}

/// Input item for [`build_pack_sorted`].
#[cfg(feature = "std")]
pub struct PackInput<'a> {
    /// Expected `fsverity-sha256-*` digest.
    pub digest: Digest32,
    /// Expected data length in bytes.
    pub expected_size: u64,
    /// Reader producing the raw data bytes for this entry.
    pub reader: &'a mut (dyn std::io::Read + Send),
}

#[cfg(feature = "std")]
impl core::fmt::Debug for PackInput<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PackInput")
            .field("digest", &DigestBytes::Sha256(self.digest))
            .field("expected_size", &self.expected_size)
            .finish_non_exhaustive()
    }
}

/// Streaming writer producing a deterministic `.sverity` pack file.
#[cfg(feature = "std")]
pub struct PackWriter<W> {
    out: W,
    erofs_digest: Digest32,
    algo: HashAlgorithm,
    lg_blocksize: u8,
    cursor: u64,
    last_digest: Option<Digest32>,
    entries: Vec<PackTocEntry>,
}

#[cfg(feature = "std")]
impl<W: std::fmt::Debug> core::fmt::Debug for PackWriter<W> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PackWriter")
            .field("erofs_digest", &DigestBytes::Sha256(self.erofs_digest))
            .field("algo", &self.algo)
            .field("lg_blocksize", &self.lg_blocksize)
            .field("entries", &self.entries.len())
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "std")]
impl<W: std::io::Write + std::io::Seek> PackWriter<W> {
    /// Initialize a new pack writer, reserving space for the 64-byte header at offset 0.
    pub fn new(
        mut out: W,
        erofs_digest: Digest32,
        lg_blocksize: u8,
    ) -> std::io::Result<Self> {
        let _ = MerkleGeometry::new(0, HashAlgorithm::Sha256, lg_blocksize)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        out.write_all(&[0u8; PACK_HEADER_SIZE])?;
        Ok(Self {
            out,
            erofs_digest,
            algo: HashAlgorithm::Sha256,
            lg_blocksize,
            cursor: PACK_HEADER_SIZE as u64,
            last_digest: None,
            entries: Vec::new(),
        })
    }

    /// Hash `reader`, verify its size and digest against `expected_digest`, and append its
    /// trimmed-tail Merkle tree if `data_size > block_size`.
    ///
    /// Entries must be added in strictly ascending `expected_digest` order for determinism.
    pub fn add_entry(
        &mut self,
        expected_digest: Digest32,
        expected_size: Option<u64>,
        reader: &mut (impl std::io::Read + ?Sized),
    ) -> std::io::Result<u64> {
        if let Some(prev) = self.last_digest {
            if expected_digest <= prev {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "pack entries must be added in strictly ascending digest order",
                ));
            }
        }
        let tree_offset = self.cursor;
        let built =
            crate::builder::build_from_reader(self.algo, self.lg_blocksize, reader, &mut self.out)?;
        if let Some(exp_size) = expected_size {
            if built.data_size != exp_size {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    VerifyError::SizeMismatch {
                        expected: exp_size,
                        actual: built.data_size,
                    },
                ));
            }
        }
        let expected_d = DigestBytes::Sha256(expected_digest);
        if built.digest != expected_d {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                VerifyError::DigestMismatch {
                    expected: expected_d,
                    actual: built.digest,
                },
            ));
        }
        self.last_digest = Some(expected_digest);
        if built.tree_len > 0 {
            self.cursor += built.tree_len;
            self.entries.push(PackTocEntry {
                digest: expected_digest,
                data_size: U64::new(built.data_size),
                tree_offset: U64::new(tree_offset),
                tree_len: U64::new(built.tree_len),
            });
        }
        Ok(built.tree_len)
    }

    /// Write the fanout table + sorted TOC, seek back to offset 0 to write [`PackHeader`],
    /// and flush the writer. Returns `(entry_count, total_pack_bytes)`.
    pub fn finish(mut self) -> std::io::Result<(usize, u64)> {
        let toc_offset = self.cursor;
        let mut fanout = [U32::new(0); FANOUT_ENTRIES];
        let mut running = 0u32;
        let mut idx = 0usize;
        for bucket in 0..FANOUT_ENTRIES {
            while idx < self.entries.len() && (self.entries[idx].digest[0] as usize) <= bucket {
                running += 1;
                idx += 1;
            }
            fanout[bucket] = U32::new(running);
        }
        self.out.write_all(fanout.as_bytes())?;
        self.out.write_all(self.entries.as_bytes())?;
        let total_bytes =
            toc_offset + FANOUT_BYTES as u64 + (self.entries.len() * PACK_TOC_ENTRY_SIZE) as u64;

        let entry_count = u32::try_from(self.entries.len()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "too many pack entries")
        })?;
        let header = PackHeader {
            magic: PACK_MAGIC,
            version: U32::new(PACK_VERSION),
            flags: U32::new(0),
            hash_algo: self.algo.kernel_id(),
            lg_blocksize: self.lg_blocksize,
            reserved: [0; 2],
            entry_count: U32::new(entry_count),
            erofs_digest: self.erofs_digest,
            toc_offset: U64::new(toc_offset),
        };
        self.out.seek(std::io::SeekFrom::Start(0))?;
        self.out.write_all(header.as_bytes())?;
        self.out.flush()?;
        Ok((self.entries.len(), total_bytes))
    }
}

/// Sort `inputs` by ascending digest (deduplicating identical digests) and write a
/// deterministic `.sverity` pack file to `out`.
#[cfg(feature = "std")]
pub fn build_pack_sorted<W: std::io::Write + std::io::Seek>(
    out: W,
    erofs_digest: Digest32,
    lg_blocksize: u8,
    mut inputs: Vec<PackInput<'_>>,
) -> std::io::Result<(usize, u64)> {
    inputs.sort_by_key(|item| item.digest);
    let mut writer = PackWriter::new(out, erofs_digest, lg_blocksize)?;
    let mut prev: Option<Digest32> = None;
    for item in inputs {
        if prev == Some(item.digest) {
            continue;
        }
        writer.add_entry(item.digest, Some(item.expected_size), item.reader)?;
        prev = Some(item.digest);
    }
    writer.finish()
}
