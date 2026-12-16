//! EROFS image generation from filesystem trees.
//!
//! The public entry points are:
//!
//! - [`mkfs_erofs_with_options`] — generate an EROFS image with explicit [`ErofsOptions`]
//! - [`mkfs_erofs`] — generate a default composefs EROFS image (with header and CAS redirects)
//! - [`mkfs_erofs_with_redirect`] — generate a composefs EROFS image with CAS or native redirects
//!
//! All require a [`ValidatedFileSystem`], which is the type-safe gate: constructing
//! one runs [`fsck`](crate::tree::FileSystem::fsck) and checks EROFS-specific invariants
//! (e.g. whiteout inodes must not be hardlinked). A validated filesystem cannot panic the
//! writer.
//!
//! ## Two-pass layout + emit design
//!
//! `write_erofs` is called twice on the same inode list. The first pass uses a `FirstPass`
//! output that counts bytes and records the byte offset of every inode, block, and data
//! region without writing anything. The second pass uses a `SecondPass` output that
//! serializes bytes into a buffer. EROFS node IDs (nids) and cross-region offsets can only
//! be computed after the first pass, so all inode and block references are resolved
//! between the two passes.

use std::{
    collections::{BTreeMap, HashMap},
    mem::size_of,
    num::NonZeroUsize,
    os::unix::ffi::OsStrExt,
};

use anyhow::ensure;
use xxhash_rust::xxh32::xxh32;
use zerocopy::{Immutable, IntoBytes};

use crate::{
    erofs::{
        composefs::OverlayMetacopy,
        format::{self},
        reader::round_up,
    },
    fsverity::FsVerityHashValue,
    generic_tree::LeafId,
    tree,
};

/// Controls the `trusted.overlay.redirect` path emitted for external regular files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RedirectMode {
    /// Default composefs CAS layout: `/xx/<62-hex>`.
    #[default]
    Cas,
    /// Native tree-relative path: `/<canonical-dfs-path>` (e.g. `/bin/app`).
    /// Identical-content files share the canonical (first DFS-sorted) path for that digest.
    Native,
}

/// Options controlling EROFS image generation in [`mkfs_erofs_with_options`].
///
/// [`Default::default`] produces a standard Linux kernel EROFS image without a
/// composefs header or overlayfs xattr rewriting, with CRC32C superblock checksum
/// and compact inodes enabled. Use [`ErofsOptions::composefs`] to build an overlayfs
/// composefs metadata image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErofsOptions {
    /// Superblock filesystem UUID (16 bytes).
    pub uuid: [u8; 16],
    /// Superblock volume label (up to 16 bytes, NUL-padded).
    pub volume_name: [u8; 16],
    /// Explicit superblock `build_time` (`(seconds, nanoseconds)`).
    /// When `None`, uses the minimum `(mtime, mtime_nsec)` across all inodes.
    pub build_time: Option<(u64, u32)>,
    /// Enable `FEATURE_COMPAT_SB_CHKSUM` and write the superblock CRC32C checksum.
    pub sb_checksum: bool,
    /// Use 32-byte compact inodes when metadata fits (64-byte extended otherwise).
    pub compact_inodes: bool,
    /// Prepend the 32-byte composefs header before the superblock at byte 0..32.
    pub composefs_header: bool,
    /// Add `trusted.overlay.opaque=y` on the root directory and escape user
    /// `trusted.overlay.*` xattrs as `trusted.overlay.overlay.*`.
    pub overlay_root_opaque: bool,
    /// Controls `trusted.overlay.redirect` paths emitted for external files.
    pub redirect: RedirectMode,
}

impl Default for ErofsOptions {
    fn default() -> Self {
        Self {
            uuid: [0u8; 16],
            volume_name: [0u8; 16],
            build_time: None,
            sb_checksum: true,
            compact_inodes: true,
            composefs_header: false,
            overlay_root_opaque: false,
            redirect: RedirectMode::Cas,
        }
    }
}

impl ErofsOptions {
    /// Returns options for building an overlayfs composefs metadata image.
    ///
    /// Enables `composefs_header` and `overlay_root_opaque` along with superblock
    /// CRC32C checksums, compact inodes, and the specified [`RedirectMode`].
    pub fn composefs(redirect: RedirectMode) -> Self {
        Self {
            composefs_header: true,
            overlay_root_opaque: true,
            redirect,
            ..Self::default()
        }
    }

    /// Sets the 16-byte superblock filesystem UUID.
    pub fn with_uuid(mut self, uuid: [u8; 16]) -> Self {
        self.uuid = uuid;
        self
    }

    /// Sets the superblock volume label (at most 16 bytes, no interior NULs).
    pub fn with_volume_name(mut self, name: &str) -> anyhow::Result<Self> {
        let bytes = name.as_bytes();
        ensure!(
            bytes.len() <= 16,
            "EROFS volume name {:?} exceeds 16 bytes ({} bytes)",
            name,
            bytes.len()
        );
        ensure!(
            !bytes.contains(&0),
            "EROFS volume name {:?} must not contain NUL bytes",
            name
        );
        self.volume_name = [0u8; 16];
        self.volume_name[..bytes.len()].copy_from_slice(bytes);
        Ok(self)
    }

    /// Sets an explicit superblock `build_time` (`(seconds, nanoseconds)`).
    pub fn with_build_time(mut self, secs: u64, nsec: u32) -> Self {
        self.build_time = Some((secs, nsec));
        self
    }

    /// Enables or disables the superblock CRC32C checksum (`FEATURE_COMPAT_SB_CHKSUM`).
    pub fn with_sb_checksum(mut self, enabled: bool) -> Self {
        self.sb_checksum = enabled;
        self
    }

    /// Enables or disables 32-byte compact inodes when metadata fits.
    pub fn with_compact_inodes(mut self, enabled: bool) -> Self {
        self.compact_inodes = enabled;
        self
    }

    /// Enables or disables writing the composefs header at bytes 0..32.
    pub fn with_composefs_header(mut self, enabled: bool) -> Self {
        self.composefs_header = enabled;
        self
    }

    /// Enables or disables root `trusted.overlay.opaque=y` and `trusted.overlay.*` escaping.
    pub fn with_overlay_root_opaque(mut self, enabled: bool) -> Self {
        self.overlay_root_opaque = enabled;
        self
    }

    /// Sets the [`RedirectMode`] used for external files.
    pub fn with_redirect(mut self, redirect: RedirectMode) -> Self {
        self.redirect = redirect;
        self
    }
}

/// A composefs filesystem tree validated for EROFS serialization.
///
/// Can only be constructed via [`ValidatedFileSystem::new`], which checks
/// that the tree satisfies all EROFS invariants — for example, that no
/// whiteout inode (character device with rdev=0) has `nlink > 1`.
///
/// Passing a `ValidatedFileSystem` to [`mkfs_erofs`] or
/// [`mkfs_erofs_versioned`] therefore cannot panic.
pub struct ValidatedFileSystem<ObjectID: FsVerityHashValue>(pub(crate) tree::FileSystem<ObjectID>);

impl<ObjectID: FsVerityHashValue + std::fmt::Debug> std::fmt::Debug
    for ValidatedFileSystem<ObjectID>
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("ValidatedFileSystem").field(&self.0).finish()
    }
}

impl<ObjectID: FsVerityHashValue> ValidatedFileSystem<ObjectID> {
    /// Validate `fs` and wrap it. Returns an error if any invariant is violated.
    pub fn new(fs: tree::FileSystem<ObjectID>) -> anyhow::Result<Self> {
        validate_filesystem(&fs)?;
        Ok(Self(fs))
    }
}

impl<ObjectID: FsVerityHashValue> std::ops::Deref for ValidatedFileSystem<ObjectID> {
    type Target = tree::FileSystem<ObjectID>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

pub(crate) fn validate_filesystem<ObjectID: FsVerityHashValue>(
    fs: &tree::FileSystem<ObjectID>,
) -> anyhow::Result<()> {
    // Check structural invariants: leaf ref bounds, no orphaned leaves.
    fs.fsck()
        .map_err(|e| anyhow::anyhow!("invalid composefs filesystem: {e}"))?;

    // Check EROFS-specific constraint: whiteout inodes (chardev rdev=0) must not be hardlinked.
    let nlinks = fs.nlinks();
    for (idx, leaf) in fs.leaves.iter().enumerate() {
        if matches!(leaf.content, tree::LeafContent::CharacterDevice(0)) {
            let nlink = nlinks[idx];
            if nlink > 1 {
                anyhow::bail!("invalid composefs filesystem: whiteout inode has nlink > 1");
            }
        }
    }
    Ok(())
}

/// Size of one EROFS inode slot in bytes. All inode offsets must be a multiple of this.
const INODE_SLOT_SIZE: usize = 32;

/// EROFS xattr values are addressed in 4-byte words; all xattr offsets and counts use this unit.
const XATTR_WORD_SIZE: usize = size_of::<u32>();

/// Size of the InodeXAttrHeader in bytes, used in xattr_icount calculation.
const INODE_XATTR_HEADER_SIZE: usize = size_of::<format::InodeXAttrHeader>();

/// Returns the byte offset of `pos` within its EROFS block (i.e. `pos % BLOCK_SIZE`).
///
/// `BLOCK_SIZE` (4096) is a nonzero constant, so this operation never panics.
fn block_offset(pos: u64) -> u64 {
    pos % u64::from(format::BLOCK_SIZE)
}

/// Returns the number of bytes from `pos` to the next EROFS block boundary,
/// or `None` if `pos` is already block-aligned (no padding needed).
///
/// When `Some`, the result is always in `1..BLOCK_SIZE`.
fn bytes_to_block_boundary(pos: u64) -> Option<u64> {
    let offset = block_offset(pos);
    if offset == 0 {
        return None;
    }
    let block_size = u64::from(format::BLOCK_SIZE);
    let padding = block_size
        .checked_sub(offset)
        .expect("block_offset(pos) < BLOCK_SIZE by construction");
    debug_assert!(padding >= 1 && padding < block_size);
    Some(padding)
}

/// Deterministic fault injector for writer tests.
///
/// Each field is a probability in [0.0, 1.0]:
///   0.0 = never inject this fault
///   1.0 = always inject this fault
///
/// Construct with `WriterFaults::new(seed)` then set the rates you need.
/// Because `write_erofs` runs twice (layout pass then emit pass), decisions
/// are recorded during the first pass and replayed during the second so that
/// both passes make identical choices and produce a structurally coherent image.
#[cfg(test)]
pub(crate) struct WriterFaults {
    state: u64,
    /// Skip the symlink block-boundary padding (produces a malformed image).
    pub skip_symlink_pad_rate: f64,
    /// Decisions recorded during the first pass; replayed during the second.
    decisions: Vec<bool>,
    /// Index into `decisions` during replay.
    replay_idx: usize,
    /// True after `start_replay()` is called.
    replaying: bool,
}

#[cfg(test)]
impl WriterFaults {
    pub fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0x9e37_79b9_7f4a_7c15
            } else {
                seed
            },
            skip_symlink_pad_rate: 0.0,
            decisions: Vec::new(),
            replay_idx: 0,
            replaying: false,
        }
    }

    fn next_f64(&mut self) -> f64 {
        self.state ^= self.state << 13;
        self.state ^= self.state >> 7;
        self.state ^= self.state << 17;
        (self.state >> 11) as f64 / ((1u64 << 53) as f64)
    }

    /// Call between first and second pass to switch to replay mode.
    pub(crate) fn start_replay(&mut self) {
        self.replaying = true;
        self.replay_idx = 0;
    }

    fn should_skip_symlink_pad(&mut self) -> bool {
        if self.replaying {
            let decision = self.decisions[self.replay_idx];
            self.replay_idx += 1;
            decision
        } else {
            let decision = self.next_f64() < self.skip_symlink_pad_rate;
            self.decisions.push(decision);
            decision
        }
    }
}

/// Bundles the parameters that are constant across a single `write_erofs` call.
struct WriteContext {
    build_time: (u64, u32),
    uuid: [u8; 16],
    volume_name: [u8; 16],
    sb_checksum: bool,
    compact_inodes: bool,
    composefs_header: bool,
    header_flags: u32,
    has_shared_xattrs: bool,
    has_chunked_files: bool,
    #[cfg(test)]
    faults: Option<WriterFaults>,
}

trait Output {
    // --- Recording (first pass only, no-ops in second pass) ---
    fn note_header_emitted(&mut self);
    fn note_superblock_emitted(&mut self);
    fn note_inode(&mut self);
    fn note_inodes_end(&mut self);
    fn note_xattr(&mut self);
    fn note_block(&mut self);
    fn note_end(&mut self);

    // --- Retrieval (None in first pass when offsets not yet known, Some in second pass) ---
    fn get_inode_offset(&self, idx: usize) -> Option<NonZeroUsize>;
    fn get_inodes_end(&self) -> Option<NonZeroUsize>;
    fn get_xattr_offset(&self, idx: usize) -> Option<NonZeroUsize>;
    fn get_block_offset(&self, idx: usize) -> Option<NonZeroUsize>;
    fn get_end(&self) -> Option<NonZeroUsize>;

    // --- I/O ---
    fn write(&mut self, data: &[u8]);
    fn pad(&mut self, alignment: usize);
    fn len(&self) -> usize;

    /// Write `n` zero bytes. Default implementation avoids heap allocation.
    fn write_zeros(&mut self, n: usize) {
        const BUF: [u8; 1024] = [0u8; 1024];
        let mut remaining = n;
        while remaining > 0 {
            let chunk = remaining.min(BUF.len());
            self.write(&BUF[..chunk]);
            remaining -= chunk;
        }
    }

    // --- Typed write methods: note + write bundled, removing duplication ---

    /// Write the composefs header (or zeroes for plain kernel EROFS) and pad to EROFS_SUPER_OFFSET.
    fn write_preamble(&mut self, header: Option<format::ComposefsHeader>) {
        self.note_header_emitted();
        if let Some(hdr) = header {
            self.write(hdr.as_bytes());
            self.pad(format::EROFS_SUPER_OFFSET);
        } else {
            self.write_zeros(format::EROFS_SUPER_OFFSET);
        }
    }

    /// Write the EROFS superblock.
    fn write_superblock(&mut self, sb: format::Superblock) {
        self.note_superblock_emitted();
        self.write(sb.as_bytes());
    }

    // --- Derived helpers ---

    fn write_struct(&mut self, st: impl IntoBytes + Immutable) {
        self.write(st.as_bytes());
    }

    /// Node ID for inode `idx`, or 0 as a placeholder in the first pass.
    fn get_nid(&self, idx: usize) -> u64 {
        let Some(offset) = self.get_inode_offset(idx) else {
            return 0;
        };
        assert_eq!(offset.get() % INODE_SLOT_SIZE, 0);
        (offset.get() / INODE_SLOT_SIZE) as u64
    }

    /// Shared xattr reference value relative to `xattr_blkaddr`, or 0 in the first pass.
    fn get_xattr_ref(&self, idx: usize) -> u32 {
        let (Some(absolute_offset), Some(inodes_end)) =
            (self.get_xattr_offset(idx), self.get_inodes_end())
        else {
            return 0;
        };
        let (absolute_offset, inodes_end) = (absolute_offset.get(), inodes_end.get());
        let offset_within_block = inodes_end % format::BLOCK_SIZE as usize;
        let xattr_offset_from_inodes_end = absolute_offset
            .checked_sub(inodes_end)
            .expect("shared xattr offset must be >= inode table end");
        let raw_ref = (offset_within_block + xattr_offset_from_inodes_end) / XATTR_WORD_SIZE;
        raw_ref
            .try_into()
            .expect("xattr reference index exceeds u32::MAX")
    }

    /// Byte offset of inode `idx`'s block data, or 0 as a placeholder in the first pass.
    fn get_block_start(&self, idx: usize) -> usize {
        self.get_block_offset(idx).map_or(0, NonZeroUsize::get)
    }

    /// Block index of the V1 xattr region, or 0 as a placeholder in the first pass.
    fn get_xattr_blkaddr(&self) -> u32 {
        self.get_inodes_end()
            .map_or(0, |end| (end.get() / format::BLOCK_SIZE as usize) as u32)
    }

    /// Total number of blocks in the image, or 0 as a placeholder in the first pass.
    fn get_block_count(&self) -> u32 {
        self.get_end()
            .map_or(0, |end| (end.get() / format::BLOCK_SIZE as usize) as u32)
    }
}

/// Extended attribute stored in EROFS format.
#[derive(PartialOrd, PartialEq, Eq, Ord, Clone)]
struct XAttr {
    prefix: u8,
    suffix: Box<[u8]>,
    value: Box<[u8]>,
}

#[derive(Clone, Default)]
struct InodeXAttrs {
    shared: Vec<usize>,
    local: Vec<XAttr>,
    filter: u32,
}

/// Index into [`InodeCollector::inodes`].  This is NOT an EROFS nid; the nid is computed
/// from the byte offset of the inode during the second pass via [`Output::get_nid`].
type InodeIdx = usize;

/// Reference to an inode in a directory entry.
#[derive(Debug, Clone, Copy)]
struct DirEnt<'a> {
    name: &'a [u8],
    inode: InodeIdx,
    file_type: format::FileType,
}

/// Metadata returned by `Inode::inode_meta` used to fill inode header fields.
struct InodeMeta {
    layout: format::DataLayout,
    /// The `i_u` field: meaning depends on layout (rdev, chunk format, or block offset / BLOCK_SIZE).
    i_u: u32,
    size: u64,
    nlink: usize,
}

#[derive(Debug, Default)]
struct Directory<'a> {
    blocks: Box<[Box<[DirEnt<'a>]>]>,
    inline: Box<[DirEnt<'a>]>,
    size: u64,
    nlink: usize,
}

#[derive(Debug)]
struct Leaf<'a, ObjectID: FsVerityHashValue> {
    content: &'a tree::LeafContent<ObjectID>,
    nlink: usize,
    /// Number of full data blocks allocated for inline content, long symlinks,
    /// or promoted chunk index tables.
    n_data_blocks: u32,
    /// Byte size of inline tail stored directly after the inode's xattrs.
    inline_tail_size: usize,
}

#[derive(Debug)]
enum InodeContent<'a, ObjectID: FsVerityHashValue> {
    Directory(Directory<'a>),
    Leaf(Leaf<'a, ObjectID>),
}

struct Inode<'a, ObjectID: FsVerityHashValue> {
    stat: &'a tree::Stat,
    xattrs: InodeXAttrs,
    content: InodeContent<'a, ObjectID>,
}

impl XAttr {
    pub fn write(&self, output: &mut impl Output) {
        output.write_struct(format::XAttrHeader {
            name_len: self.suffix.len() as u8,
            name_index: self.prefix,
            value_size: (self.value.len() as u16).into(),
        });
        output.write(&self.suffix);
        output.write(&self.value);
        output.pad(XATTR_WORD_SIZE);
    }
}

impl InodeXAttrs {
    /// Returns the serialized byte size of this xattr block.
    fn byte_size(&self) -> usize {
        let mut counter = FirstPass::default();
        self.write(&mut counter);
        counter.offset
    }

    fn add(&mut self, name: &[u8], value: &[u8]) {
        for (idx, prefix) in format::XATTR_PREFIXES.iter().enumerate().rev() {
            if let Some(suffix) = name.strip_prefix(*prefix) {
                self.filter |= 1 << (xxh32(suffix, format::XATTR_FILTER_SEED + idx as u32) % 32);
                self.local.push(XAttr {
                    prefix: idx as u8,
                    suffix: Box::from(suffix),
                    value: Box::from(value),
                });
                return;
            }
        }
        unreachable!("{:?}", std::str::from_utf8(name)); // worst case: we matched the empty prefix (0)
    }

    fn write(&self, output: &mut impl Output) {
        if !self.shared.is_empty() || !self.local.is_empty() {
            output.write_struct(format::InodeXAttrHeader {
                name_filter: (!self.filter).into(),
                shared_count: self.shared.len() as u8,
                ..Default::default()
            });
            for idx in &self.shared {
                output.write(&output.get_xattr_ref(*idx).to_le_bytes());
            }
            for attr in &self.local {
                attr.write(output);
            }
        }
        // our alignment is equal to xattr alignment: no need to pad
    }
}

impl<'a> Directory<'a> {
    pub fn from_entries(entries: Vec<DirEnt<'a>>) -> Self {
        let mut blocks = vec![];
        let mut rest = vec![];

        let mut n_bytes = 0u64;
        let mut nlink = 0;

        // The content of the directory is fixed at this point so we may as well split it into
        // blocks.  This lets us avoid measuring and re-measuring.
        for entry in entries.into_iter() {
            let entry_size: u64 = (size_of::<format::DirectoryEntryHeader>() + entry.name.len())
                .try_into()
                .unwrap();
            assert!(entry_size <= 4096);

            if matches!(entry.file_type, format::FileType::Directory) {
                nlink += 1;
            }

            n_bytes += entry_size;
            if n_bytes <= 4096 {
                rest.push(entry);
            } else {
                // It won't fit, so we need to store the existing entries in a block.
                blocks.push(rest.into_boxed_slice());

                // Start over
                rest = vec![entry];
                n_bytes = entry_size;
            }
        }

        // Don't try to store more than 2048 bytes of tail data
        if n_bytes > 2048 {
            blocks.push(rest.into_boxed_slice());
            rest = vec![];
            n_bytes = 0;
        }

        let block_size: u64 = format::BLOCK_SIZE.into();
        let size = block_size * blocks.len() as u64 + n_bytes;
        Self {
            blocks: blocks.into_boxed_slice(),
            inline: rest.into_boxed_slice(),
            size,
            nlink,
        }
    }

    fn write_block(&self, output: &mut impl Output, block: &[DirEnt]) {
        let mut nameofs = size_of::<format::DirectoryEntryHeader>() * block.len();

        for entry in block {
            output.write_struct(format::DirectoryEntryHeader {
                name_offset: (nameofs as u16).into(),
                inode_offset: output.get_nid(entry.inode).into(),
                file_type: entry.file_type.into(),
                ..Default::default()
            });
            nameofs += entry.name.len();
        }

        for entry in block {
            output.write(entry.name.as_bytes());
        }
    }

    fn write_inline(&self, output: &mut impl Output) {
        self.write_block(output, &self.inline);
    }

    fn write_blocks(&self, output: &mut impl Output) {
        let block_size: usize = format::BLOCK_SIZE.into();
        for block in &self.blocks {
            assert_eq!(output.len() % block_size, 0);
            self.write_block(output, block);
            output.pad(block_size);
        }
    }

    fn inode_meta(&self, block_offset: usize) -> InodeMeta {
        let blkaddr: u32 = (block_offset / 4096)
            .try_into()
            .expect("block address exceeds u32::MAX");
        let (layout, i_u) = if self.inline.is_empty() {
            (format::DataLayout::FlatPlain, blkaddr)
        } else if !self.blocks.is_empty() {
            (format::DataLayout::FlatInline, blkaddr)
        } else {
            (format::DataLayout::FlatInline, 0)
        };
        InodeMeta {
            layout,
            i_u,
            size: self.size,
            nlink: self.nlink,
        }
    }
}

/// Calculates the chunk format bits for an external file based on its size.
///
/// For EROFS chunk-based inodes, the `u` field contains the chunk format
/// which encodes the chunk size as `chunkbits - BLOCK_BITS`.
///
/// The algorithm matches the C implementation:
/// 1. Calculate chunkbits = ilog2(size - 1) + 1
/// 2. Clamp to at least BLOCK_BITS (12)
/// 3. Clamp to at most BLOCK_BITS + 31 (max representable)
/// 4. Return chunkbits - BLOCK_BITS
fn compute_chunk_bitsize(file_size: u64) -> u32 {
    const BLOCK_BITS: u32 = format::BLOCK_BITS as u32;
    const CHUNK_FORMAT_BLKBITS_MASK: u32 = 0x001F; // 31

    // Compute the chunkbits to use for the file size.
    // We want as few chunks as possible, but not an unnecessarily large chunk.
    let mut chunkbits = if file_size > 1 {
        // ilog2(file_size - 1) + 1
        64 - (file_size - 1).leading_zeros()
    } else {
        1
    };

    // At least one logical block
    if chunkbits < BLOCK_BITS {
        chunkbits = BLOCK_BITS;
    }

    // Not larger chunks than max possible
    if chunkbits - BLOCK_BITS > CHUNK_FORMAT_BLKBITS_MASK {
        chunkbits = CHUNK_FORMAT_BLKBITS_MASK + BLOCK_BITS;
    }

    chunkbits
}

fn compute_chunk_format(file_size: u64) -> u32 {
    compute_chunk_bitsize(file_size) - format::BLOCK_BITS as u32
}

fn compute_chunk_count(file_size: u64) -> u32 {
    let chunkbits = compute_chunk_bitsize(file_size);
    let chunksize = 1u64 << chunkbits;
    file_size.div_ceil(chunksize) as u32
}

fn write_slice_blocks(output: &mut impl Output, data: &[u8], n_blocks: u32) {
    let block_size = format::BLOCK_SIZE as usize;
    for i in 0..n_blocks as usize {
        let start = i * block_size;
        let end = (start + block_size).min(data.len());
        if start < data.len() {
            output.write(&data[start..end]);
        }
        output.pad(block_size);
    }
}

impl<ObjectID: FsVerityHashValue> Leaf<'_, ObjectID> {
    fn inode_meta(&self, block_offset: usize) -> InodeMeta {
        let (layout, i_u, size) = match &self.content {
            tree::LeafContent::Regular(tree::RegularFile::Inline(data)) => {
                if data.is_empty() {
                    (format::DataLayout::FlatPlain, 0, data.len() as u64)
                } else if self.n_data_blocks > 0 {
                    let blkaddr = (block_offset / format::BLOCK_SIZE as usize) as u32;
                    if self.inline_tail_size > 0 {
                        (format::DataLayout::FlatInline, blkaddr, data.len() as u64)
                    } else {
                        (format::DataLayout::FlatPlain, blkaddr, data.len() as u64)
                    }
                } else {
                    (format::DataLayout::FlatInline, 0, data.len() as u64)
                }
            }
            tree::LeafContent::Regular(
                tree::RegularFile::External(.., size)
                | tree::RegularFile::ExternalNoVerity(.., size)
                | tree::RegularFile::Sparse(size),
            ) => {
                let chunk_format = compute_chunk_format(*size);
                let i_u = if self.n_data_blocks > 0 {
                    let blkaddr = (block_offset / format::BLOCK_SIZE as usize) as u32;
                    (blkaddr & 0xFFFF0000) | chunk_format
                } else {
                    chunk_format
                };
                (format::DataLayout::ChunkBased, i_u, *size)
            }
            tree::LeafContent::CharacterDevice(rdev) | tree::LeafContent::BlockDevice(rdev) => {
                let rdev32: u32 = (*rdev)
                    .try_into()
                    .expect("device number exceeds EROFS u32 limit");
                (format::DataLayout::FlatPlain, rdev32, 0)
            }
            tree::LeafContent::Fifo | tree::LeafContent::Socket => {
                (format::DataLayout::FlatPlain, 0, 0)
            }
            tree::LeafContent::Symlink(target) => {
                if target.is_empty() {
                    (format::DataLayout::FlatPlain, 0, 0)
                } else if self.n_data_blocks > 0 {
                    let blkaddr = (block_offset / format::BLOCK_SIZE as usize) as u32;
                    if self.inline_tail_size > 0 {
                        (format::DataLayout::FlatInline, blkaddr, target.len() as u64)
                    } else {
                        (format::DataLayout::FlatPlain, blkaddr, target.len() as u64)
                    }
                } else {
                    (format::DataLayout::FlatInline, 0, target.len() as u64)
                }
            }
        };
        InodeMeta {
            layout,
            i_u,
            size,
            nlink: self.nlink,
        }
    }

    fn write_inline(&self, output: &mut impl Output) {
        match self.content {
            tree::LeafContent::Regular(tree::RegularFile::Inline(data)) => {
                let tail_start = data.len() - self.inline_tail_size;
                output.write(&data[tail_start..]);
            }
            tree::LeafContent::Regular(
                tree::RegularFile::External(..)
                | tree::RegularFile::ExternalNoVerity(..)
                | tree::RegularFile::Sparse(..),
            ) => {
                let n_chunks = self.inline_tail_size / 4;
                for _ in 0..n_chunks {
                    output.write(b"\xff\xff\xff\xff");
                }
            }
            tree::LeafContent::Symlink(target) if self.inline_tail_size > 0 => {
                let data = target.as_bytes();
                let tail_start = data.len() - self.inline_tail_size;
                output.write(&data[tail_start..]);
            }
            _ => {}
        }
    }

    fn write_data_blocks(&self, output: &mut impl Output) {
        if self.n_data_blocks > 0 {
            let block_size = format::BLOCK_SIZE as usize;
            match self.content {
                tree::LeafContent::Regular(tree::RegularFile::Inline(data)) => {
                    write_slice_blocks(output, data, self.n_data_blocks);
                }
                tree::LeafContent::Symlink(target) => {
                    write_slice_blocks(output, target.as_bytes(), self.n_data_blocks);
                }
                tree::LeafContent::Regular(
                    tree::RegularFile::External(.., size)
                    | tree::RegularFile::ExternalNoVerity(.., size)
                    | tree::RegularFile::Sparse(size),
                ) => {
                    let count = compute_chunk_count(*size) as usize;
                    for _ in 0..count {
                        output.write(b"\xff\xff\xff\xff");
                    }
                    output.pad(block_size);
                }
                _ => {}
            }
        }
    }
}

impl<ObjectID: FsVerityHashValue> Inode<'_, ObjectID> {
    fn chunk_inline_tail_size(&self) -> usize {
        match &self.content {
            InodeContent::Leaf(leaf) => leaf.inline_tail_size,
            _ => 0,
        }
    }

    fn file_type(&self) -> format::FileType {
        match &self.content {
            InodeContent::Directory(..) => format::FileType::Directory,
            InodeContent::Leaf(leaf) => match &leaf.content {
                tree::LeafContent::Regular(..) => format::FileType::RegularFile,
                tree::LeafContent::CharacterDevice(..) => format::FileType::CharacterDevice,
                tree::LeafContent::BlockDevice(..) => format::FileType::BlockDevice,
                tree::LeafContent::Fifo => format::FileType::Fifo,
                tree::LeafContent::Socket => format::FileType::Socket,
                tree::LeafContent::Symlink(..) => format::FileType::Symlink,
            },
        }
    }

    fn inode_mode(&self) -> format::ModeField {
        self.file_type() | self.stat.st_mode
    }

    /// Check if this inode can use compact format (32 bytes instead of 64).
    ///
    /// Compact format is used when:
    /// - mtime (sec and nsec) matches `build_time` stored in the superblock
    /// - nlink, uid, gid fit in u16
    /// - size fits in u32
    fn fits_in_compact(&self, build_time: (u64, u32), size: u64, nlink: usize) -> bool {
        if self.stat.st_mtim_sec as u64 != build_time.0 {
            return false;
        }
        if self.stat.st_mtim_nsec != build_time.1 {
            return false;
        }
        if nlink > u16::MAX as usize {
            return false;
        }
        if self.stat.st_uid > u16::MAX as u32 || self.stat.st_gid > u16::MAX as u32 {
            return false;
        }
        if size > u32::MAX as u64 {
            return false;
        }
        true
    }

    /// Pad before writing a `FlatInline` inode so inline tail data never crosses a block boundary.
    ///
    /// Two branches based on file type:
    /// - Symlinks: pad the *inode start* to a block boundary whenever inode + xattrs +
    ///   symlink target would cross into a new block (prevents EFSCORRUPTED on < 6.12 kernels).
    /// - All other `FlatInline` types (dirs, inline files): pad the inode start only if
    ///   `inline_start` + `inline_size` would cross a block boundary.
    fn pad_inline_tail(
        &self,
        output: &mut impl Output,
        inode_and_xattr_size: u64,
        inline_size: u64,
        #[cfg(test)] ctx: &mut WriteContext,
        #[cfg(not(test))] _ctx: &mut WriteContext,
    ) {
        let block_size = u64::from(format::BLOCK_SIZE);
        let current_pos: u64 = output.len().try_into().unwrap();

        if matches!(self.file_type(), format::FileType::Symlink) {
            #[cfg(test)]
            let skip_pad = ctx
                .faults
                .as_mut()
                .map(|f| f.should_skip_symlink_pad())
                .unwrap_or(false);
            #[cfg(not(test))]
            let skip_pad = false;

            if !skip_pad {
                let total_size = inode_and_xattr_size + inline_size;
                if block_offset(current_pos) + total_size > block_size
                    && let Some(pad_size) = bytes_to_block_boundary(current_pos)
                {
                    output.write_zeros(pad_size as usize);
                }
            }
        } else {
            let inline_start = current_pos
                .checked_add(inode_and_xattr_size)
                .expect("image position + inode header size cannot overflow u64");
            if let Some(block_remainder) = bytes_to_block_boundary(inline_start)
                && block_remainder < inline_size
            {
                let pad_size = (block_remainder.div_ceil(INODE_SLOT_SIZE as u64)
                    * INODE_SLOT_SIZE as u64) as usize;
                output.write_zeros(pad_size);
            }
        }
    }

    fn write_inode(&self, output: &mut impl Output, idx: usize, ctx: &mut WriteContext) {
        let meta = match &self.content {
            InodeContent::Directory(dir) => dir.inode_meta(output.get_block_start(idx)),
            InodeContent::Leaf(leaf) => leaf.inode_meta(output.get_block_start(idx)),
        };
        let InodeMeta {
            layout,
            i_u: u,
            size,
            nlink,
        } = meta;

        let xattr_size = self.xattrs.byte_size();
        let use_compact = ctx.compact_inodes && self.fits_in_compact(ctx.build_time, size, nlink);

        let inode_header_size = if use_compact {
            size_of::<format::CompactInodeHeader>()
        } else {
            size_of::<format::ExtendedInodeHeader>()
        };

        output.pad(INODE_SLOT_SIZE);

        // ChunkBased with promoted chunk index table: align inode start to block boundary.
        let is_promoted_chunk_based = matches!(layout, format::DataLayout::ChunkBased)
            && self.chunk_inline_tail_size() == 0
            && matches!(&self.content, InodeContent::Leaf(leaf) if leaf.n_data_blocks > 0);
        if is_promoted_chunk_based {
            let current_pos: u64 = output.len().try_into().unwrap();
            if let Some(pad_size) = bytes_to_block_boundary(current_pos) {
                output.write_zeros(pad_size as usize);
            }
        }

        // Inline ChunkBased index arrays must also stay within one block.
        if matches!(layout, format::DataLayout::ChunkBased)
            && self.chunk_inline_tail_size() > 0
        {
            let current_pos: u64 = output.len().try_into().unwrap();
            let non_tail_size = (inode_header_size + xattr_size) as u64;
            let tail_size = self.chunk_inline_tail_size() as u64;
            let inline_start = current_pos + non_tail_size;
            if let Some(block_remainder) = bytes_to_block_boundary(inline_start)
                && block_remainder < tail_size
            {
                let pad_size = (block_remainder.div_ceil(INODE_SLOT_SIZE as u64)
                    * INODE_SLOT_SIZE as u64) as usize;
                output.write_zeros(pad_size);
            }
        }

        if matches!(layout, format::DataLayout::FlatInline) {
            let inode_and_xattr_size: u64 = (inode_header_size + xattr_size).try_into().unwrap();
            let block_size = u64::from(format::BLOCK_SIZE);
            let inline_size = match &self.content {
                InodeContent::Leaf(leaf) => leaf.inline_tail_size as u64,
                InodeContent::Directory(_) => size % block_size,
            };
            self.pad_inline_tail(output, inode_and_xattr_size, inline_size, ctx);
        }

        let xattr_icount: u16 = match xattr_size {
            0 => 0,
            n => {
                let word_count = n
                    .checked_sub(INODE_XATTR_HEADER_SIZE)
                    .expect("non-empty xattr block must be >= header size")
                    / XATTR_WORD_SIZE;
                (1 + word_count) as u16
            }
        };

        output.note_inode();
        let ino = (output.len() / INODE_SLOT_SIZE) as u32;

        if use_compact {
            let format = format::InodeLayout::Compact | layout;

            output.write_struct(format::CompactInodeHeader {
                format,
                xattr_icount: xattr_icount.into(),
                mode: self.inode_mode(),
                nlink: (nlink as u16).into(),
                size: (size as u32).into(),
                reserved: 0.into(),
                u: u.into(),
                ino: ino.into(),
                uid: (self.stat.st_uid as u16).into(),
                gid: (self.stat.st_gid as u16).into(),
                reserved2: [0; 4],
            });
        } else {
            let format = format::InodeLayout::Extended | layout;

            output.write_struct(format::ExtendedInodeHeader {
                format,
                xattr_icount: xattr_icount.into(),
                mode: self.inode_mode(),
                size: size.into(),
                u: u.into(),
                ino: ino.into(),
                uid: self.stat.st_uid.into(),
                gid: self.stat.st_gid.into(),
                mtime: (self.stat.st_mtim_sec as u64).into(),
                mtime_nsec: self.stat.st_mtim_nsec.into(),
                nlink: (nlink as u32).into(),
                ..Default::default()
            });
        }

        self.xattrs.write(output);

        match &self.content {
            InodeContent::Directory(dir) => dir.write_inline(output),
            InodeContent::Leaf(leaf) => leaf.write_inline(output),
        };

        output.pad(INODE_SLOT_SIZE);
    }

    fn write_blocks(&self, output: &mut impl Output) {
        match &self.content {
            InodeContent::Directory(dir) => dir.write_blocks(output),
            InodeContent::Leaf(leaf) => leaf.write_data_blocks(output),
        }
    }
}

struct InodeCollector<'a, ObjectID: FsVerityHashValue> {
    inodes: Vec<Inode<'a, ObjectID>>,
    hardlinks: HashMap<LeafId, InodeIdx>,
    fs: &'a tree::FileSystem<ObjectID>,
    nlink_map: Vec<u32>,
    escape_overlay_xattrs: bool,
    native_redirects: Option<HashMap<ObjectID, Vec<u8>>>,
}

impl<'a, ObjectID: FsVerityHashValue> InodeCollector<'a, ObjectID> {
    fn resolve_redirect(&self, id: &ObjectID) -> std::borrow::Cow<'_, [u8]> {
        if let Some(map) = &self.native_redirects {
            if let Some(path) = map.get(id) {
                return std::borrow::Cow::Borrowed(path.as_slice());
            }
        }
        std::borrow::Cow::Owned(format!("/{}", id.to_object_pathname()).into_bytes())
    }

    fn push_inode(
        &mut self,
        stat: &'a tree::Stat,
        content: InodeContent<'a, ObjectID>,
    ) -> InodeIdx {
        let mut xattrs = InodeXAttrs::default();

        // Record overlayfs metadata xattrs for external / sparse files.
        if let InodeContent::Leaf(Leaf {
            content: tree::LeafContent::Regular(tree::RegularFile::External(id, ..)),
            ..
        }) = content
        {
            let metacopy = OverlayMetacopy::new(id);
            xattrs.add(format::XATTR_OVERLAY_METACOPY, metacopy.as_bytes());
            let redirect = self.resolve_redirect(id);
            xattrs.add(format::XATTR_OVERLAY_REDIRECT, redirect.as_ref());
        } else if let InodeContent::Leaf(Leaf {
            content: tree::LeafContent::Regular(tree::RegularFile::ExternalNoVerity(id, ..)),
            ..
        }) = content
        {
            xattrs.add(format::XATTR_OVERLAY_METACOPY, b"");
            let redirect = self.resolve_redirect(id);
            xattrs.add(format::XATTR_OVERLAY_REDIRECT, redirect.as_ref());
        } else if let InodeContent::Leaf(Leaf {
            content: tree::LeafContent::Regular(tree::RegularFile::Sparse(..)),
            ..
        }) = content
        {
            xattrs.add(format::XATTR_OVERLAY_METACOPY, b"");
        }

        // Add user / kernel xattrs (already sorted in BTreeMap order).
        for (name, value) in stat.xattrs.iter() {
            let name = name.as_bytes();

            if self.escape_overlay_xattrs
                && let Some(escapee) = name.strip_prefix(format::XATTR_OVERLAY_PREFIX)
            {
                let escaped = [format::XATTR_OVERLAY_ESCAPED_PREFIX, escapee].concat();
                xattrs.add(&escaped, value);
            } else {
                xattrs.add(name, value);
            }
        }

        // Allocate an inode slot; shared xattrs will be deduplicated after tree collection.
        let inode = self.inodes.len();
        self.inodes.push(Inode {
            stat,
            xattrs,
            content,
        });
        inode
    }

    fn collect_leaf(&mut self, leaf_id: LeafId) -> InodeIdx {
        let nlink = self.nlink_map[leaf_id.0] as usize;

        if nlink > 1
            && let Some(inode) = self.hardlinks.get(&leaf_id)
        {
            return *inode;
        }

        let leaf = self.fs.leaf(leaf_id);

        debug_assert!(
            !(matches!(leaf.content, tree::LeafContent::CharacterDevice(0)) && nlink > 1),
            "ValidatedFileSystem guarantees whiteout nlink == 1"
        );
        let block_size = format::BLOCK_SIZE as usize;
        let (n_data_blocks, inline_tail_size) = match &leaf.content {
            tree::LeafContent::Regular(tree::RegularFile::Inline(data)) => {
                if data.is_empty() {
                    (0, 0)
                } else {
                    let mut n_blocks = data.len() / block_size;
                    let mut tail = data.len() % block_size;
                    if tail > block_size / 2 {
                        n_blocks += 1;
                        tail = 0;
                    }
                    (n_blocks as u32, tail)
                }
            }
            tree::LeafContent::Symlink(target) => {
                if target.len() >= block_size {
                    (target.len().div_ceil(block_size) as u32, 0)
                } else {
                    // May be promoted to a data block by fixup_data_blocks when
                    // inode_header + xattr_size + target_len >= BLOCK_SIZE.
                    (0, target.len())
                }
            }
            tree::LeafContent::Regular(
                tree::RegularFile::External(.., size)
                | tree::RegularFile::ExternalNoVerity(.., size)
                | tree::RegularFile::Sparse(size),
            ) if *size > 0 => {
                let chunk_count = compute_chunk_count(*size);
                (0, chunk_count as usize * 4)
            }
            _ => (0, 0),
        };
        let inode = self.push_inode(
            &leaf.stat,
            InodeContent::Leaf(Leaf {
                content: &leaf.content,
                nlink,
                n_data_blocks,
                inline_tail_size,
            }),
        );

        if nlink > 1 {
            self.hardlinks.insert(leaf_id, inode);
        }

        inode
    }

    /// Collect inodes using depth-first traversal (root is always nid 36 / index 0).
    fn collect_dir(&mut self, dir: &'a tree::Directory<ObjectID>, parent: InodeIdx) -> InodeIdx {
        let me = self.push_inode(&dir.stat, InodeContent::Directory(Directory::default()));

        let mut entries = vec![
            DirEnt {
                name: b".",
                inode: me,
                file_type: format::FileType::Directory,
            },
            DirEnt {
                name: b"..",
                inode: parent,
                file_type: format::FileType::Directory,
            },
        ];

        for (name, inode) in dir.sorted_entries() {
            let child = match inode {
                tree::Inode::Directory(dir) => self.collect_dir(dir, me),
                tree::Inode::Leaf(leaf_id, _) => self.collect_leaf(*leaf_id),
            };
            entries.push(DirEnt {
                name: name.as_bytes(),
                inode: child,
                file_type: self.inodes[child].file_type(),
            });
        }

        entries.sort_unstable_by_key(|e| e.name);

        self.inodes[me].content = InodeContent::Directory(Directory::from_entries(entries));
        me
    }

    fn compute_native_redirects(
        root: &'a tree::Directory<ObjectID>,
        fs: &'a tree::FileSystem<ObjectID>,
    ) -> HashMap<ObjectID, Vec<u8>> {
        let mut map = HashMap::new();
        let mut prefix = Vec::new();
        Self::dfs_collect_native_redirects(root, fs, &mut prefix, &mut map);
        map
    }

    fn dfs_collect_native_redirects(
        dir: &'a tree::Directory<ObjectID>,
        fs: &'a tree::FileSystem<ObjectID>,
        prefix: &mut Vec<u8>,
        map: &mut HashMap<ObjectID, Vec<u8>>,
    ) {
        for (name, inode) in dir.sorted_entries() {
            let saved = prefix.len();
            prefix.push(b'/');
            prefix.extend_from_slice(name.as_bytes());
            match inode {
                tree::Inode::Directory(subdir) => {
                    Self::dfs_collect_native_redirects(subdir, fs, prefix, map);
                }
                tree::Inode::Leaf(leaf_id, _) => {
                    if let tree::LeafContent::Regular(
                        tree::RegularFile::External(id, ..)
                        | tree::RegularFile::ExternalNoVerity(id, ..),
                    ) = &fs.leaf(*leaf_id).content
                    {
                        map.entry(id.clone()).or_insert_with(|| prefix.clone());
                    }
                }
            }
            prefix.truncate(saved);
        }
    }

    pub fn collect(
        fs: &'a tree::FileSystem<ObjectID>,
        opts: &ErofsOptions,
    ) -> Vec<Inode<'a, ObjectID>> {
        let native_redirects = match opts.redirect {
            RedirectMode::Cas => None,
            RedirectMode::Native => Some(Self::compute_native_redirects(&fs.root, fs)),
        };
        let mut this = Self {
            inodes: vec![],
            hardlinks: HashMap::new(),
            fs,
            nlink_map: fs.nlinks(),
            escape_overlay_xattrs: opts.composefs_header || opts.overlay_root_opaque,
            native_redirects,
        };

        let root_inode = this.collect_dir(&fs.root, 0);
        assert_eq!(root_inode, 0);

        this.inodes
    }
}

/// Promotes repeated xattrs across inodes into the shared xattr table.
fn share_xattrs(inodes: &mut [Inode<impl FsVerityHashValue>]) -> Vec<XAttr> {
    let mut xattrs: BTreeMap<XAttr, usize> = BTreeMap::new();

    for inode in inodes.iter() {
        for attr in &inode.xattrs.local {
            if let Some(count) = xattrs.get_mut(attr) {
                *count += 1;
            } else {
                xattrs.insert(attr.clone(), 1);
            }
        }
    }

    xattrs.retain(|_k, v| *v > 1);

    for (idx, value) in xattrs.values_mut().enumerate() {
        *value = idx;
    }

    let shared_vec = xattrs.keys().cloned().collect();

    for inode in inodes.iter_mut() {
        inode.xattrs.local.retain(|attr| {
            if let Some(idx) = xattrs.get(attr) {
                inode.xattrs.shared.push(*idx);
                false
            } else {
                true
            }
        });
    }

    shared_vec
}

fn write_erofs(
    output: &mut impl Output,
    inodes: &[Inode<impl FsVerityHashValue>],
    xattrs: &[XAttr],
    ctx: &mut WriteContext,
) {
    let (build_time, build_time_nsec) = ctx.build_time;

    let composefs_hdr = ctx.composefs_header.then(|| format::ComposefsHeader {
        magic: format::COMPOSEFS_MAGIC,
        version: format::VERSION,
        flags: ctx.header_flags.into(),
        composefs_version: format::COMPOSEFS_VERSION_V1,
        ..Default::default()
    });
    output.write_preamble(composefs_hdr);

    let xattr_blkaddr = if ctx.has_shared_xattrs {
        output.get_xattr_blkaddr()
    } else {
        0
    };
    let mut feature_compat = format::FEATURE_COMPAT_MTIME | format::FEATURE_COMPAT_XATTR_FILTER;
    if ctx.sb_checksum {
        feature_compat |= format::FEATURE_COMPAT_SB_CHKSUM;
    }
    let feature_incompat = if ctx.has_chunked_files {
        format::FEATURE_INCOMPAT_CHUNKED_FILE
    } else {
        0
    };

    output.write_superblock(format::Superblock {
        magic: format::MAGIC_V1,
        checksum: 0.into(),
        feature_compat: feature_compat.into(),
        blkszbits: format::BLOCK_BITS,
        root_nid: (output.get_nid(0) as u16).into(),
        inos: (inodes.len() as u64).into(),
        blocks: output.get_block_count().into(),
        build_time: build_time.into(),
        build_time_nsec: build_time_nsec.into(),
        xattr_blkaddr: xattr_blkaddr.into(),
        uuid: ctx.uuid,
        volume_name: ctx.volume_name,
        feature_incompat: feature_incompat.into(),
        ..Default::default()
    });

    // Write inode table
    for (idx, inode) in inodes.iter().enumerate() {
        inode.write_inode(output, idx, ctx);
    }

    // Mark end of inode table (slot-aligned)
    output.pad(INODE_SLOT_SIZE);
    output.note_inodes_end();

    // Write shared xattr table
    for xattr in xattrs {
        output.note_xattr();
        xattr.write(output);
    }

    // Write blocks from inodes that have them
    output.pad(format::BLOCK_SIZE as usize);
    for inode in inodes.iter() {
        output.note_block();
        inode.write_blocks(output);
    }

    output.note_end();
}

/// Offsets recorded during the first pass and consumed by the second pass.
/// Only contains values that are actually retrieved; singletons that are
/// write-only (header, superblock) are tracked as bools in `FirstPass`.
#[derive(Default)]
struct Layout {
    /// Byte offset of each inode, indexed by InodeIdx.
    inodes: Vec<NonZeroUsize>,
    /// Byte offset immediately after the last inode (slot-aligned).
    inodes_end: Option<NonZeroUsize>,
    /// Byte offset of each shared xattr entry, indexed sequentially.
    xattrs: Vec<NonZeroUsize>,
    /// Byte offset of each inode's block data region, indexed by InodeIdx.
    blocks: Vec<NonZeroUsize>,
    /// Total byte length of the image.
    end: Option<NonZeroUsize>,
}

#[derive(Default)]
struct FirstPass {
    offset: usize,
    layout: Layout,
    header_emitted: bool,
    superblock_emitted: bool,
}

struct SecondPass {
    output: Vec<u8>,
    layout: Layout,
}

impl Output for FirstPass {
    fn note_header_emitted(&mut self) {
        assert!(!self.header_emitted, "composefs header written twice");
        self.header_emitted = true;
    }
    fn note_superblock_emitted(&mut self) {
        assert!(!self.superblock_emitted, "superblock written twice");
        self.superblock_emitted = true;
    }
    fn note_inode(&mut self) {
        self.layout
            .inodes
            .push(NonZeroUsize::new(self.offset).expect("inode recorded at offset 0"));
    }
    fn note_inodes_end(&mut self) {
        assert!(
            self.layout.inodes_end.is_none(),
            "inodes_end recorded twice"
        );
        self.layout.inodes_end = NonZeroUsize::new(self.offset);
    }
    fn note_xattr(&mut self) {
        self.layout
            .xattrs
            .push(NonZeroUsize::new(self.offset).expect("xattr recorded at offset 0"));
    }
    fn note_block(&mut self) {
        debug_assert_eq!(
            self.offset % format::BLOCK_SIZE as usize,
            0,
            "block data must start at a block-aligned offset"
        );
        self.layout
            .blocks
            .push(NonZeroUsize::new(self.offset).expect("block recorded at offset 0"));
    }
    fn note_end(&mut self) {
        assert!(self.layout.end.is_none(), "end recorded twice");
        self.layout.end = NonZeroUsize::new(self.offset);
    }

    fn get_inode_offset(&self, _idx: usize) -> Option<NonZeroUsize> {
        None
    }
    fn get_inodes_end(&self) -> Option<NonZeroUsize> {
        None
    }
    fn get_xattr_offset(&self, _idx: usize) -> Option<NonZeroUsize> {
        None
    }
    fn get_block_offset(&self, _idx: usize) -> Option<NonZeroUsize> {
        None
    }
    fn get_end(&self) -> Option<NonZeroUsize> {
        None
    }

    fn write(&mut self, data: &[u8]) {
        self.offset += data.len();
    }
    fn pad(&mut self, alignment: usize) {
        self.offset = round_up(self.offset, alignment);
    }
    fn len(&self) -> usize {
        self.offset
    }
}

impl Output for SecondPass {
    fn note_header_emitted(&mut self) {}
    fn note_superblock_emitted(&mut self) {}
    fn note_inode(&mut self) {}
    fn note_inodes_end(&mut self) {
        debug_assert_eq!(
            self.output.len(),
            self.layout
                .inodes_end
                .expect("inodes_end not recorded")
                .get(),
            "second pass diverged from first at inodes_end"
        );
    }
    fn note_xattr(&mut self) {}
    fn note_block(&mut self) {}
    fn note_end(&mut self) {
        debug_assert_eq!(
            self.output.len(),
            self.layout.end.expect("end not recorded").get(),
            "second pass diverged from first at end"
        );
    }

    fn get_inode_offset(&self, idx: usize) -> Option<NonZeroUsize> {
        Some(self.layout.inodes[idx])
    }
    fn get_inodes_end(&self) -> Option<NonZeroUsize> {
        Some(self.layout.inodes_end.expect("inodes_end not recorded"))
    }
    fn get_xattr_offset(&self, idx: usize) -> Option<NonZeroUsize> {
        Some(self.layout.xattrs[idx])
    }
    fn get_block_offset(&self, idx: usize) -> Option<NonZeroUsize> {
        Some(self.layout.blocks[idx])
    }
    fn get_end(&self) -> Option<NonZeroUsize> {
        Some(self.layout.end.expect("end not recorded"))
    }

    fn write(&mut self, data: &[u8]) {
        self.output.extend_from_slice(data);
    }
    fn pad(&mut self, alignment: usize) {
        self.output
            .resize(round_up(self.output.len(), alignment), 0);
    }
    fn len(&self) -> usize {
        self.output.len()
    }
}

/// Calculates the minimum mtime across all inodes in the collection.
///
/// This is used for V1 compatibility where build_time is set to the
/// minimum mtime for reproducibility. Returns `(0, 0)` for an empty slice.
fn calculate_min_mtime(inodes: &[Inode<impl FsVerityHashValue>]) -> (u64, u32) {
    inodes
        .iter()
        .map(|inode| (inode.stat.st_mtim_sec as u64, inode.stat.st_mtim_nsec))
        .reduce(|(a_sec, a_nsec), (b_sec, b_nsec)| {
            if (b_sec, b_nsec) < (a_sec, a_nsec) {
                (b_sec, b_nsec)
            } else {
                (a_sec, a_nsec)
            }
        })
        .unwrap_or((0, 0))
}

/// Promote symlink targets and chunk index tables to data blocks when needed.
///
/// Must run after [`share_xattrs`] (so xattr sizes are final) and after
/// [`calculate_min_mtime`] (so compact vs extended header size is known).
fn fixup_data_blocks<ObjectID: FsVerityHashValue>(
    inodes: &mut [Inode<ObjectID>],
    opts: &ErofsOptions,
    build_time: (u64, u32),
) {
    let block_size = format::BLOCK_SIZE as usize;
    for inode in inodes.iter_mut() {
        let (tail_size, nlink, is_symlink) = match &inode.content {
            InodeContent::Leaf(leaf) if leaf.inline_tail_size > 0 => {
                let is_sym = matches!(leaf.content, tree::LeafContent::Symlink(..));
                (leaf.inline_tail_size, leaf.nlink, is_sym)
            }
            _ => continue,
        };

        if is_symlink {
            let xattr_size = inode.xattrs.byte_size();
            let use_compact = opts.compact_inodes && inode.fits_in_compact(build_time, tail_size as u64, nlink);
            let inode_header_size = if use_compact {
                size_of::<format::CompactInodeHeader>()
            } else {
                size_of::<format::ExtendedInodeHeader>()
            };
            let total_size = inode_header_size + xattr_size + tail_size;
            if total_size >= block_size {
                let leaf = match &mut inode.content {
                    InodeContent::Leaf(leaf) => leaf,
                    _ => unreachable!(),
                };
                leaf.n_data_blocks += 1;
                leaf.inline_tail_size = 0;
            }
        } else {
            let is_chunk_based = match &inode.content {
                InodeContent::Leaf(leaf) => matches!(
                    leaf.content,
                    tree::LeafContent::Regular(
                        tree::RegularFile::External(..)
                            | tree::RegularFile::ExternalNoVerity(..)
                            | tree::RegularFile::Sparse(..)
                    )
                ),
                _ => false,
            };
            if is_chunk_based {
                let xattr_size = inode.xattrs.byte_size();
                let overshoot = xattr_size % INODE_SLOT_SIZE;
                if tail_size + overshoot > block_size {
                    let leaf = match &mut inode.content {
                        InodeContent::Leaf(leaf) => leaf,
                        _ => unreachable!(),
                    };
                    leaf.n_data_blocks = tail_size.div_ceil(block_size) as u32;
                    leaf.inline_tail_size = 0;
                }
            }
        }
    }
}

/// Collects inodes from `fs`, computes shared xattrs, `build_time`, header flags,
/// and promotes oversized inline symlinks / chunk tables to data blocks.
fn prepare_erofs_inodes<'a, ObjectID: FsVerityHashValue>(
    fs: &'a tree::FileSystem<ObjectID>,
    opts: &ErofsOptions,
) -> (Vec<Inode<'a, ObjectID>>, Vec<XAttr>, (u64, u32), u32, bool) {
    let mut inodes = InodeCollector::collect(fs, opts);

    if opts.overlay_root_opaque && !inodes.is_empty() {
        inodes[0]
            .xattrs
            .add(format::XATTR_OVERLAY_OPAQUE_ROOT, b"y");
    }

    let has_chunked_files = inodes.iter().any(|inode| {
        matches!(
            inode.content,
            InodeContent::Leaf(Leaf {
                content: tree::LeafContent::Regular(
                    tree::RegularFile::External(..)
                        | tree::RegularFile::ExternalNoVerity(..)
                        | tree::RegularFile::Sparse(..)
                ),
                ..
            })
        )
    });

    let header_flags = if opts.composefs_header {
        let has_acl = inodes.iter().any(|inode| {
            inode.xattrs.local.iter().any(|xattr| {
                xattr.prefix == format::XATTR_INDEX_POSIX_ACL_ACCESS
                    || xattr.prefix == format::XATTR_INDEX_POSIX_ACL_DEFAULT
            })
        });
        if has_acl {
            format::COMPOSEFS_FLAGS_HAS_ACL.get()
        } else {
            0
        }
    } else {
        0
    };

    let xattrs = share_xattrs(&mut inodes);
    let build_time = opts
        .build_time
        .unwrap_or_else(|| calculate_min_mtime(&inodes));

    fixup_data_blocks(&mut inodes, opts, build_time);

    (inodes, xattrs, build_time, header_flags, has_chunked_files)
}

/// Creates a composefs EROFS metadata image (composefs header, CAS redirects,
/// superblock checksum, and compact inodes when eligible).
pub fn mkfs_erofs<ObjectID: FsVerityHashValue>(fs: &ValidatedFileSystem<ObjectID>) -> Box<[u8]> {
    mkfs_erofs_with_options(fs, &ErofsOptions::composefs(RedirectMode::Cas))
}

/// Creates a composefs EROFS image with an explicit [`RedirectMode`] (`Cas` or `Native`).
pub fn mkfs_erofs_with_redirect<ObjectID: FsVerityHashValue>(
    fs: &ValidatedFileSystem<ObjectID>,
    redirect: RedirectMode,
) -> Box<[u8]> {
    mkfs_erofs_with_options(fs, &ErofsOptions::composefs(redirect))
}

/// Creates an EROFS filesystem image controlled by explicit [`ErofsOptions`].
pub fn mkfs_erofs_with_options<ObjectID: FsVerityHashValue>(
    fs: &ValidatedFileSystem<ObjectID>,
    opts: &ErofsOptions,
) -> Box<[u8]> {
    mkfs_erofs_inner(
        &fs.0,
        opts,
        #[cfg(test)]
        None,
    )
}

/// Internal two-pass EROFS image generator shared by all public entry points.
pub(crate) fn mkfs_erofs_inner<ObjectID: FsVerityHashValue>(
    fs: &tree::FileSystem<ObjectID>,
    opts: &ErofsOptions,
    #[cfg(test)] faults: Option<WriterFaults>,
) -> Box<[u8]> {
    let (inodes, xattrs, build_time, header_flags, has_chunked_files) =
        prepare_erofs_inodes(fs, opts);

    let mut ctx = WriteContext {
        build_time,
        uuid: opts.uuid,
        volume_name: opts.volume_name,
        sb_checksum: opts.sb_checksum,
        compact_inodes: opts.compact_inodes,
        composefs_header: opts.composefs_header,
        header_flags,
        has_shared_xattrs: !xattrs.is_empty(),
        has_chunked_files,
        #[cfg(test)]
        faults,
    };

    // First pass: determine the layout.
    let mut first_pass = FirstPass::default();
    write_erofs(&mut first_pass, &inodes, &xattrs, &mut ctx);

    // Switch fault injector to replay mode so the second pass makes identical choices.
    #[cfg(test)]
    if let Some(ref mut f) = ctx.faults {
        f.start_replay();
    }

    // Second pass: emit the actual bytes.
    let mut second_pass = SecondPass {
        output: vec![],
        layout: first_pass.layout,
    };
    write_erofs(&mut second_pass, &inodes, &xattrs, &mut ctx);

    if opts.sb_checksum {
        let csum = format::erofs_superblock_checksum(&second_pass.output, format::BLOCK_BITS)
            .expect("EROFS image must contain at least one full block");
        let csum_off = format::EROFS_SUPER_OFFSET + 4;
        second_pass.output[csum_off..csum_off + 4].copy_from_slice(&csum.to_le_bytes());
    }

    second_pass.output.into_boxed_slice()
}

/// Test-only: write an EROFS image with fault injection.
#[cfg(test)]
pub(crate) fn mkfs_erofs_with_faults<ObjectID: FsVerityHashValue>(
    fs: &ValidatedFileSystem<ObjectID>,
    opts: &ErofsOptions,
    faults: WriterFaults,
) -> Box<[u8]> {
    mkfs_erofs_inner(&fs.0, opts, Some(faults))
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, ffi::OsStr};

    use super::{ErofsOptions, RedirectMode, ValidatedFileSystem, compute_chunk_format, mkfs_erofs_with_options, mkfs_erofs_with_redirect};
    use crate::{
        erofs::{
            format,
            reader::{DirectoryBlock, Image, InodeOps, InodeType, collect_objects, erofs_to_filesystem},
        },
        fsverity::{FsVerityHashValue, Sha256HashValue},
        generic_tree::{Directory, Inode, LeafContent, Stat},
        tree::{FileSystem, RegularFile},
    };
    use zerocopy::FromBytes;

    fn test_stat(mode: u32) -> Stat {
        Stat {
            st_mode: mode,
            st_uid: 0,
            st_gid: 0,
            st_mtim_sec: 1000,
            st_mtim_nsec: 0,
            xattrs: BTreeMap::new(),
        }
    }

    /// Unit tests for `compute_chunk_format` with boundary values.
    #[test]
    fn test_compute_chunk_format_boundary_values() {
        assert_eq!(compute_chunk_format(1), 0, "size=1");
        assert_eq!(compute_chunk_format(2), 0, "size=2");
        assert_eq!(compute_chunk_format(4096), 0, "size=4096");
        assert_eq!(compute_chunk_format(4097), 1, "size=4097");
        assert_eq!(compute_chunk_format(1 << 20), 8, "size=1<<20");
        assert_eq!(compute_chunk_format((1 << 20) + 1), 9, "size=(1<<20)+1");
    }

    #[test]
    fn test_erofs_options_volume_name_validation() {
        let ok = ErofsOptions::default().with_volume_name("1234567890123456").unwrap();
        assert_eq!(&ok.volume_name, b"1234567890123456");

        let short = ErofsOptions::default().with_volume_name("nix-cfs").unwrap();
        assert_eq!(&short.volume_name[..8], b"nix-cfs\0");

        assert!(ErofsOptions::default().with_volume_name("12345678901234567").is_err());
        assert!(ErofsOptions::default().with_volume_name("bad\0name").is_err());
    }

    #[test]
    fn test_pure_kernel_erofs_options_and_metadata() {
        let mut root_stat = test_stat(0o755);
        root_stat.xattrs.insert(
            Box::from(OsStr::new("lustre.lov")),
            Box::from(b"val".as_slice()),
        );
        let mut fs = FileSystem::<Sha256HashValue>::new(root_stat);
        let mut fstat = test_stat(0o644);
        fstat.st_mtim_nsec = 123_456_789;
        let fid = fs.push_leaf(fstat, LeafContent::Regular(RegularFile::Inline(Box::from(b"hello".as_slice()))));
        fs.root.insert(OsStr::new("hello.txt"), Inode::leaf(fid));

        let uuid = [0x11u8; 16];
        let opts = ErofsOptions::default()
            .with_uuid(uuid)
            .with_volume_name("pure-erofs")
            .unwrap()
            .with_build_time(2000, 42)
            .with_compact_inodes(false);
        let validated = ValidatedFileSystem::new(fs).unwrap();
        let bytes = mkfs_erofs_with_options(&validated, &opts);

        // No ComposefsHeader: first 1024 bytes are zeroed.
        assert!(bytes[..1024].iter().all(|&b| b == 0));

        let img = Image::open(&bytes).unwrap().validate_erofs().unwrap();
        assert!(img.composefs_header().is_none());
        assert_eq!(img.uuid(), uuid);
        assert_eq!(&img.superblock().volume_name[..10], b"pure-erofs");
        assert_eq!(img.sb.build_time.get(), 2000);
        assert_eq!(img.sb.build_time_nsec.get(), 42);
        assert_eq!(img.sb.feature_incompat.get(), 0);
        assert_ne!(img.sb.feature_compat.get() & format::FEATURE_COMPAT_SB_CHKSUM, 0);
        img.verify_superblock_checksum().unwrap();

        // compact_inodes=false forces ExtendedInode even when fields fit.
        let root_inode = img.root().unwrap();
        assert!(matches!(root_inode, InodeType::Extended(_)));

        // lustre.* xattr uses kernel prefix index 5 (not fallback 0).
        let xattrs = root_inode.xattrs().unwrap().unwrap();
        let mut local = xattrs.local().unwrap();
        let lustre = local.next().unwrap().unwrap();
        assert_eq!(lustre.header.name_index, format::XATTR_INDEX_LUSTRE);
        assert_eq!(lustre.suffix().unwrap(), b"lov");
        assert_eq!(lustre.value().unwrap(), b"val");
    }

    #[test]
    fn test_embedded_multiblock_regular_file_boundaries() {
        let sizes = [0usize, 1, 64, 2048, 2049, 4096, 4097, 6144, 6145, 10_000];
        let mut fs = FileSystem::<Sha256HashValue>::new(test_stat(0o755));
        let mut expected: BTreeMap<String, Vec<u8>> = BTreeMap::new();

        for &sz in &sizes {
            let name = format!("file_{sz}");
            let data: Vec<u8> = (0..sz).map(|i| ((i * 31 + sz) & 0xff) as u8).collect();
            expected.insert(name.clone(), data.clone());
            let id = fs.push_leaf(
                test_stat(0o644),
                LeafContent::Regular(RegularFile::Inline(data.into_boxed_slice())),
            );
            fs.root.insert(OsStr::new(&name), Inode::leaf(id));
        }

        let validated = ValidatedFileSystem::new(fs).unwrap();
        let img_bytes = mkfs_erofs_with_options(&validated, &ErofsOptions::default());
        let img = Image::open(&img_bytes).unwrap().validate_erofs().unwrap();
        img.fsck_metadata().unwrap();

        for (name, exp_data) in &expected {
            let nid = img
                .lookup_path(std::path::Path::new(name))
                .unwrap()
                .expect("file must exist");
            let inode = img.inode(nid).unwrap();
            let got = img.read_file_data(&inode).unwrap();
            assert_eq!(&got, exp_data, "mismatch for {name}");
        }

        let rt = erofs_to_filesystem::<Sha256HashValue>(&img_bytes).unwrap();
        for (name, exp_data) in &expected {
            let lid = rt.root.leaf_id(OsStr::new(name)).unwrap();
            match &rt.leaf(lid).content {
                LeafContent::Regular(RegularFile::Inline(data)) => {
                    assert_eq!(data.as_ref(), exp_data.as_slice(), "round-trip {name}");
                }
                other => panic!("expected inline for {name}, got {other:?}"),
            }
        }
    }

    #[test]
    fn test_native_redirect_erofs_deterministic_and_deduped() {
        let digest_dup = Sha256HashValue::from_hex(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        .unwrap();
        let digest_unique = Sha256HashValue::from_hex(
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        )
        .unwrap();

        let build_tree = || {
            let mut fs = FileSystem::<Sha256HashValue>::new(test_stat(0o755));

            let dup_id = fs.push_leaf(
                test_stat(0o755),
                LeafContent::Regular(RegularFile::External(digest_dup.clone(), 4096)),
            );
            let mut dir_a = Directory::new(test_stat(0o755));
            dir_a.insert(OsStr::new("dup"), Inode::leaf(dup_id));
            fs.root.insert(OsStr::new("a"), Inode::Directory(Box::new(dir_a)));

            let mut dir_bin = Directory::new(test_stat(0o755));
            let app_id = fs.push_leaf(
                test_stat(0o755),
                LeafContent::Regular(RegularFile::External(digest_unique.clone(), 4096)),
            );
            let link_id = fs.push_leaf(
                test_stat(0o777),
                LeafContent::Symlink(Box::from(OsStr::new("app"))),
            );
            dir_bin.insert(OsStr::new("app"), Inode::leaf(app_id));
            dir_bin.insert(OsStr::new("link"), Inode::leaf(link_id));
            fs.root.insert(OsStr::new("bin"), Inode::Directory(Box::new(dir_bin)));

            let mut dir_etc = Directory::new(test_stat(0o755));
            let tiny_id = fs.push_leaf(
                test_stat(0o644),
                LeafContent::Regular(RegularFile::Inline(Box::from(b"hello".as_slice()))),
            );
            dir_etc.insert(OsStr::new("tiny"), Inode::leaf(tiny_id));
            fs.root.insert(OsStr::new("etc"), Inode::Directory(Box::new(dir_etc)));

            let mut dir_z = Directory::new(test_stat(0o755));
            let dup_copy_id = fs.push_leaf(
                test_stat(0o755),
                LeafContent::Regular(RegularFile::External(digest_dup.clone(), 4096)),
            );
            dir_z.insert(OsStr::new("dup-copy"), Inode::leaf(dup_copy_id));
            dir_z.insert(OsStr::new("dup-hardlink"), Inode::leaf(dup_id));
            fs.root.insert(OsStr::new("z"), Inode::Directory(Box::new(dir_z)));

            ValidatedFileSystem::new(fs).unwrap()
        };

        let fs1 = build_tree();
        let fs2 = build_tree();

        let img1 = mkfs_erofs_with_redirect(&fs1, RedirectMode::Native);
        let img2 = mkfs_erofs_with_redirect(&fs2, RedirectMode::Native);
        assert_eq!(img1, img2, "native-redirect EROFS output must be deterministic");

        let parsed = Image::open(&img1).unwrap().restrict_to_composefs().unwrap();
        parsed.fsck_metadata().unwrap();

        let objs = collect_objects::<Sha256HashValue>(&img1).unwrap();
        assert_eq!(objs.len(), 2);
        assert!(objs.contains(&digest_dup));
        assert!(objs.contains(&digest_unique));

        let rt = erofs_to_filesystem::<Sha256HashValue>(&img1).unwrap();
        let etc_dir = rt.root.get_directory(OsStr::new("etc")).unwrap();
        let tiny_id = match etc_dir.entries.get(OsStr::new("tiny")).unwrap() {
            crate::generic_tree::Inode::Leaf(id, _) => *id,
            _ => panic!("expected leaf"),
        };
        assert!(matches!(
            &rt.leaf(tiny_id).content,
            LeafContent::Regular(RegularFile::Inline(data)) if data.as_ref() == b"hello"
        ));

        let extract_redirect = |inode: &InodeType| -> Option<Vec<u8>> {
            let xattrs = inode.xattrs().unwrap()?;
            for id in xattrs.shared().unwrap() {
                let x = parsed.shared_xattr(id.get()).unwrap();
                if x.header.name_index == 4 && x.suffix().unwrap() == b"overlay.redirect" {
                    return Some(x.value().unwrap().to_vec());
                }
            }
            for x in xattrs.local().unwrap() {
                let x = x.unwrap();
                if x.header.name_index == 4 && x.suffix().unwrap() == b"overlay.redirect" {
                    return Some(x.value().unwrap().to_vec());
                }
            }
            None
        };
        let find_child = |dir_inode: &InodeType, target: &[u8]| {
            if let Ok(blocks) = parsed.inode_blocks(dir_inode) {
                for blkid in blocks {
                    for e in parsed.directory_block(blkid).unwrap().entries().unwrap() {
                        let e = e.unwrap();
                        if e.name == target {
                            return Some(e.nid());
                        }
                    }
                }
            }
            if let Some(inline) = dir_inode.inline() {
                let block = DirectoryBlock::ref_from_bytes(inline).unwrap();
                for e in block.entries().unwrap() {
                    let e = e.unwrap();
                    if e.name == target {
                        return Some(e.nid());
                    }
                }
            }
            None
        };

        let root_inode = parsed.inode(parsed.sb.root_nid.get() as u64).unwrap();
        let z_inode = parsed.inode(find_child(&root_inode, b"z").unwrap()).unwrap();
        let z_copy_inode = parsed.inode(find_child(&z_inode, b"dup-copy").unwrap()).unwrap();
        let redirect_z_copy = extract_redirect(&z_copy_inode);
        let bin_inode = parsed.inode(find_child(&root_inode, b"bin").unwrap()).unwrap();
        let bin_app_inode = parsed.inode(find_child(&bin_inode, b"app").unwrap()).unwrap();
        let redirect_bin_app = extract_redirect(&bin_app_inode);

        assert_eq!(redirect_z_copy.as_deref(), Some(b"/a/dup".as_slice()));
        assert_eq!(redirect_bin_app.as_deref(), Some(b"/bin/app".as_slice()));
    }
}
