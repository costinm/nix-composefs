//! EROFS image reading and parsing functionality.
//!
//! This module provides safe parsing and navigation of EROFS filesystem
//! images, including inode traversal, directory reading, and object
//! reference collection for garbage collection.

use core::mem::size_of;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::ffi::OsStr;
use std::ops::Range;
use std::os::unix::ffi::OsStrExt;

use anyhow::Context;
use thiserror::Error;
use zerocopy::{FromBytes, Immutable, KnownLayout, little_endian::U32};

use super::{
    composefs::OverlayMetacopy,
    format::{
        self, BLOCK_BITS, COMPOSEFS_MAGIC, COMPOSEFS_VERSION, COMPOSEFS_VERSION_V0,
        COMPOSEFS_VERSION_V1, CompactInodeHeader, ComposefsHeader, DataLayout,
        DirectoryEntryHeader, EROFS_SUPER_OFFSET, ExtendedInodeHeader, InodeXAttrHeader,
        MAGIC_V1, ModeField, S_IFBLK, S_IFCHR, S_IFIFO, S_IFLNK, S_IFMT, S_IFREG, S_IFSOCK,
        Superblock, VERSION, XATTR_PREFIXES, XAttrHeader,
    },
};
use crate::fsverity::{FsVerityHashValue, Sha256HashValue};
use crate::generic_tree::LeafId;
use crate::tree;

/// Rounds up a value to the nearest multiple of `to`
pub fn round_up(n: usize, to: usize) -> usize {
    (n + to - 1) & !(to - 1)
}

/// Common interface for accessing inode header fields across different layouts
pub trait InodeHeader {
    /// Returns the data layout method used by this inode
    fn data_layout(&self) -> Result<DataLayout, ErofsReaderError>;
    /// Returns the extended attribute inode count
    fn xattr_icount(&self) -> u16;
    /// Returns the file mode
    fn mode(&self) -> ModeField;
    /// Returns the file size in bytes
    fn size(&self) -> u64;
    /// Returns the union field value (block address, device number, etc.)
    fn u(&self) -> u32;
    /// Returns the number of hard links
    fn nlink(&self) -> u32;

    /// Returns the device number (alias for u())
    fn rdev(&self) -> u32 {
        self.u()
    }

    /// Returns true if this inode is a whiteout entry (character device with rdev == 0).
    fn is_whiteout(&self) -> bool {
        let mode = self.mode().0.get();
        (mode & S_IFMT == S_IFCHR) && (self.rdev() == 0)
    }

    /// Calculates the number of additional bytes after the header
    fn additional_bytes(&self, blkszbits: u8) -> Result<usize, ErofsReaderError> {
        let block_size: usize = 1usize
            .checked_shl(blkszbits.into())
            .ok_or_else(|| ErofsReaderError::InvalidImage("blkszbits overflow".into()))?;
        let data_layout = self.data_layout()?;
        Ok(self.xattr_size()
            + match data_layout {
                DataLayout::FlatPlain => 0,
                DataLayout::FlatInline => {
                    let size = usize::try_from(self.size()).map_err(|_| {
                        ErofsReaderError::InvalidImage("inode size too large for platform".into())
                    })?;
                    size % block_size
                }
                DataLayout::ChunkBased => {
                    let size = self.size();
                    if size == 0 {
                        0
                    } else {
                        let fmt = self.u();
                        let unit: usize = if fmt & 0x20 != 0 { 8 } else { 4 };
                        let chunkbits = u32::from(blkszbits) + (fmt & 0x1f);
                        let chunks = if chunkbits >= 64 {
                            1
                        } else {
                            size.div_ceil(1u64 << chunkbits)
                        };
                        let max_inline_chunks = (block_size / unit) as u64;
                        if chunks > max_inline_chunks {
                            0
                        } else {
                            (chunks as usize) * unit
                        }
                    }
                }
            })
    }

    /// Calculates the size of the extended attributes section
    fn xattr_size(&self) -> usize {
        match self.xattr_icount() {
            0 => 0,
            n => (n as usize - 1) * 4 + 12,
        }
    }
}

impl InodeHeader for ExtendedInodeHeader {
    fn data_layout(&self) -> Result<DataLayout, ErofsReaderError> {
        self.format.try_into().map_err(|_| {
            ErofsReaderError::InvalidImage("invalid data layout in inode format".into())
        })
    }

    fn xattr_icount(&self) -> u16 {
        self.xattr_icount.get()
    }

    fn mode(&self) -> ModeField {
        self.mode
    }

    fn size(&self) -> u64 {
        self.size.get()
    }

    fn u(&self) -> u32 {
        self.u.get()
    }

    fn nlink(&self) -> u32 {
        self.nlink.get()
    }
}

impl InodeHeader for CompactInodeHeader {
    fn data_layout(&self) -> Result<DataLayout, ErofsReaderError> {
        self.format.try_into().map_err(|_| {
            ErofsReaderError::InvalidImage("invalid data layout in inode format".into())
        })
    }

    fn xattr_icount(&self) -> u16 {
        self.xattr_icount.get()
    }

    fn mode(&self) -> ModeField {
        self.mode
    }

    fn size(&self) -> u64 {
        self.size.get() as u64
    }

    fn u(&self) -> u32 {
        self.u.get()
    }

    fn nlink(&self) -> u32 {
        self.nlink.get().into()
    }
}

/// Extended attribute entry with header and variable-length data
#[repr(C)]
#[derive(Debug, FromBytes, Immutable, KnownLayout)]
pub struct XAttr {
    /// Extended attribute header
    pub header: XAttrHeader,
    /// Variable-length data containing name suffix and value
    pub data: [u8],
}

/// Inode structure with header and variable-length data
#[repr(C)]
#[derive(Debug, FromBytes, Immutable, KnownLayout)]
pub struct Inode<Header: InodeHeader> {
    /// Inode header (compact or extended)
    pub header: Header,
    /// Variable-length data containing xattrs and inline content
    pub data: [u8],
}

/// Extended attributes section of an inode
#[repr(C)]
#[derive(Debug, FromBytes, Immutable, KnownLayout)]
pub struct InodeXAttrs {
    /// Extended attributes header
    pub header: InodeXAttrHeader,
    /// Variable-length data containing shared xattr refs and local xattrs
    pub data: [u8],
}

impl XAttrHeader {
    /// Calculates the total size of this xattr including padding
    pub fn calculate_n_elems(&self) -> usize {
        round_up(self.name_len as usize + self.value_size.get() as usize, 4)
    }
}

impl XAttr {
    /// Parses an xattr from a byte slice, returning the xattr and remaining bytes
    pub fn from_prefix(data: &[u8]) -> Result<(&XAttr, &[u8]), ErofsReaderError> {
        let header =
            XAttrHeader::ref_from_bytes(data.get(..4).ok_or(ErofsReaderError::OutOfBounds)?)
                .map_err(|_| ErofsReaderError::OutOfBounds)?;
        Self::ref_from_prefix_with_elems(data, header.calculate_n_elems())
            .map_err(|_| ErofsReaderError::OutOfBounds)
    }

    /// Returns the attribute name suffix
    pub fn suffix(&self) -> Result<&[u8], ErofsReaderError> {
        self.data
            .get(..self.header.name_len as usize)
            .ok_or(ErofsReaderError::OutOfBounds)
    }

    /// Returns the attribute value
    pub fn value(&self) -> Result<&[u8], ErofsReaderError> {
        let name_len = self.header.name_len as usize;
        let value_size = self.header.value_size.get() as usize;
        self.data
            .get(name_len..name_len + value_size)
            .ok_or(ErofsReaderError::OutOfBounds)
    }

    /// Returns the padding bytes after the value
    pub fn padding(&self) -> Result<&[u8], ErofsReaderError> {
        let end = self.header.name_len as usize + self.header.value_size.get() as usize;
        self.data.get(end..).ok_or(ErofsReaderError::OutOfBounds)
    }
}

/// Operations on inode data
pub trait InodeOps {
    /// Returns the extended attributes section if present
    fn xattrs(&self) -> Result<Option<&InodeXAttrs>, ErofsReaderError>;
    /// Returns the inline data portion
    fn inline(&self) -> Option<&[u8]>;
    /// Returns the raw range of block IDs used by this inode without
    /// validating against the image size.
    ///
    /// Callers that iterate blocks should prefer [`Image::inode_blocks`] which
    /// validates the range.
    fn raw_blocks(&self, blkszbits: u8) -> Result<Range<u64>, ErofsReaderError>;
}

impl<Header: InodeHeader> InodeHeader for &Inode<Header> {
    fn data_layout(&self) -> Result<DataLayout, ErofsReaderError> {
        self.header.data_layout()
    }

    fn xattr_icount(&self) -> u16 {
        self.header.xattr_icount()
    }

    fn mode(&self) -> ModeField {
        self.header.mode()
    }

    fn size(&self) -> u64 {
        self.header.size()
    }

    fn u(&self) -> u32 {
        self.header.u()
    }

    fn nlink(&self) -> u32 {
        self.header.nlink()
    }
}

impl<Header: InodeHeader> InodeOps for &Inode<Header> {
    fn xattrs(&self) -> Result<Option<&InodeXAttrs>, ErofsReaderError> {
        match self.header.xattr_size() {
            0 => Ok(None),
            n => {
                let data = self.data.get(..n).ok_or(ErofsReaderError::OutOfBounds)?;
                Ok(Some(
                    InodeXAttrs::ref_from_bytes(data).map_err(|_| ErofsReaderError::OutOfBounds)?,
                ))
            }
        }
    }

    fn inline(&self) -> Option<&[u8]> {
        let data = self.data.get(self.header.xattr_size()..)?;

        if data.is_empty() {
            return None;
        }

        Some(data)
    }

    fn raw_blocks(&self, blkszbits: u8) -> Result<Range<u64>, ErofsReaderError> {
        let size = self.header.size();
        let block_size: u64 = 1u64
            .checked_shl(blkszbits.into())
            .ok_or_else(|| ErofsReaderError::InvalidImage("blkszbits overflow".into()))?;
        let start = self.header.u() as u64;
        let data_layout = self.header.data_layout()?;

        Ok(match data_layout {
            DataLayout::FlatPlain => Range {
                start,
                end: start
                    .checked_add(size.div_ceil(block_size))
                    .ok_or_else(|| ErofsReaderError::InvalidImage("block range overflow".into()))?,
            },
            DataLayout::FlatInline => Range {
                start,
                end: start
                    .checked_add(size / block_size)
                    .ok_or_else(|| ErofsReaderError::InvalidImage("block range overflow".into()))?,
            },
            DataLayout::ChunkBased => Range { start, end: start },
        })
    }
}

// this lets us avoid returning Box<dyn InodeOp> from Image.inode()
// but ... wow.
/// Inode type enum allowing static dispatch for different header layouts
#[derive(Debug)]
pub enum InodeType<'img> {
    /// Compact inode with 32-byte header
    Compact(&'img Inode<CompactInodeHeader>),
    /// Extended inode with 64-byte header
    Extended(&'img Inode<ExtendedInodeHeader>),
}

impl InodeHeader for InodeType<'_> {
    fn u(&self) -> u32 {
        match self {
            Self::Compact(inode) => inode.u(),
            Self::Extended(inode) => inode.u(),
        }
    }

    fn size(&self) -> u64 {
        match self {
            Self::Compact(inode) => inode.size(),
            Self::Extended(inode) => inode.size(),
        }
    }

    fn xattr_icount(&self) -> u16 {
        match self {
            Self::Compact(inode) => inode.xattr_icount(),
            Self::Extended(inode) => inode.xattr_icount(),
        }
    }

    fn data_layout(&self) -> Result<DataLayout, ErofsReaderError> {
        match self {
            Self::Compact(inode) => inode.data_layout(),
            Self::Extended(inode) => inode.data_layout(),
        }
    }

    fn mode(&self) -> ModeField {
        match self {
            Self::Compact(inode) => inode.mode(),
            Self::Extended(inode) => inode.mode(),
        }
    }

    fn nlink(&self) -> u32 {
        match self {
            Self::Compact(inode) => inode.nlink(),
            Self::Extended(inode) => inode.nlink(),
        }
    }
}

impl InodeOps for InodeType<'_> {
    fn xattrs(&self) -> Result<Option<&InodeXAttrs>, ErofsReaderError> {
        match self {
            Self::Compact(inode) => inode.xattrs(),
            Self::Extended(inode) => inode.xattrs(),
        }
    }

    fn inline(&self) -> Option<&[u8]> {
        match self {
            Self::Compact(inode) => inode.inline(),
            Self::Extended(inode) => inode.inline(),
        }
    }

    fn raw_blocks(&self, blkszbits: u8) -> Result<Range<u64>, ErofsReaderError> {
        match self {
            Self::Compact(inode) => inode.raw_blocks(blkszbits),
            Self::Extended(inode) => inode.raw_blocks(blkszbits),
        }
    }
}

/// Parsed EROFS image with references to key structures
#[derive(Debug)]
pub struct Image<'i> {
    /// Raw image bytes
    pub image: &'i [u8],
    /// Composefs header
    pub header: &'i ComposefsHeader,
    /// Block size in bits
    pub blkszbits: u8,
    /// Block size in bytes
    pub block_size: usize,
    /// Superblock
    pub sb: &'i Superblock,
    /// Inode metadata region
    pub inodes: &'i [u8],
    /// Extended attributes region
    pub xattrs: &'i [u8],
}

/// Default maximum image size (1 GiB). Composefs images are metadata-only
/// and should never approach this in practice.
pub const DEFAULT_MAX_IMAGE_SIZE: usize = 1 << 30;

impl<'img> Image<'img> {
    /// Opens an EROFS image from raw bytes, rejecting images larger than
    /// [`DEFAULT_MAX_IMAGE_SIZE`].
    pub fn open(image: &'img [u8]) -> Result<Self, ErofsReaderError> {
        Self::open_max_size(image, DEFAULT_MAX_IMAGE_SIZE)
    }

    /// Opens an EROFS image with a caller-specified maximum size.
    pub fn open_max_size(image: &'img [u8], max_size: usize) -> Result<Self, ErofsReaderError> {
        if image.len() > max_size {
            return Err(ErofsReaderError::InvalidImage(format!(
                "image size {} exceeds maximum {max_size}",
                image.len(),
            )));
        }
        let header = ComposefsHeader::ref_from_prefix(image)
            .map_err(|_| ErofsReaderError::InvalidImage("cannot parse header".into()))?
            .0;
        let sb_data = image.get(EROFS_SUPER_OFFSET..).ok_or_else(|| {
            ErofsReaderError::InvalidImage("image too small for superblock".into())
        })?;
        let sb = Superblock::ref_from_prefix(sb_data)
            .map_err(|_| ErofsReaderError::InvalidImage("cannot parse superblock".into()))?
            .0;
        if sb.magic != MAGIC_V1 {
            return Err(ErofsReaderError::InvalidImage(format!(
                "bad EROFS magic: expected {:#x}, got {:#x}",
                MAGIC_V1.get(),
                sb.magic.get(),
            )));
        }
        let blkszbits = sb.blkszbits;
        if !(9..=16).contains(&blkszbits) {
            return Err(ErofsReaderError::InvalidImage(format!(
                "unsupported blkszbits {blkszbits} (expected 9..=16)",
            )));
        }
        let block_size = 1usize << blkszbits;
        let inodes_start = (sb.meta_blkaddr.get() as usize)
            .checked_mul(block_size)
            .ok_or(ErofsReaderError::OutOfBounds)?;
        let xattrs_start = (sb.xattr_blkaddr.get() as usize)
            .checked_mul(block_size)
            .ok_or(ErofsReaderError::OutOfBounds)?;
        let inodes = image
            .get(inodes_start..)
            .ok_or(ErofsReaderError::OutOfBounds)?;
        let xattrs = image
            .get(xattrs_start..)
            .ok_or(ErofsReaderError::OutOfBounds)?;
        Ok(Image {
            image,
            header,
            blkszbits,
            block_size,
            sb,
            inodes,
            xattrs,
        })
    }

    /// Returns the EROFS superblock.
    pub fn superblock(&self) -> &'img Superblock {
        self.sb
    }

    /// Returns the composefs header if one is present at byte offset 0.
    pub fn composefs_header(&self) -> Option<&'img ComposefsHeader> {
        (self.header.magic == COMPOSEFS_MAGIC).then_some(self.header)
    }

    /// Returns the 16-byte filesystem UUID from the superblock.
    pub fn uuid(&self) -> [u8; 16] {
        self.sb.uuid
    }

    /// Verifies the superblock CRC32C checksum when `FEATURE_COMPAT_SB_CHKSUM` is set.
    pub fn verify_superblock_checksum(&self) -> Result<(), ErofsReaderError> {
        if self.sb.feature_compat.get() & format::FEATURE_COMPAT_SB_CHKSUM != 0 {
            let expected = self.sb.checksum.get();
            let actual =
                format::erofs_superblock_checksum(self.image, self.blkszbits).ok_or_else(|| {
                    ErofsReaderError::InvalidImage(
                        "image too short for superblock checksum verification".into(),
                    )
                })?;
            if actual != expected {
                return Err(ErofsReaderError::InvalidImage(format!(
                    "bad superblock checksum: expected {expected:#010x}, computed {actual:#010x}",
                )));
            }
        }
        Ok(())
    }

    /// Validates that this EROFS image uses only features supported by our pure-Rust reader
    /// (uncompressed EROFS with optional `CHUNKED_FILE`, plus superblock CRC32C verification).
    ///
    /// Unlike [`Self::restrict_to_composefs`], this accepts standard kernel EROFS images
    /// without requiring a composefs header.
    pub fn validate_erofs(self) -> Result<Self, ErofsReaderError> {
        let incompat = self.sb.feature_incompat.get();
        let unsupported_incompat = incompat & !format::FEATURE_INCOMPAT_CHUNKED_FILE;
        if unsupported_incompat != 0 {
            return Err(ErofsReaderError::InvalidImage(format!(
                "unsupported feature_incompat flags: {unsupported_incompat:#x}",
            )));
        }
        if self.sb.available_compr_algs.get() != 0 {
            return Err(ErofsReaderError::InvalidImage(
                "EROFS compression is not supported".into(),
            ));
        }
        if self.sb.extra_devices.get() != 0 {
            return Err(ErofsReaderError::InvalidImage(format!(
                "EROFS multi-device is not supported (extra_devices={})",
                self.sb.extra_devices.get(),
            )));
        }
        if self.sb.packed_nid.get() != 0 {
            return Err(ErofsReaderError::InvalidImage(format!(
                "EROFS packed inodes are not supported (packed_nid={})",
                self.sb.packed_nid.get(),
            )));
        }
        if self.sb.xattr_prefix_count != 0 {
            return Err(ErofsReaderError::InvalidImage(format!(
                "EROFS long xattr prefixes are not supported (count={})",
                self.sb.xattr_prefix_count,
            )));
        }
        self.verify_superblock_checksum()?;
        Ok(self)
    }

    /// Validates the composefs header, legacy composefs invariants (`blkszbits == 12`,
    /// `meta_blkaddr == 0`, `extslots == 0`, no unsupported features), and superblock
    /// checksum when present.
    pub fn restrict_to_composefs(self) -> Result<Self, ErofsReaderError> {
        // Validate composefs header
        if self.header.magic != COMPOSEFS_MAGIC {
            return Err(ErofsReaderError::InvalidImage(format!(
                "bad composefs magic: expected {:#x}, got {:#x}",
                COMPOSEFS_MAGIC.get(),
                self.header.magic.get(),
            )));
        }
        if self.header.version != VERSION {
            return Err(ErofsReaderError::InvalidImage(format!(
                "bad EROFS format version in composefs header: expected {}, got {}",
                VERSION.get(),
                self.header.version.get(),
            )));
        }
        let cv = self.header.composefs_version.get();
        if cv != COMPOSEFS_VERSION.get()
            && cv != COMPOSEFS_VERSION_V1.get()
            && cv != COMPOSEFS_VERSION_V0.get()
        {
            return Err(ErofsReaderError::InvalidImage(format!(
                "unknown composefs_version {cv} (expected 0, 1, or {})",
                COMPOSEFS_VERSION.get(),
            )));
        }

        if self.blkszbits != BLOCK_BITS {
            return Err(ErofsReaderError::InvalidImage(format!(
                "composefs requires blkszbits={BLOCK_BITS}, got {}",
                self.blkszbits,
            )));
        }

        // Reject unknown or unsupported feature_compat flags.
        let compat = self.sb.feature_compat.get();
        let unknown_compat = compat & !format::FEATURE_COMPAT_SUPPORTED;
        if unknown_compat != 0 {
            return Err(ErofsReaderError::InvalidImage(format!(
                "unsupported feature_compat flags: {unknown_compat:#x}",
            )));
        }

        // Reject all feature_incompat flags except CHUNKED_FILE (used for
        // external files).
        let incompat = self.sb.feature_incompat.get();
        let unsupported_incompat = incompat & !format::FEATURE_INCOMPAT_CHUNKED_FILE;
        if unsupported_incompat != 0 {
            return Err(ErofsReaderError::InvalidImage(format!(
                "unsupported feature_incompat flags: {unsupported_incompat:#x}",
            )));
        }

        if self.sb.available_compr_algs.get() != 0 {
            return Err(ErofsReaderError::InvalidImage(
                "composefs does not support compression".into(),
            ));
        }

        if self.sb.extra_devices.get() != 0 {
            return Err(ErofsReaderError::InvalidImage(format!(
                "composefs does not support multi-device (extra_devices={})",
                self.sb.extra_devices.get(),
            )));
        }

        if self.sb.extslots != 0 {
            return Err(ErofsReaderError::InvalidImage(format!(
                "composefs does not support extslots (extslots={})",
                self.sb.extslots,
            )));
        }

        if self.sb.packed_nid.get() != 0 {
            return Err(ErofsReaderError::InvalidImage(format!(
                "composefs does not support packed inodes (packed_nid={})",
                self.sb.packed_nid.get(),
            )));
        }

        if self.sb.meta_blkaddr.get() != 0 {
            return Err(ErofsReaderError::InvalidImage(format!(
                "composefs requires meta_blkaddr=0, got {}",
                self.sb.meta_blkaddr.get(),
            )));
        }

        if self.sb.xattr_prefix_count != 0 {
            return Err(ErofsReaderError::InvalidImage(format!(
                "composefs does not support custom xattr prefixes (count={})",
                self.sb.xattr_prefix_count,
            )));
        }

        self.verify_superblock_checksum()?;
        Ok(self)
    }

    /// Returns an inode by its ID
    pub fn inode(&self, id: u64) -> Result<InodeType<'_>, ErofsReaderError> {
        let offset = usize::try_from(id)
            .ok()
            .and_then(|id| id.checked_mul(32))
            .ok_or(ErofsReaderError::InvalidInode(id))?;
        let inode_data = self
            .inodes
            .get(offset..)
            .ok_or(ErofsReaderError::InvalidInode(id))?;
        let first_byte = *inode_data
            .first()
            .ok_or(ErofsReaderError::InvalidInode(id))?;
        if first_byte & 1 != 0 {
            let header = ExtendedInodeHeader::ref_from_bytes(
                inode_data
                    .get(..64)
                    .ok_or(ErofsReaderError::InvalidInode(id))?,
            )
            .map_err(|_| ErofsReaderError::InvalidInode(id))?;
            Ok(InodeType::Extended(
                Inode::<ExtendedInodeHeader>::ref_from_prefix_with_elems(
                    inode_data,
                    header.additional_bytes(self.blkszbits)?,
                )
                .map_err(|_| ErofsReaderError::InvalidInode(id))?
                .0,
            ))
        } else {
            let header = CompactInodeHeader::ref_from_bytes(
                inode_data
                    .get(..32)
                    .ok_or(ErofsReaderError::InvalidInode(id))?,
            )
            .map_err(|_| ErofsReaderError::InvalidInode(id))?;
            Ok(InodeType::Compact(
                Inode::<CompactInodeHeader>::ref_from_prefix_with_elems(
                    inode_data,
                    header.additional_bytes(self.blkszbits)?,
                )
                .map_err(|_| ErofsReaderError::InvalidInode(id))?
                .0,
            ))
        }
    }

    /// Returns a shared extended attribute by its ID
    pub fn shared_xattr(&self, id: u32) -> Result<&XAttr, ErofsReaderError> {
        let start = (id as usize)
            .checked_mul(4)
            .ok_or(ErofsReaderError::OutOfBounds)?;
        let xattr_data = self
            .xattrs
            .get(start..)
            .ok_or(ErofsReaderError::OutOfBounds)?;
        let header =
            XAttrHeader::ref_from_bytes(xattr_data.get(..4).ok_or(ErofsReaderError::OutOfBounds)?)
                .map_err(|_| ErofsReaderError::OutOfBounds)?;
        Ok(
            XAttr::ref_from_prefix_with_elems(xattr_data, header.calculate_n_elems())
                .map_err(|_| ErofsReaderError::OutOfBounds)?
                .0,
        )
    }

    /// Returns a data block by its ID
    /// Returns a byte slice of the image at `[offset, offset+len)`, validating
    /// that both the offset and the range lie within the image.
    ///
    /// This is the single choke point for all raw byte accesses derived from
    /// image fields (block addresses, xattr offsets, etc.).  All callers that
    /// compute `blkaddr * block_size + delta` should go through here rather
    /// than slicing `self.image` directly.
    pub fn image_slice(&self, offset: usize, len: usize) -> Result<&[u8], ErofsReaderError> {
        let end = offset
            .checked_add(len)
            .ok_or(ErofsReaderError::OutOfBounds)?;
        self.image
            .get(offset..end)
            .ok_or(ErofsReaderError::OutOfBounds)
    }

    /// Returns a block by its ID as a raw byte slice, validated against the image size.
    pub fn block(&self, id: u64) -> Result<&[u8], ErofsReaderError> {
        let start = usize::try_from(id)
            .ok()
            .and_then(|id| id.checked_mul(self.block_size))
            .ok_or(ErofsReaderError::OutOfBounds)?;
        self.image_slice(start, self.block_size)
    }

    /// Returns a data block by its ID as a DataBlock reference
    pub fn data_block(&self, id: u64) -> Result<&DataBlock, ErofsReaderError> {
        DataBlock::ref_from_bytes(self.block(id)?).map_err(|_| ErofsReaderError::OutOfBounds)
    }

    /// Returns a directory block by its ID
    pub fn directory_block(&self, id: u64) -> Result<&DirectoryBlock, ErofsReaderError> {
        DirectoryBlock::ref_from_bytes(self.block(id)?).map_err(|_| ErofsReaderError::OutOfBounds)
    }

    /// Returns the root directory inode
    pub fn root(&self) -> Result<InodeType<'_>, ErofsReaderError> {
        self.inode(self.sb.root_nid.get() as u64)
    }

    /// Returns the block range for an inode, validated against the image size.
    ///
    /// This prevents crafted images from producing astronomically large block
    /// ranges that would cause iteration timeouts.
    pub fn inode_blocks(&self, inode: &InodeType) -> Result<Range<u64>, ErofsReaderError> {
        // Non-ChunkBased inodes store all data within the image (inline or in data blocks),
        // so their size cannot exceed the image size. ChunkBased (external) files are exempt
        // because their size reflects the real file on the underlying fs.
        let layout = inode.data_layout()?;
        if !matches!(layout, DataLayout::ChunkBased) {
            let size = inode.size();
            if size > self.image.len() as u64 {
                return Err(ErofsReaderError::InvalidImage(format!(
                    "inode size {size} exceeds image size {}",
                    self.image.len(),
                )));
            }
        }
        let range = inode.raw_blocks(self.blkszbits)?;
        if !range.is_empty() {
            let max_block = (self.image.len() / self.block_size) as u64;
            if range.end > max_block {
                return Err(ErofsReaderError::InvalidImage(format!(
                    "inode block range {}..{} exceeds image ({max_block} blocks)",
                    range.start, range.end,
                )));
            }
        }
        Ok(range)
    }

    /// Performs a structural integrity check of the EROFS image metadata.
    ///
    /// Verifies the superblock CRC32C checksum (if `FEATURE_COMPAT_SB_CHKSUM`
    /// is enabled) and checks that no `FlatInline` symlink crosses a block
    /// boundary in a way older Linux kernels (< 6.12) reject with `EFSCORRUPTED`.
    pub fn fsck_metadata(&self) -> Result<(), ErofsReaderError> {
        self.verify_superblock_checksum()?;
        self.validate_inline_layout()
    }

    /// Validates that no `FlatInline` symlink inode has a block-boundary layout
    /// that Linux kernels < 6.12 would reject with `EFSCORRUPTED` (`EUCLEAN`).
    fn validate_inline_layout(&self) -> Result<(), ErofsReaderError> {
        let block_size = self.block_size as u64;

        let mut stack = vec![self.sb.root_nid.get() as u64];
        let mut visited = std::collections::HashSet::new();

        while let Some(nid) = stack.pop() {
            if !visited.insert(nid) {
                continue;
            }
            let inode = match self.inode(nid) {
                Ok(i) => i,
                Err(_) => continue,
            };

            if inode.mode().is_dir() {
                let mut child_nids: Vec<u64> = Vec::new();
                if let Some(inline) = inode.inline()
                    && let Ok(block) = DirectoryBlock::ref_from_bytes(inline)
                    && let Ok(entries) = block.entries()
                {
                    for entry in entries.flatten() {
                        let name = entry.name;
                        if name == b"." || name == b".." {
                            continue;
                        }
                        child_nids.push(entry.nid());
                    }
                }
                if let Ok(range) = self.inode_blocks(&inode) {
                    for blkid in range {
                        if let Ok(block) = self.directory_block(blkid)
                            && let Ok(entries) = block.entries()
                        {
                            for entry in entries.flatten() {
                                let name = entry.name;
                                if name == b"." || name == b".." {
                                    continue;
                                }
                                child_nids.push(entry.nid());
                            }
                        }
                    }
                }
                stack.extend(child_nids);
                continue;
            }

            let mode = inode.mode().0.get();
            if mode & S_IFMT != S_IFLNK {
                continue;
            }

            let layout = match inode.data_layout() {
                Ok(l) => l,
                Err(_) => continue,
            };
            if !matches!(layout, DataLayout::FlatInline) {
                continue;
            }

            let inline_size = inode.size() % block_size;
            if inline_size == 0 {
                continue;
            }

            let inode_offset = nid
                .checked_mul(32)
                .ok_or_else(|| ErofsReaderError::InvalidImage("nid overflow".into()))?;
            let inode_pos_in_block = inode_offset % block_size;

            let header_size: u64 = match &inode {
                InodeType::Compact(_) => size_of::<CompactInodeHeader>() as u64,
                InodeType::Extended(_) => size_of::<ExtendedInodeHeader>() as u64,
            };
            let xattr_size = inode.xattr_size() as u64;
            let inode_and_xattr_size = header_size.checked_add(xattr_size).ok_or_else(|| {
                ErofsReaderError::InvalidImage("inode+xattr size overflow".into())
            })?;

            let total = inode_pos_in_block
                .checked_add(inode_and_xattr_size)
                .and_then(|t| t.checked_add(inline_size))
                .ok_or_else(|| {
                    ErofsReaderError::InvalidImage("inline layout size overflow".into())
                })?;
            if total > block_size {
                return Err(ErofsReaderError::InvalidImage(format!(
                    "inode at nid {nid} (FlatInline symlink, inode_pos_in_block={inode_pos_in_block}, \
                     inode_and_xattr_size={inode_and_xattr_size}, inline_size={inline_size}) \
                     would trigger EUCLEAN on kernels older than 6.12: \
                     {inode_pos_in_block} + {inode_and_xattr_size} + {inline_size} = {total} > {block_size}"
                )));
            }
        }

        Ok(())
    }

    /// Finds a child directory entry by name within a directory inode.
    ///
    /// Returns the nid (inode number) of the child if found.
    pub fn find_child_nid(
        &self,
        parent_nid: u64,
        name: &[u8],
    ) -> Result<Option<u64>, ErofsReaderError> {
        let inode = self.inode(parent_nid)?;
        if let Some(inline) = inode.inline()
            && let Ok(block) = DirectoryBlock::ref_from_bytes(inline)
        {
            for entry in block.entries()? {
                let entry = entry?;
                if entry.name == name {
                    return Ok(Some(entry.nid()));
                }
            }
        }
        for blkid in self.inode_blocks(&inode)? {
            let block = self.directory_block(blkid)?;
            for entry in block.entries()? {
                let entry = entry?;
                if entry.name == name {
                    return Ok(Some(entry.nid()));
                }
            }
        }
        Ok(None)
    }

    /// Resolves a filesystem path inside the image to its inode number (nid).
    pub fn lookup_path(&self, path: &std::path::Path) -> Result<Option<u64>, ErofsReaderError> {
        use std::path::Component;
        let mut nid = self.sb.root_nid.get() as u64;
        for comp in path.components() {
            match comp {
                Component::RootDir | Component::CurDir => continue,
                Component::Normal(name) => {
                    let inode = self.inode(nid)?;
                    if !inode.mode().is_dir() {
                        return Ok(None);
                    }
                    match self.find_child_nid(nid, name.as_bytes())? {
                        Some(child) => nid = child,
                        None => return Ok(None),
                    }
                }
                Component::ParentDir => {
                    let inode = self.inode(nid)?;
                    if !inode.mode().is_dir() {
                        return Ok(None);
                    }
                    match self.find_child_nid(nid, b"..")? {
                        Some(parent) => nid = parent,
                        None => return Ok(None),
                    }
                }
                Component::Prefix(_) => return Ok(None),
            }
        }
        Ok(Some(nid))
    }

    /// Reads the raw content of a non-chunked inode (regular embedded file or symlink).
    pub fn read_file_data(&self, inode: &InodeType) -> Result<Vec<u8>, ErofsReaderError> {
        if matches!(inode.data_layout()?, DataLayout::ChunkBased) {
            return Err(ErofsReaderError::InvalidImage(
                "cannot read inline data from chunk-based external file".into(),
            ));
        }
        let size = inode.size();
        let file_size = usize::try_from(size)
            .ok()
            .filter(|&s| s <= self.image.len())
            .ok_or_else(|| {
                ErofsReaderError::InvalidImage(format!(
                    "inode size {size} exceeds image size {}",
                    self.image.len(),
                ))
            })?;
        if file_size == 0 {
            return Ok(Vec::new());
        }
        let mut data = Vec::with_capacity(file_size);
        for blkid in self.inode_blocks(inode)? {
            data.extend_from_slice(self.block(blkid)?);
        }
        if let Some(inline) = inode.inline() {
            data.extend_from_slice(inline);
        }
        if data.len() < file_size {
            return Err(ErofsReaderError::OutOfBounds);
        }
        data.truncate(file_size);
        Ok(data)
    }
}

/// Check if an inode is a V1 escaped whiteout (a regular file carrying the
/// `trusted.overlay.overlay.whiteout` xattr added by the V1 writer).
///
/// C composefs v1.0.8 converts char-device-rdev-0 entries to regular files
/// on write (whiteout escaping).  The reader must reverse this.
fn is_escaped_v1_whiteout(img: &Image, inode: &InodeType) -> anyhow::Result<bool> {
    let file_type = inode.mode().0.get() & S_IFMT;
    if file_type != S_IFREG {
        return Ok(false);
    }

    let Some(xattrs_section) = inode.xattrs()? else {
        return Ok(false);
    };

    // Check shared xattrs
    for id in xattrs_section.shared()? {
        let xattr = img.shared_xattr(id.get())?;
        let full_name = construct_xattr_name(xattr)?;
        if full_name == format::XATTR_OVERLAY_WHITEOUT {
            return Ok(true);
        }
    }
    // Check local xattrs
    for xattr in xattrs_section.local()? {
        let xattr = xattr?;
        let full_name = construct_xattr_name(xattr)?;
        if full_name == format::XATTR_OVERLAY_WHITEOUT {
            return Ok(true);
        }
    }
    Ok(false)
}

// TODO: there must be an easier way...
#[derive(FromBytes, Immutable, KnownLayout)]
#[repr(C)]
struct Array<T>([T]);

impl InodeXAttrs {
    /// Returns the array of shared xattr IDs
    pub fn shared(&self) -> Result<&[U32], ErofsReaderError> {
        Ok(
            &Array::ref_from_prefix_with_elems(&self.data, self.header.shared_count as usize)
                .map_err(|_| ErofsReaderError::OutOfBounds)?
                .0
                .0,
        )
    }

    /// Returns an iterator over local (non-shared) xattrs
    pub fn local(&self) -> Result<XAttrIter<'_>, ErofsReaderError> {
        let offset = (self.header.shared_count as usize)
            .checked_mul(4)
            .ok_or(ErofsReaderError::OutOfBounds)?;
        let data = self
            .data
            .get(offset..)
            .ok_or(ErofsReaderError::OutOfBounds)?;
        Ok(XAttrIter { data })
    }
}

/// Iterator over local extended attributes
#[derive(Debug)]
pub struct XAttrIter<'img> {
    data: &'img [u8],
}

impl<'img> Iterator for XAttrIter<'img> {
    type Item = Result<&'img XAttr, ErofsReaderError>;

    fn next(&mut self) -> Option<Self::Item> {
        if !self.data.is_empty() {
            match XAttr::from_prefix(self.data) {
                Ok((result, rest)) => {
                    self.data = rest;
                    Some(Ok(result))
                }
                Err(e) => {
                    self.data = &[]; // stop iteration on error
                    Some(Err(e))
                }
            }
        } else {
            None
        }
    }
}

/// Data block containing file content
#[repr(C)]
#[derive(Debug, FromBytes, Immutable, KnownLayout)]
pub struct DataBlock(pub [u8]);

/// Directory block containing directory entries
#[repr(C)]
#[derive(Debug, FromBytes, Immutable, KnownLayout)]
pub struct DirectoryBlock(pub [u8]);

impl DirectoryBlock {
    /// Returns the directory entry header at the given index
    pub fn get_entry_header(&self, n: usize) -> Result<&DirectoryEntryHeader, ErofsReaderError> {
        let start = n
            .checked_mul(size_of::<DirectoryEntryHeader>())
            .ok_or(ErofsReaderError::OutOfBounds)?;
        let end = start
            .checked_add(size_of::<DirectoryEntryHeader>())
            .ok_or(ErofsReaderError::OutOfBounds)?;
        let entry_data = self
            .0
            .get(start..end)
            .ok_or(ErofsReaderError::OutOfBounds)?;
        DirectoryEntryHeader::ref_from_bytes(entry_data).map_err(|_| ErofsReaderError::OutOfBounds)
    }

    /// Returns all directory entry headers as a slice
    pub fn get_entry_headers(&self) -> Result<&[DirectoryEntryHeader], ErofsReaderError> {
        let n = self.n_entries()?;
        Ok(&Array::ref_from_prefix_with_elems(&self.0, n)
            .map_err(|_| ErofsReaderError::OutOfBounds)?
            .0
            .0)
    }

    /// Returns the number of entries in this directory block
    pub fn n_entries(&self) -> Result<usize, ErofsReaderError> {
        let first = self.get_entry_header(0)?;
        let offset = first.name_offset.get();
        if offset == 0 || !offset.is_multiple_of(12) {
            return Err(ErofsReaderError::InvalidImage(
                "invalid directory entry name_offset".into(),
            ));
        }
        Ok(offset as usize / 12)
    }

    /// Returns an iterator over directory entries
    pub fn entries(&self) -> Result<DirectoryEntries<'_>, ErofsReaderError> {
        let length = self.n_entries()?;
        Ok(DirectoryEntries {
            block: self,
            length,
            position: 0,
        })
    }
}

// High-level iterator interface
/// A single directory entry with header and name
#[derive(Debug)]
pub struct DirectoryEntry<'a> {
    /// Directory entry header
    pub header: &'a DirectoryEntryHeader,
    /// Entry name
    pub name: &'a [u8],
}

impl DirectoryEntry<'_> {
    /// Returns the inode ID (nid) that this directory entry points to.
    pub fn nid(&self) -> u64 {
        self.header.inode_offset.get()
    }
}

/// Iterator over directory entries in a directory block
#[derive(Debug)]
pub struct DirectoryEntries<'d> {
    block: &'d DirectoryBlock,
    length: usize,
    position: usize,
}

const MAX_DIRENT_NAME_LEN: usize = 255;

fn validate_dirent_name(name: &[u8]) -> Result<(), ErofsReaderError> {
    if name.is_empty() {
        return Err(ErofsReaderError::InvalidImage(
            "empty directory entry name".into(),
        ));
    }
    if name.len() > MAX_DIRENT_NAME_LEN {
        return Err(ErofsReaderError::InvalidImage(format!(
            "directory entry name length {} exceeds maximum {MAX_DIRENT_NAME_LEN}",
            name.len()
        )));
    }
    if name.contains(&b'/') {
        return Err(ErofsReaderError::InvalidImage(
            "directory entry name contains '/'".into(),
        ));
    }
    if name.contains(&0) {
        return Err(ErofsReaderError::InvalidImage(
            "directory entry name contains NUL byte".into(),
        ));
    }
    Ok(())
}

impl<'d> Iterator for DirectoryEntries<'d> {
    type Item = Result<DirectoryEntry<'d>, ErofsReaderError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.position < self.length {
            let result = (|| {
                let header = self.block.get_entry_header(self.position)?;
                let header_end = self
                    .length
                    .checked_mul(size_of::<DirectoryEntryHeader>())
                    .ok_or(ErofsReaderError::OutOfBounds)?;
                let name_start = header.name_offset.get() as usize;
                if name_start < header_end {
                    return Err(ErofsReaderError::InvalidImage(
                        "directory entry name overlaps headers".into(),
                    ));
                }
                self.position += 1;

                let name = if self.position == self.length {
                    let with_padding = self
                        .block
                        .0
                        .get(name_start..)
                        .ok_or(ErofsReaderError::OutOfBounds)?;
                    // Strip only trailing NUL padding so embedded NUL bytes or
                    // over-long non-NUL runs are preserved and rejected below.
                    let end = with_padding
                        .iter()
                        .rposition(|&c| c != 0)
                        .map_or(0, |i| i + 1);
                    with_padding
                        .get(..end)
                        .ok_or(ErofsReaderError::OutOfBounds)?
                } else {
                    let next = self.block.get_entry_header(self.position)?;
                    let name_end = next.name_offset.get() as usize;
                    self.block
                        .0
                        .get(name_start..name_end)
                        .ok_or(ErofsReaderError::OutOfBounds)?
                };

                validate_dirent_name(name)?;
                Ok(DirectoryEntry { header, name })
            })();

            if result.is_err() {
                // Stop iteration on error
                self.position = self.length;
            }
            Some(result)
        } else {
            None
        }
    }
}

/// Errors that can occur when reading EROFS images
#[derive(Error, Debug)]
pub enum ErofsReaderError {
    /// Invalid EROFS image data
    #[error("Invalid image: {0}")]
    InvalidImage(String),
    /// Invalid inode ID
    #[error("Invalid inode: {0}")]
    InvalidInode(u64),
    /// Offset or index out of bounds
    #[error("Offset out of bounds")]
    OutOfBounds,
    /// Directory has multiple hard links (not allowed)
    #[error("Hardlinked directories detected")]
    DirectoryHardlinks,
    /// Directory nesting exceeds maximum depth
    #[error("Maximum directory depth exceeded")]
    DepthExceeded,
    /// The '.' entry is invalid
    #[error("Invalid '.' entry in directory")]
    InvalidSelfReference,
    /// The '..' entry is invalid
    #[error("Invalid '..' entry in directory")]
    InvalidParentReference,
    /// File type in directory entry doesn't match inode
    #[error("File type in dirent doesn't match type in inode")]
    FileTypeMismatch,
    /// Duplicate directory entry name
    #[error("Duplicate directory entry {0:?}")]
    DuplicateEntry(Box<OsStr>),
}

type ReadResult<T> = Result<T, ErofsReaderError>;

/// Collects object references from an EROFS image for garbage collection
#[derive(Debug)]
pub struct ObjectCollector<ObjectID: FsVerityHashValue> {
    visited_nids: HashSet<u64>,
    nids_to_visit: BTreeSet<u64>,
    objects: HashSet<ObjectID>,
}

impl<ObjectID: FsVerityHashValue> ObjectCollector<ObjectID> {
    fn visit_directory_block(&mut self, block: &DirectoryBlock) -> ReadResult<()> {
        for entry in block.entries()? {
            let entry = entry?;
            if entry.name != b"." && entry.name != b".." {
                let nid = entry.nid();
                if !self.visited_nids.contains(&nid) {
                    self.nids_to_visit.insert(nid);
                }
            }
        }
        Ok(())
    }

    fn visit_nid(&mut self, img: &Image, nid: u64) -> ReadResult<()> {
        let first_time = self.visited_nids.insert(nid);
        assert!(first_time); // should not have been added to the "to visit" list otherwise

        let inode = img.inode(nid)?;
        let overlay = inspect_overlay_xattrs::<ObjectID>(img, &inode)?;
        if let Some(id) = overlay.metacopy_digest.or(overlay.redirect_object_id) {
            self.objects.insert(id);
        }

        if inode.mode().is_dir() {
            for blkid in img.inode_blocks(&inode)? {
                self.visit_directory_block(img.directory_block(blkid)?)?;
            }

            if let Some(inline) = inode.inline() {
                let inline_block = DirectoryBlock::ref_from_bytes(inline)
                    .map_err(|_| ErofsReaderError::OutOfBounds)?;
                self.visit_directory_block(inline_block)?;
            }
        }

        Ok(())
    }
}

/// Collects all object references from an EROFS image
///
/// This function walks the directory tree and extracts fsverity object IDs
/// from overlay.metacopy xattrs for garbage collection purposes.
///
/// Returns a set of all referenced object IDs.
pub fn collect_objects<ObjectID: FsVerityHashValue>(image: &[u8]) -> ReadResult<HashSet<ObjectID>> {
    let img = Image::open(image)?.validate_erofs()?;
    img.fsck_metadata()?;
    let mut this = ObjectCollector {
        visited_nids: HashSet::new(),
        nids_to_visit: BTreeSet::new(),
        objects: HashSet::new(),
    };

    // nids_to_visit is initialized with the root directory.  Visiting directory nids will add
    // more nids to the "to visit" list.  Keep iterating until it's empty.
    this.nids_to_visit.insert(img.sb.root_nid.get() as u64);
    while let Some(nid) = this.nids_to_visit.pop_first() {
        this.visit_nid(&img, nid)?;
    }
    Ok(this.objects)
}

/// Maximum directory nesting depth enforced across EROFS tree readers
/// (`collect_external_files` and `erofs_to_filesystem`).
const MAX_DIRECTORY_DEPTH: usize = 256;

/// Maximum path length in bytes (Linux `PATH_MAX`, including NUL terminator;
/// valid non-NUL paths must be strictly shorter than `PATH_MAX`).
const PATH_MAX: usize = 4096;

/// External regular-file entry extracted from a composefs EROFS image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErofsExternalFile {
    /// Tree path inside the EROFS image (leading `/`, e.g. `b"/bin/app"`).
    pub path: Vec<u8>,
    /// Raw value of the `trusted.overlay.redirect` xattr, if present.
    pub redirect: Option<Vec<u8>>,
    /// 32-byte `fsverity-sha256-12` digest from `trusted.overlay.metacopy` or a CAS redirect.
    pub digest: [u8; 32],
    /// File length in bytes recorded on the EROFS inode header.
    pub size: u64,
    /// POSIX permission bits (`mode & 0o7777`).
    pub mode: u16,
}

#[derive(Clone)]
struct CachedExternalInode {
    redirect: Option<Vec<u8>>,
    digest: [u8; 32],
    size: u64,
    mode: u16,
}

fn collect_dir_children(img: &Image, inode: &InodeType) -> ReadResult<Vec<(u64, Vec<u8>)>> {
    let mut children = Vec::new();
    for blkid in img.inode_blocks(inode)? {
        let block = img.directory_block(blkid)?;
        for entry in block.entries()? {
            let entry = entry?;
            if entry.name != b"." && entry.name != b".." {
                children.push((entry.nid(), entry.name.to_vec()));
            }
        }
    }
    if let Some(inline) = inode.inline() {
        let block =
            DirectoryBlock::ref_from_bytes(inline).map_err(|_| ErofsReaderError::OutOfBounds)?;
        for entry in block.entries()? {
            let entry = entry?;
            if entry.name != b"." && entry.name != b".." {
                children.push((entry.nid(), entry.name.to_vec()));
            }
        }
    }
    Ok(children)
}

/// Walk a composefs EROFS image directory tree and return every external regular-file
/// entry with its tree path, `trusted.overlay.redirect`, digest, size, and mode bits.
///
/// Hardlinked files sharing one inode produce one entry per path pointing to that inode.
pub fn collect_external_files(image: &[u8]) -> ReadResult<Vec<ErofsExternalFile>> {
    let img = Image::open(image)?.validate_erofs()?;
    img.fsck_metadata()?;
    let root_nid = img.sb.root_nid.get() as u64;
    let root_inode = img.inode(root_nid)?;
    if !root_inode.mode().is_dir() {
        return Err(ErofsReaderError::InvalidImage(format!(
            "EROFS root inode {root_nid} is not a directory"
        )));
    }
    let _ = inspect_overlay_xattrs::<Sha256HashValue>(&img, &root_inode)?;

    let mut visited_dirs: HashSet<u64> = HashSet::new();
    visited_dirs.insert(root_nid);

    let mut queue: VecDeque<(u64, Vec<u8>, usize)> = VecDeque::new();
    queue.push_back((root_nid, Vec::new(), 0));

    let mut leaf_cache: HashMap<u64, Option<CachedExternalInode>> = HashMap::new();
    let mut out = Vec::new();

    while let Some((dir_nid, dir_path, depth)) = queue.pop_front() {
        let dir_inode = img.inode(dir_nid)?;
        if !dir_inode.mode().is_dir() {
            return Err(ErofsReaderError::InvalidImage(format!(
                "EROFS nid {dir_nid} expected directory"
            )));
        }
        if matches!(dir_inode.data_layout()?, DataLayout::ChunkBased) {
            return Err(ErofsReaderError::InvalidImage(format!(
                "directory nid {dir_nid} cannot use chunk-based layout"
            )));
        }

        for (child_nid, name) in collect_dir_children(&img, &dir_inode)? {
            let child_len = dir_path.len().saturating_add(1).saturating_add(name.len());
            if child_len >= PATH_MAX {
                return Err(ErofsReaderError::InvalidImage(format!(
                    "EROFS path length {child_len} exceeds maximum {}",
                    PATH_MAX - 1
                )));
            }
            let mut child_path = Vec::with_capacity(child_len);
            child_path.extend_from_slice(&dir_path);
            child_path.push(b'/');
            child_path.extend_from_slice(&name);

            if let Some(cached) = leaf_cache.get(&child_nid) {
                if let Some(info) = cached {
                    out.push(ErofsExternalFile {
                        path: child_path,
                        redirect: info.redirect.clone(),
                        digest: info.digest,
                        size: info.size,
                        mode: info.mode,
                    });
                }
                continue;
            }

            let child_inode = img.inode(child_nid)?;
            if child_inode.mode().is_dir() {
                if depth + 1 >= MAX_DIRECTORY_DEPTH {
                    return Err(ErofsReaderError::DepthExceeded);
                }
                if !visited_dirs.insert(child_nid) {
                    return Err(ErofsReaderError::DirectoryHardlinks);
                }
                let _ = inspect_overlay_xattrs::<Sha256HashValue>(&img, &child_inode)?;
                queue.push_back((child_nid, child_path, depth + 1));
                continue;
            }

            let overlay = inspect_overlay_xattrs::<Sha256HashValue>(&img, &child_inode)?;
            let mode_raw = child_inode.mode().0.get();
            let cached = if (mode_raw & S_IFMT) == S_IFREG {
                overlay
                    .metacopy_digest
                    .or(overlay.redirect_object_id)
                    .map(|digest| CachedExternalInode {
                        redirect: overlay.redirect_raw,
                        digest: digest.into(),
                        size: child_inode.size(),
                        mode: mode_raw & 0o7777,
                    })
            } else {
                None
            };

            if let Some(info) = &cached {
                out.push(ErofsExternalFile {
                    path: child_path,
                    redirect: info.redirect.clone(),
                    digest: info.digest,
                    size: info.size,
                    mode: info.mode,
                });
            }
            leaf_cache.insert(child_nid, cached);
        }
    }

    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

/// Construct the full xattr name from a prefix index and suffix.
fn construct_xattr_name(xattr: &XAttr) -> Result<Vec<u8>, ErofsReaderError> {
    let prefix = *XATTR_PREFIXES
        .get(xattr.header.name_index as usize)
        .ok_or_else(|| {
            ErofsReaderError::InvalidImage(format!(
                "xattr name_index {} out of range",
                xattr.header.name_index
            ))
        })?;
    let suffix = xattr.suffix()?;
    let mut full_name = Vec::with_capacity(prefix.len() + suffix.len());
    full_name.extend_from_slice(prefix);
    full_name.extend_from_slice(suffix);
    Ok(full_name)
}

/// Build a `tree::Stat` from an erofs inode, reversing the xattr namespace
/// transformations applied by the writer:
/// - Strips `trusted.overlay.metacopy` and `trusted.overlay.redirect`
/// - Unescapes `trusted.overlay.overlay.X` back to `trusted.overlay.X`
fn stat_from_inode_for_tree(
    img: &Image,
    inode: &InodeType,
    is_composefs: bool,
) -> anyhow::Result<tree::Stat> {
    let (st_mode, st_uid, st_gid, st_mtim_sec, st_mtim_nsec) = match inode {
        InodeType::Compact(inode) => (
            inode.header.mode.0.get() as u32 & 0o7777,
            inode.header.uid.get() as u32,
            inode.header.gid.get() as u32,
            // Compact inodes don't store mtime; use superblock build_time
            // (the writer sets build_time = min mtime across all inodes)
            img.sb.build_time.get() as i64,
            // and build_time_nsec for the nanosecond component
            img.sb.build_time_nsec.get(),
        ),
        InodeType::Extended(inode) => (
            inode.header.mode.0.get() as u32 & 0o7777,
            inode.header.uid.get(),
            inode.header.gid.get(),
            inode.header.mtime.get() as i64,
            inode.header.mtime_nsec.get(),
        ),
    };

    let mut xattrs = BTreeMap::new();

    if let Some(xattrs_section) = inode.xattrs()? {
        // Process shared xattrs
        for id in xattrs_section.shared()? {
            let xattr = img.shared_xattr(id.get())?;
            if let Some((name, value)) = transform_xattr(xattr, is_composefs)? {
                xattrs.insert(name, value);
            }
        }
        // Process local xattrs
        for xattr in xattrs_section.local()? {
            let xattr = xattr?;
            if let Some((name, value)) = transform_xattr(xattr, is_composefs)? {
                xattrs.insert(name, value);
            }
        }
    }

    Ok(tree::Stat {
        st_mode,
        st_uid,
        st_gid,
        st_mtim_sec,
        st_mtim_nsec,
        xattrs,
    })
}

/// Transform a single xattr, reversing writer escaping when `is_composefs` is true.
/// Returns None for internal overlay xattrs that should be stripped.
#[allow(clippy::type_complexity)]
fn transform_xattr(
    xattr: &XAttr,
    is_composefs: bool,
) -> anyhow::Result<Option<(Box<OsStr>, Box<[u8]>)>> {
    let full_name = construct_xattr_name(xattr)?;

    // Metacopy and redirect always encode external file storage rather than user xattrs.
    if full_name == format::XATTR_OVERLAY_METACOPY || full_name == format::XATTR_OVERLAY_REDIRECT {
        return Ok(None);
    }

    if is_composefs {
        // Legacy V1 whiteout escaping artifacts and composefs-internal overlay markers.
        if full_name == format::XATTR_OVERLAY_WHITEOUT
            || full_name == format::XATTR_OVERLAY_WHITEOUTS
            || full_name == format::XATTR_OVERLAY_OPAQUE
            || full_name == format::XATTR_USERXATTR_WHITEOUT
            || full_name == format::XATTR_USERXATTR_WHITEOUTS
            || full_name == format::XATTR_USERXATTR_OPAQUE
        {
            return Ok(None);
        }

        // Unescape: trusted.overlay.overlay.X -> trusted.overlay.X
        if let Some(rest) = full_name.strip_prefix(format::XATTR_OVERLAY_ESCAPED_PREFIX) {
            let mut unescaped = format::XATTR_OVERLAY_PREFIX.to_vec();
            unescaped.extend_from_slice(rest);
            let name = Box::from(OsStr::from_bytes(&unescaped));
            let value = Box::from(xattr.value()?);
            return Ok(Some((name, value)));
        }
        // Skip all other trusted.overlay.* xattrs (e.g. root opaque marker)
        if full_name.starts_with(format::XATTR_OVERLAY_PREFIX) {
            return Ok(None);
        }
    }

    let name = Box::from(OsStr::from_bytes(&full_name));
    let value = Box::from(xattr.value()?);
    Ok(Some((name, value)))
}

/// Extract file data from an inode (inline and block data combined).
fn extract_all_file_data(img: &Image, inode: &InodeType) -> anyhow::Result<Vec<u8>> {
    Ok(img.read_file_data(inode)?)
}

/// Validated overlayfs backing xattrs extracted from one EROFS inode.
struct OverlayInodeXattrs<ObjectID: FsVerityHashValue> {
    metacopy_digest: Option<ObjectID>,
    redirect_raw: Option<Vec<u8>>,
    redirect_object_id: Option<ObjectID>,
}

fn validate_redirect_path(value: &[u8]) -> ReadResult<()> {
    let rest = value.strip_prefix(b"/").ok_or_else(|| {
        ErofsReaderError::InvalidImage("trusted.overlay.redirect missing leading '/'".into())
    })?;
    if rest.is_empty() {
        return Err(ErofsReaderError::InvalidImage(
            "trusted.overlay.redirect cannot be root '/'".into(),
        ));
    }
    if value.contains(&0) {
        return Err(ErofsReaderError::InvalidImage(
            "trusted.overlay.redirect contains NUL byte".into(),
        ));
    }
    for comp in rest.split(|&b| b == b'/') {
        if comp.is_empty() || comp == b"." || comp == b".." || comp.len() > MAX_DIRENT_NAME_LEN {
            return Err(ErofsReaderError::InvalidImage(
                "invalid path component in trusted.overlay.redirect".into(),
            ));
        }
    }
    Ok(())
}

/// Inspect and strictly validate `trusted.overlay.metacopy` and `trusted.overlay.redirect`
/// extended attributes on `inode`.
///
/// Malformed `trusted.overlay.metacopy` headers/digests, invalid/non-CAS redirects without a
/// verified metacopy digest, duplicate overlay metadata xattrs, or overlay backing xattrs on
/// non-regular inodes are always rejected.
fn inspect_overlay_xattrs<ObjectID: FsVerityHashValue>(
    img: &Image,
    inode: &InodeType,
) -> ReadResult<OverlayInodeXattrs<ObjectID>> {
    let mut metacopy_seen = false;
    let mut redirect_seen = false;
    let mut metacopy_digest: Option<ObjectID> = None;
    let mut redirect_raw: Option<Vec<u8>> = None;
    let mut redirect_object_id: Option<ObjectID> = None;

    let Some(xattrs_section) = inode.xattrs()? else {
        return Ok(OverlayInodeXattrs {
            metacopy_digest,
            redirect_raw,
            redirect_object_id,
        });
    };

    let mut visit_one = |xattr: &XAttr| -> ReadResult<()> {
        if xattr.header.name_index != 4 {
            return Ok(());
        }
        let suffix = xattr.suffix()?;
        let value = xattr.value()?;
        if suffix == b"overlay.metacopy" {
            if metacopy_seen {
                return Err(ErofsReaderError::InvalidImage(
                    "duplicate trusted.overlay.metacopy xattr".into(),
                ));
            }
            metacopy_seen = true;
            if !value.is_empty() {
                let meta = OverlayMetacopy::<ObjectID>::read_from_bytes(value).map_err(|_| {
                    ErofsReaderError::InvalidImage(format!(
                        "malformed trusted.overlay.metacopy xattr: expected {} bytes, got {}",
                        size_of::<OverlayMetacopy<ObjectID>>(),
                        value.len(),
                    ))
                })?;
                if !meta.valid() {
                    return Err(ErofsReaderError::InvalidImage(format!(
                        "invalid trusted.overlay.metacopy: version={}, len={}, flags={}, digest_algo={} (expected version=0, len={}, flags=0, digest_algo={})",
                        meta.version(),
                        meta.len(),
                        meta.flags(),
                        meta.digest_algo(),
                        size_of::<OverlayMetacopy<ObjectID>>(),
                        ObjectID::ALGORITHM.kernel_id(),
                    )));
                }
                metacopy_digest = Some(meta.digest);
            }
        } else if suffix == b"overlay.redirect" {
            if redirect_seen {
                return Err(ErofsReaderError::InvalidImage(
                    "duplicate trusted.overlay.redirect xattr".into(),
                ));
            }
            redirect_seen = true;
            validate_redirect_path(value)?;
            redirect_raw = Some(value.to_vec());
            redirect_object_id = crate::fsverity::parse_strict_object_pathname::<ObjectID>(value);
        }
        Ok(())
    };

    for id in xattrs_section.shared()? {
        visit_one(img.shared_xattr(id.get())?)?;
    }
    for xattr in xattrs_section.local()? {
        visit_one(xattr?)?;
    }

    if metacopy_seen || redirect_seen {
        if (inode.mode().0.get() & S_IFMT) != S_IFREG {
            return Err(ErofsReaderError::InvalidImage(
                "overlay metacopy/redirect xattr on non-regular inode".into(),
            ));
        }
        if let (Some(m), Some(r)) = (&metacopy_digest, &redirect_object_id)
            && m != r
        {
            return Err(ErofsReaderError::InvalidImage(format!(
                "trusted.overlay.metacopy digest {} disagrees with CAS redirect {}",
                m.to_hex(),
                r.to_hex(),
            )));
        }
        if redirect_raw.is_some() && metacopy_digest.is_none() && redirect_object_id.is_none() {
            return Err(ErofsReaderError::InvalidImage(
                "trusted.overlay.redirect without valid CAS object path or trusted.overlay.metacopy digest".into(),
            ));
        }
    }

    Ok(OverlayInodeXattrs {
        metacopy_digest,
        redirect_raw,
        redirect_object_id,
    })
}

/// Result of scanning a directory's entries, separating '.' and '..' from
/// the normal children.
struct DirEntries<'a> {
    /// The nid that '.' points to, if present.
    dot_nid: Option<u64>,
    /// The nid that '..' points to, if present.
    dotdot_nid: Option<u64>,
    /// Child entries (everything except '.' and '..').
    children: Vec<(&'a [u8], u64)>,
}

/// Collect directory entries from an inode, separating '.' and '..' from
/// the normal children.
fn dir_entries<'a>(
    img: &'a Image<'a>,
    dir_inode: &'a InodeType<'a>,
) -> anyhow::Result<DirEntries<'a>> {
    let mut result = DirEntries {
        dot_nid: None,
        dotdot_nid: None,
        children: Vec::new(),
    };

    // Closure that processes a single entry
    let mut process_entry = |entry: DirectoryEntry<'a>| -> Result<(), ErofsReaderError> {
        if entry.name == b"." {
            if result.dot_nid.replace(entry.nid()).is_some() {
                return Err(ErofsReaderError::DuplicateEntry(Box::from(
                    OsStr::from_bytes(b"."),
                )));
            }
        } else if entry.name == b".." {
            if result.dotdot_nid.replace(entry.nid()).is_some() {
                return Err(ErofsReaderError::DuplicateEntry(Box::from(
                    OsStr::from_bytes(b".."),
                )));
            }
        } else {
            result.children.push((entry.name, entry.nid()));
        }
        Ok(())
    };

    // Block-based entries
    for blkid in img.inode_blocks(dir_inode)? {
        let block = img.directory_block(blkid)?;
        for entry in block.entries()? {
            process_entry(entry?)?;
        }
    }

    // Inline entries
    if let Some(data) = dir_inode.inline() {
        let block =
            DirectoryBlock::ref_from_bytes(data).map_err(|_| ErofsReaderError::OutOfBounds)?;
        for entry in block.entries()? {
            process_entry(entry?)?;
        }
    }

    Ok(result)
}

/// Per-leaf nlink tracking for post-traversal validation.
struct NlinkEntry {
    /// The on-disk nlink value from the inode header.
    expected: u32,
    /// The leaf ID for looking up actual nlink from the filesystem.
    leaf_id: LeafId,
}

/// Mutable state threaded through the recursive directory traversal.
struct TreeBuilder<ObjectID: FsVerityHashValue> {
    /// Set of visited directory nids to prevent hardlinked or cyclic directories.
    visited_dirs: HashSet<u64>,
    /// Map from nid to first-seen LeafId for hardlink detection.
    hardlinks: HashMap<u64, LeafId>,
    /// Map from nid to nlink tracking entry for post-traversal validation.
    nlink_tracker: HashMap<u64, NlinkEntry>,
    /// Accumulated leaves for the filesystem being built.
    leaves: Vec<tree::Leaf<ObjectID>>,
}

impl<ObjectID: FsVerityHashValue> TreeBuilder<ObjectID> {
    fn new() -> Self {
        Self {
            visited_dirs: HashSet::new(),
            hardlinks: HashMap::new(),
            nlink_tracker: HashMap::new(),
            leaves: Vec::new(),
        }
    }

    /// Push a new leaf and return its LeafId.
    fn push_leaf(&mut self, stat: tree::Stat, content: tree::LeafContent<ObjectID>) -> LeafId {
        let id = LeafId(self.leaves.len());
        self.leaves.push(tree::Leaf { stat, content });
        id
    }
}

/// Recursively populate a `tree::Directory` from an erofs directory inode.
///
/// `dir_nid` and `parent_nid` are used to validate that the '.' and '..'
/// entries point to the correct inodes.
fn populate_directory<ObjectID: FsVerityHashValue>(
    img: &Image,
    dir_nid: u64,
    parent_nid: u64,
    dir_inode: &InodeType,
    dir: &mut tree::Directory<ObjectID>,
    builder: &mut TreeBuilder<ObjectID>,
    depth: usize,
    path_len: usize,
) -> anyhow::Result<()> {
    if depth >= MAX_DIRECTORY_DEPTH {
        return Err(ErofsReaderError::DepthExceeded.into());
    }

    let dir_result = dir_entries(img, dir_inode)?;

    // Validate '.' and '..' entries
    match dir_result.dot_nid {
        Some(nid) if nid != dir_nid => {
            return Err(ErofsReaderError::InvalidSelfReference.into());
        }
        None => {
            return Err(ErofsReaderError::InvalidSelfReference.into());
        }
        _ => {}
    }
    match dir_result.dotdot_nid {
        Some(nid) if nid != parent_nid => {
            return Err(ErofsReaderError::InvalidParentReference.into());
        }
        None => {
            return Err(ErofsReaderError::InvalidParentReference.into());
        }
        _ => {}
    }

    let is_composefs = img.composefs_header().is_some();
    let mut n_subdirs: u32 = 0;
    for (name_bytes, nid) in dir_result.children {
        let child_path_len = path_len.saturating_add(1).saturating_add(name_bytes.len());
        if child_path_len >= PATH_MAX {
            return Err(ErofsReaderError::InvalidImage(format!(
                "EROFS path length {child_path_len} exceeds maximum {}",
                PATH_MAX - 1
            ))
            .into());
        }
        let name = OsStr::from_bytes(name_bytes);
        let child_inode = img.inode(nid)?;

        // Skip legacy V1 256-entry overlay whiteout stubs only when reading a composefs image.
        let is_root_dir = dir_nid == img.sb.root_nid.get() as u64;
        let is_escaped_whiteout = is_composefs && is_escaped_v1_whiteout(img, &child_inode)?;
        let is_native_whiteout = child_inode.is_whiteout();
        if is_composefs
            && is_root_dir
            && (is_native_whiteout || is_escaped_whiteout)
            && name_bytes.len() == 2
            && name_bytes.iter().all(|b| b.is_ascii_hexdigit())
        {
            continue;
        }

        if child_inode.mode().is_dir() {
            if !builder.visited_dirs.insert(nid) {
                return Err(ErofsReaderError::DirectoryHardlinks.into());
            }
            let _ = inspect_overlay_xattrs::<ObjectID>(img, &child_inode)?;
            n_subdirs = n_subdirs
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("too many subdirectories"))?;
            let child_stat = stat_from_inode_for_tree(img, &child_inode, is_composefs)?;
            let mut child_dir = tree::Directory::new(child_stat);
            populate_directory(
                img,
                nid,
                dir_nid,
                &child_inode,
                &mut child_dir,
                builder,
                depth + 1,
                child_path_len,
            )
            .with_context(|| format!("reading directory {:?}", name))?;
            if !dir.insert(name, tree::Inode::Directory(Box::new(child_dir))) {
                return Err(ErofsReaderError::DuplicateEntry(Box::from(name)).into());
            }
        } else {
            // Check if this is a hardlink (same nid seen before)
            if let Some(&existing_leaf_id) = builder.hardlinks.get(&nid) {
                if !dir.insert(name, tree::Inode::leaf(existing_leaf_id)) {
                    return Err(ErofsReaderError::DuplicateEntry(Box::from(name)).into());
                }
                continue;
            }

            let stat = stat_from_inode_for_tree(img, &child_inode, is_composefs)?;
            let mode = child_inode.mode().0.get();
            let file_type = mode & S_IFMT;

            let content = if is_escaped_whiteout {
                let _ = inspect_overlay_xattrs::<ObjectID>(img, &child_inode)?;
                tree::LeafContent::CharacterDevice(0)
            } else {
                let overlay = inspect_overlay_xattrs::<ObjectID>(img, &child_inode)?;
                match file_type {
                    S_IFREG => {
                        if let Some(digest) = overlay.metacopy_digest {
                            tree::LeafContent::Regular(tree::RegularFile::External(
                                digest,
                                child_inode.size(),
                            ))
                        } else if let Some(id) = overlay.redirect_object_id {
                            tree::LeafContent::Regular(tree::RegularFile::ExternalNoVerity(
                                id,
                                child_inode.size(),
                            ))
                        } else if child_inode.data_layout()? == DataLayout::ChunkBased {
                            tree::LeafContent::Regular(tree::RegularFile::Sparse(
                                child_inode.size(),
                            ))
                        } else {
                            let data = extract_all_file_data(img, &child_inode)?;
                            tree::LeafContent::Regular(tree::RegularFile::Inline(data.into()))
                        }
                    }
                    S_IFLNK => {
                        let target_data = extract_all_file_data(img, &child_inode)?;
                        let target = OsStr::from_bytes(&target_data);
                        tree::LeafContent::Symlink(Box::from(target))
                    }
                    S_IFBLK => tree::LeafContent::BlockDevice(child_inode.u() as u64),
                    S_IFCHR => tree::LeafContent::CharacterDevice(child_inode.u() as u64),
                    S_IFIFO => tree::LeafContent::Fifo,
                    S_IFSOCK => tree::LeafContent::Socket,
                    _ => anyhow::bail!("unknown file type {:#o} for {:?}", file_type, name),
                }
            };

            // Hardlinked whiteouts are semantically invalid: a whiteout represents the
            // absence of a file in an overlay, so nlink > 1 is meaningless.
            let on_disk_nlink = child_inode.nlink();
            if matches!(content, tree::LeafContent::CharacterDevice(0)) && on_disk_nlink > 1 {
                anyhow::bail!(
                    "invalid composefs image: whiteout inode {:?} has nlink > 1",
                    name
                );
            }

            let leaf_id = builder.push_leaf(stat, content);

            // Track for hardlink detection if nlink > 1
            if on_disk_nlink > 1 {
                builder.hardlinks.insert(nid, leaf_id);
            }

            // Track for post-traversal nlink validation
            builder
                .nlink_tracker
                .entry(nid)
                .or_insert_with(|| NlinkEntry {
                    expected: on_disk_nlink,
                    leaf_id,
                });

            if !dir.insert(name, tree::Inode::leaf(leaf_id)) {
                return Err(ErofsReaderError::DuplicateEntry(Box::from(name)).into());
            }
        }
    }

    // Validate directory nlink: should be 2 (for '.' and parent's '..')
    // plus one for each child subdirectory's '..' pointing back.
    let expected_nlink = n_subdirs
        .checked_add(2)
        .ok_or_else(|| anyhow::anyhow!("directory nlink overflow"))?;
    let actual_nlink = dir_inode.nlink();
    if actual_nlink != expected_nlink {
        anyhow::bail!(
            "directory nlink mismatch: on-disk nlink is {actual_nlink}, \
             expected {expected_nlink} (2 + {n_subdirs} subdirectories)",
        );
    }

    Ok(())
}

/// Converts an EROFS image into a `tree::FileSystem`.
///
/// This is the inverse of `mkfs_erofs`: it reads an EROFS image and
/// reconstructs the tree structure, including proper handling of hardlinks
/// (via `Rc` sharing), xattr namespace transformations, and metacopy-based
/// external file references.
///
/// Validates structural invariants including:
/// - '.' and '..' entries point to the correct directories
/// - Directory nlink matches 2 + number of subdirectories
/// - Leaf nlink matches the number of references in the tree
pub fn erofs_to_filesystem<ObjectID: FsVerityHashValue>(
    image_data: &[u8],
) -> anyhow::Result<tree::FileSystem<ObjectID>> {
    let img = Image::open(image_data)?.validate_erofs()?;
    let is_composefs = img.composefs_header().is_some();
    let root_nid = img.sb.root_nid.get() as u64;
    let root_inode = img.inode(root_nid)?;
    if !root_inode.mode().is_dir() {
        return Err(ErofsReaderError::InvalidImage(format!(
            "EROFS root inode {root_nid} is not a directory"
        ))
        .into());
    }
    let _ = inspect_overlay_xattrs::<ObjectID>(&img, &root_inode)?;

    let root_stat = stat_from_inode_for_tree(&img, &root_inode, is_composefs)?;
    let mut root = tree::Directory::new(root_stat);

    let mut builder = TreeBuilder::new();
    builder.visited_dirs.insert(root_nid);

    // Root's '..' points to itself
    populate_directory(
        &img,
        root_nid,
        root_nid,
        &root_inode,
        &mut root,
        &mut builder,
        0,
        0,
    )
    .context("reading root directory")?;

    let fs = tree::FileSystem {
        root,
        leaves: builder.leaves,
    };

    let nlink_map = fs.nlinks();
    builder.nlink_tracker.iter().try_for_each(|(nid, entry)| {
        let tree_nlink = nlink_map[entry.leaf_id.0];
        if entry.expected != tree_nlink {
            anyhow::bail!(
                "nlink mismatch for inode nid {nid}: on-disk nlink is {}, \
                 but found {tree_nlink} reference(s) in the directory tree",
                entry.expected,
            );
        }
        Ok(())
    })?;

    debug_assert!(
        fs.fsck().is_ok(),
        "erofs_to_filesystem produced invalid filesystem"
    );
    Ok(fs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        erofs::writer::{
            ErofsOptions, RedirectMode, ValidatedFileSystem, WriterFaults, mkfs_erofs,
            mkfs_erofs_with_faults, mkfs_erofs_with_options, mkfs_erofs_with_redirect,
        },
        fsverity::Sha256HashValue,
        generic_tree::{Leaf, LeafId, Stat},
        tree::{Directory, FileSystem, Inode, LeafContent, RegularFile},
    };
    use std::{collections::HashMap, path::Path};
    use zerocopy::IntoBytes;

    fn have_fsck_erofs() -> bool {
        static AVAILABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *AVAILABLE.get_or_init(|| {
            std::process::Command::new("fsck.erofs")
                .arg("--help")
                .output()
                .is_ok()
        })
    }

    fn run_fsck_erofs_output(image: &[u8]) -> Option<std::process::Output> {
        if !have_fsck_erofs() {
            return None;
        }
        let temp_dir = tempfile::TempDir::new().unwrap();
        let image_path = temp_dir.path().join("test.erofs");
        std::fs::write(&image_path, image).unwrap();
        Some(
            std::process::Command::new("fsck.erofs")
                .arg(&image_path)
                .output()
                .expect("fsck.erofs was detected but failed to run"),
        )
    }

    fn run_fsck_erofs(image: &[u8]) -> Option<bool> {
        let out = run_fsck_erofs_output(image)?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        Some(out.status.success() && !stderr.contains("<E>"))
    }

    fn have_mkfs_erofs() -> bool {
        static AVAILABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *AVAILABLE.get_or_init(|| {
            std::process::Command::new("mkfs.erofs")
                .arg("--help")
                .output()
                .is_ok()
        })
    }

    fn stat_full(mode: u32, uid: u32, gid: u32, mtime: i64) -> Stat {
        Stat {
            st_mode: mode,
            st_uid: uid,
            st_gid: gid,
            st_mtim_sec: mtime,
            st_mtim_nsec: 0,
            xattrs: BTreeMap::new(),
        }
    }

    fn stat_mode(mode: u32) -> Stat {
        stat_full(mode, 0, 0, 1000)
    }

    struct TestTree {
        fs: FileSystem<Sha256HashValue>,
        default_mtime: i64,
    }

    impl TestTree {
        fn new() -> Self {
            Self {
                fs: FileSystem::new(stat_mode(0o755)),
                default_mtime: 1000,
            }
        }

        fn with_root_mtime(mtime: i64) -> Self {
            Self {
                fs: FileSystem::new(stat_full(0o755, 0, 0, mtime)),
                default_mtime: mtime,
            }
        }

        fn with_root_xattr(&mut self, key: &str, val: &[u8]) -> &mut Self {
            self.fs
                .root
                .stat
                .xattrs
                .insert(Box::from(OsStr::new(key)), Box::from(val));
            self
        }

        fn dir_mut(&mut self, path: &str) -> &mut Directory<Sha256HashValue> {
            let trimmed = path.trim_matches('/');
            if trimmed.is_empty() {
                return &mut self.fs.root;
            }
            let mut cur = &mut self.fs.root;
            for part in trimmed.split('/') {
                let name = OsStr::new(part);
                if !cur.entries.contains_key(name) {
                    cur.insert(
                        name,
                        Inode::Directory(Box::new(Directory::new(stat_full(
                            0o755,
                            0,
                            0,
                            self.default_mtime,
                        )))),
                    );
                }
                cur = match cur.entries.get_mut(name) {
                    Some(Inode::Directory(d)) => d,
                    _ => panic!("not a directory at {part:?}"),
                };
            }
            cur
        }

        fn insert_leaf_at(&mut self, path: &str, leaf_id: LeafId) {
            let trimmed = path.trim_matches('/');
            let (parent_path, name) = match trimmed.rsplit_once('/') {
                Some((p, n)) => (p, n),
                None => ("", trimmed),
            };
            self.dir_mut(parent_path)
                .insert(OsStr::new(name), Inode::leaf(leaf_id));
        }

        fn mkdir(&mut self, path: &str) -> &mut Self {
            self.dir_mut(path);
            self
        }

        fn mkdir_stat(&mut self, path: &str, stat: Stat) -> &mut Self {
            let trimmed = path.trim_matches('/');
            let (parent_path, name) = match trimmed.rsplit_once('/') {
                Some((p, n)) => (p, n),
                None => ("", trimmed),
            };
            self.dir_mut(parent_path)
                .insert(OsStr::new(name), Inode::Directory(Box::new(Directory::new(stat))));
            self
        }

        fn inline_file_stat(&mut self, path: &str, stat: Stat, data: &[u8]) -> LeafId {
            let id = self.fs.push_leaf(
                stat,
                LeafContent::Regular(RegularFile::Inline(Box::from(data))),
            );
            self.insert_leaf_at(path, id);
            id
        }

        fn inline_file(&mut self, path: &str, data: &[u8]) -> LeafId {
            let mtime = self.default_mtime;
            self.inline_file_stat(path, stat_full(0o644, 0, 0, mtime), data)
        }

        fn external_file(&mut self, path: &str, digest: Sha256HashValue, size: u64) -> LeafId {
            let mtime = self.default_mtime;
            let id = self.fs.push_leaf(
                stat_full(0o644, 0, 0, mtime),
                LeafContent::Regular(RegularFile::External(digest, size)),
            );
            self.insert_leaf_at(path, id);
            id
        }

        fn symlink_stat(&mut self, path: &str, stat: Stat, target: &str) -> LeafId {
            let id = self
                .fs
                .push_leaf(stat, LeafContent::Symlink(Box::from(OsStr::new(target))));
            self.insert_leaf_at(path, id);
            id
        }

        fn symlink(&mut self, path: &str, target: &str) -> LeafId {
            let mtime = self.default_mtime;
            self.symlink_stat(path, stat_full(0o777, 0, 0, mtime), target)
        }

        fn fifo(&mut self, path: &str) -> LeafId {
            let mtime = self.default_mtime;
            let id = self
                .fs
                .push_leaf(stat_full(0o644, 0, 0, mtime), LeafContent::Fifo);
            self.insert_leaf_at(path, id);
            id
        }

        fn blkdev(&mut self, path: &str, rdev: u64, stat: Stat) -> LeafId {
            let id = self.fs.push_leaf(stat, LeafContent::BlockDevice(rdev));
            self.insert_leaf_at(path, id);
            id
        }

        fn chrdev(&mut self, path: &str, rdev: u64, stat: Stat) -> LeafId {
            let id = self.fs.push_leaf(stat, LeafContent::CharacterDevice(rdev));
            self.insert_leaf_at(path, id);
            id
        }

        fn hardlink(&mut self, path: &str, target_leaf: LeafId) {
            self.insert_leaf_at(path, target_leaf);
        }

        fn validate(self) -> ValidatedFileSystem<Sha256HashValue> {
            ValidatedFileSystem::new(self.fs).unwrap()
        }
    }

    fn assert_stat_eq(a: &Stat, b: &Stat, path: &str) {
        assert_eq!(a.st_mode, b.st_mode, "st_mode mismatch at {path}");
        assert_eq!(a.st_uid, b.st_uid, "st_uid mismatch at {path}");
        assert_eq!(a.st_gid, b.st_gid, "st_gid mismatch at {path}");
        assert_eq!(a.st_mtim_sec, b.st_mtim_sec, "st_mtim_sec mismatch at {path}");
        assert_eq!(a.st_mtim_nsec, b.st_mtim_nsec, "st_mtim_nsec mismatch at {path}");
        assert_eq!(a.xattrs, b.xattrs, "xattrs mismatch at {path}");
    }

    fn assert_content_eq(
        a: &LeafContent<Sha256HashValue>,
        b: &LeafContent<Sha256HashValue>,
        path: &str,
    ) {
        match (a, b) {
            (
                LeafContent::Regular(RegularFile::Inline(da)),
                LeafContent::Regular(RegularFile::Inline(db)),
            ) => assert_eq!(da, db, "inline content mismatch at {path}"),
            (
                LeafContent::Regular(RegularFile::External(ha, sa)),
                LeafContent::Regular(RegularFile::External(hb, sb)),
            ) => {
                assert_eq!(ha, hb, "external digest mismatch at {path}");
                assert_eq!(sa, sb, "external size mismatch at {path}");
            }
            (
                LeafContent::Regular(RegularFile::ExternalNoVerity(ha, sa)),
                LeafContent::Regular(RegularFile::ExternalNoVerity(hb, sb)),
            ) => {
                assert_eq!(ha, hb, "external-no-verity id mismatch at {path}");
                assert_eq!(sa, sb, "external-no-verity size mismatch at {path}");
            }
            (
                LeafContent::Regular(RegularFile::Sparse(sa)),
                LeafContent::Regular(RegularFile::Sparse(sb)),
            ) => assert_eq!(sa, sb, "sparse size mismatch at {path}"),
            (LeafContent::Symlink(sa), LeafContent::Symlink(sb)) => {
                assert_eq!(sa, sb, "symlink target mismatch at {path}")
            }
            (LeafContent::BlockDevice(ra), LeafContent::BlockDevice(rb)) => {
                assert_eq!(ra, rb, "blkdev rdev mismatch at {path}")
            }
            (LeafContent::CharacterDevice(ra), LeafContent::CharacterDevice(rb)) => {
                assert_eq!(ra, rb, "chrdev rdev mismatch at {path}")
            }
            (LeafContent::Fifo, LeafContent::Fifo)
            | (LeafContent::Socket, LeafContent::Socket) => {}
            _ => panic!("leaf content variant mismatch at {path}: {a:?} vs {b:?}"),
        }
    }

    fn assert_dirs_eq(
        a_dir: &Directory<Sha256HashValue>,
        a_fs: &FileSystem<Sha256HashValue>,
        b_dir: &Directory<Sha256HashValue>,
        b_fs: &FileSystem<Sha256HashValue>,
        leaf_map: &mut HashMap<LeafId, LeafId>,
        prefix: &str,
    ) {
        assert_stat_eq(&a_dir.stat, &b_dir.stat, prefix);
        let a_keys: Vec<_> = a_dir.entries.keys().collect();
        let b_keys: Vec<_> = b_dir.entries.keys().collect();
        assert_eq!(a_keys, b_keys, "directory keys mismatch at {prefix}");

        for (name, a_entry) in &a_dir.entries {
            let child_path = format!("{prefix}/{}", name.to_string_lossy());
            let b_entry = b_dir.entries.get(name).unwrap();
            match (a_entry, b_entry) {
                (Inode::Directory(da), Inode::Directory(db)) => {
                    assert_dirs_eq(da, a_fs, db, b_fs, leaf_map, &child_path);
                }
                (Inode::Leaf(la, _), Inode::Leaf(lb, _)) => {
                    if let Some(&mapped_b) = leaf_map.get(la) {
                        assert_eq!(mapped_b, *lb, "hardlink mismatch at {child_path}");
                    } else {
                        leaf_map.insert(*la, *lb);
                        let leaf_a = a_fs.leaf(*la);
                        let leaf_b = b_fs.leaf(*lb);
                        assert_stat_eq(&leaf_a.stat, &leaf_b.stat, &child_path);
                        assert_content_eq(&leaf_a.content, &leaf_b.content, &child_path);
                    }
                }
                _ => panic!("entry kind mismatch at {child_path}"),
            }
        }
    }

    fn assert_fs_eq(a: &FileSystem<Sha256HashValue>, b: &FileSystem<Sha256HashValue>) {
        let mut leaf_map = HashMap::new();
        assert_dirs_eq(&a.root, a, &b.root, b, &mut leaf_map, "");
    }

    fn validate_directory_entries(img: &Image, nid: u64, expected_names: &[&str]) {
        let inode = img.inode(nid).unwrap();
        assert!(inode.mode().is_dir(), "Expected directory inode");

        let mut found_names = Vec::new();
        if let Some(inline) = inode.inline() {
            let inline_block = DirectoryBlock::ref_from_bytes(inline).unwrap();
            for entry in inline_block.entries().unwrap() {
                let entry = entry.unwrap();
                found_names.push(String::from_utf8(entry.name.to_vec()).unwrap());
            }
        }
        for blkid in img.inode_blocks(&inode).unwrap() {
            let block = img.directory_block(blkid).unwrap();
            for entry in block.entries().unwrap() {
                let entry = entry.unwrap();
                found_names.push(String::from_utf8(entry.name.to_vec()).unwrap());
            }
        }

        found_names.sort();
        let mut expected_sorted: Vec<_> = expected_names.iter().map(|s| s.to_string()).collect();
        expected_sorted.sort();
        assert_eq!(found_names, expected_sorted, "Directory entries mismatch for nid {nid}");
    }

    #[test]
    fn test_empty_directory() {
        let mut t = TestTree::new();
        t.mkdir("empty_dir");
        let vfs = t.validate();
        let image = mkfs_erofs(&vfs);
        let img = Image::open(&image).unwrap();

        let root_nid = img.sb.root_nid.get() as u64;
        validate_directory_entries(&img, root_nid, &[".", "..", "empty_dir"]);

        let empty_dir_nid = img
            .find_child_nid(root_nid, b"empty_dir")
            .unwrap()
            .expect("empty_dir not found");
        validate_directory_entries(&img, empty_dir_nid, &[".", ".."]);
    }

    #[test]
    fn test_directory_with_inline_entries() {
        let mut t = TestTree::new();
        t.inline_file("dir1/file1", b"hello");
        t.inline_file("dir1/file2", b"world");
        let image = mkfs_erofs(&t.validate());
        let img = Image::open(&image).unwrap();

        let dir1_nid = img.lookup_path(Path::new("/dir1")).unwrap().unwrap();
        validate_directory_entries(&img, dir1_nid, &[".", "..", "file1", "file2"]);
    }

    #[test]
    fn test_directory_with_many_entries() {
        let mut t = TestTree::new();
        t.mkdir("bigdir");
        let mut expected = vec![".".to_string(), "..".to_string()];
        for i in 0..100 {
            let name = format!("file{i:03}");
            t.inline_file(&format!("bigdir/{name}"), b"hello");
            expected.push(name);
        }
        let image = mkfs_erofs(&t.validate());
        let img = Image::open(&image).unwrap();

        let bigdir_nid = img.lookup_path(Path::new("/bigdir")).unwrap().unwrap();
        let expected_refs: Vec<&str> = expected.iter().map(|s| s.as_str()).collect();
        validate_directory_entries(&img, bigdir_nid, &expected_refs);
    }

    #[test]
    fn test_nested_directories() {
        let mut t = TestTree::new();
        t.inline_file("a/b/c/file.txt", b"hello");
        let image = mkfs_erofs_with_options(&t.validate(), &ErofsOptions::default());
        let img = Image::open(&image).unwrap();

        let root_nid = img.sb.root_nid.get() as u64;
        validate_directory_entries(&img, root_nid, &[".", "..", "a"]);
        let a_nid = img.find_child_nid(root_nid, b"a").unwrap().unwrap();
        validate_directory_entries(&img, a_nid, &[".", "..", "b"]);
        let b_nid = img.find_child_nid(a_nid, b"b").unwrap().unwrap();
        validate_directory_entries(&img, b_nid, &[".", "..", "c"]);
        let c_nid = img.find_child_nid(b_nid, b"c").unwrap().unwrap();
        validate_directory_entries(&img, c_nid, &[".", "..", "file.txt"]);
    }

    #[test]
    fn test_mixed_entry_types() {
        let mut t = TestTree::new();
        t.inline_file("mixed/regular", b"content123");
        t.symlink("mixed/symlink", "/target");
        t.fifo("mixed/fifo");
        t.mkdir("mixed/subdir");
        let image = mkfs_erofs(&t.validate());
        let img = Image::open(&image).unwrap();

        let mixed_nid = img.lookup_path(Path::new("/mixed")).unwrap().unwrap();
        validate_directory_entries(
            &img,
            mixed_nid,
            &[".", "..", "regular", "symlink", "fifo", "subdir"],
        );
    }

    #[test]
    fn test_collect_objects_traversal() {
        let digest = Sha256HashValue::from_hex(&"ab".repeat(32)).unwrap();
        let mut t = TestTree::new();
        t.inline_file("dir1/file1", b"hello");
        t.external_file("dir2/subdir/ext", digest.clone(), 4096);
        let image = mkfs_erofs(&t.validate());

        let objs = collect_objects::<Sha256HashValue>(&image).unwrap();
        assert_eq!(objs.len(), 1);
        assert!(objs.contains(&digest));
    }

    #[test]
    fn test_round_trip_basic() {
        let mut t = TestTree::new();
        t.inline_file("file1", b"hello");
        t.inline_file("file2", b"world!");
        t.inline_file("dir1/nested", b"content1");
        let image = mkfs_erofs(&t.validate());
        let img = Image::open(&image).unwrap();

        let file1_nid = img.lookup_path(Path::new("/file1")).unwrap().unwrap();
        let file1_inode = img.inode(file1_nid).unwrap();
        assert!(!file1_inode.mode().is_dir());
        assert_eq!(file1_inode.size(), 5);
        assert_eq!(file1_inode.inline(), Some(b"hello".as_slice()));
    }

    #[test]
    fn test_erofs_to_filesystem_empty_root() {
        let vfs = TestTree::new().validate();
        let img = mkfs_erofs(&vfs);
        let rt = erofs_to_filesystem::<Sha256HashValue>(&img).unwrap();
        assert_fs_eq(&vfs.0, &rt);
    }

    #[test]
    fn test_erofs_to_filesystem_inline_files() {
        let mut t = TestTree::new();
        t.inline_file("empty", b"");
        t.inline_file("hello", b"hello");
        t.inline_file("world", b"world!");
        let vfs = t.validate();
        let img = mkfs_erofs(&vfs);
        let rt = erofs_to_filesystem::<Sha256HashValue>(&img).unwrap();
        assert_fs_eq(&vfs.0, &rt);
    }

    #[test]
    fn test_erofs_to_filesystem_symlinks() {
        let mut t = TestTree::new();
        t.symlink("link1", "/target");
        t.symlink("link2", "/other/path");
        let vfs = t.validate();
        let img = mkfs_erofs(&vfs);
        let rt = erofs_to_filesystem::<Sha256HashValue>(&img).unwrap();
        assert_fs_eq(&vfs.0, &rt);
    }

    #[test]
    fn test_erofs_to_filesystem_nested_dirs() {
        let mut t = TestTree::new();
        t.inline_file("a/b/c/file.txt", b"hello");
        t.inline_file("a/b/other", b"abc");
        let vfs = t.validate();
        let img = mkfs_erofs(&vfs);
        let rt = erofs_to_filesystem::<Sha256HashValue>(&img).unwrap();
        assert_fs_eq(&vfs.0, &rt);
    }

    #[test]
    fn test_erofs_to_filesystem_devices_and_fifos() {
        let mut t = TestTree::new();
        t.blkdev("blk", 2049, stat_mode(0o660));
        t.chrdev("chr", 1025, stat_mode(0o666));
        t.fifo("fifo");
        let vfs = t.validate();
        let img = mkfs_erofs(&vfs);
        let rt = erofs_to_filesystem::<Sha256HashValue>(&img).unwrap();
        assert_fs_eq(&vfs.0, &rt);
    }

    #[test]
    fn test_erofs_to_filesystem_xattrs() {
        let mut t = TestTree::new();
        t.with_root_xattr("security.selinux", b"system_u:object_r:root_t:s0");
        let mut fstat = stat_mode(0o644);
        fstat
            .xattrs
            .insert(Box::from(OsStr::new("user.myattr")), Box::from(b"myvalue".as_slice()));
        t.inline_file_stat("file", fstat, b"hello");
        let vfs = t.validate();
        let img = mkfs_erofs(&vfs);
        let rt = erofs_to_filesystem::<Sha256HashValue>(&img).unwrap();
        assert_fs_eq(&vfs.0, &rt);
    }

    #[test]
    fn test_erofs_to_filesystem_escaped_overlay_xattrs() {
        let mut t = TestTree::new();
        let mut fstat = stat_mode(0o644);
        fstat.xattrs.insert(
            Box::from(OsStr::new("trusted.overlay.custom")),
            Box::from(b"val".as_slice()),
        );
        t.inline_file_stat("file", fstat, b"hello");
        let vfs = t.validate();
        let img = mkfs_erofs(&vfs);
        let rt = erofs_to_filesystem::<Sha256HashValue>(&img).unwrap();
        assert_fs_eq(&vfs.0, &rt);
    }

    #[test]
    fn test_erofs_to_filesystem_external_file() {
        let digest = Sha256HashValue::from_hex(&"aa".repeat(32)).unwrap();
        let mut t = TestTree::new();
        t.external_file("ext", digest, 1_000_000_000);
        let vfs = t.validate();
        let img = mkfs_erofs(&vfs);
        let rt = erofs_to_filesystem::<Sha256HashValue>(&img).unwrap();
        assert_fs_eq(&vfs.0, &rt);
    }

    #[test]
    fn test_erofs_to_filesystem_hardlinks() {
        let mut t = TestTree::new();
        let orig_id = t.inline_file("original", b"hello_world");
        t.hardlink("hardlink", orig_id);
        let vfs = t.validate();
        let img = mkfs_erofs(&vfs);
        let rt = erofs_to_filesystem::<Sha256HashValue>(&img).unwrap();

        let rt_orig = rt.root.leaf_id(OsStr::new("original")).unwrap();
        let rt_link = rt.root.leaf_id(OsStr::new("hardlink")).unwrap();
        assert_eq!(rt_orig, rt_link, "hardlink entries should share the same LeafId");
        assert_fs_eq(&vfs.0, &rt);
    }

    #[test]
    fn test_erofs_to_filesystem_mixed_types() {
        let mut t = TestTree::new();
        t.blkdev("blk", 259, stat_full(0o660, 0, 6, 1000));
        t.chrdev("chr", 1025, stat_full(0o666, 0, 6, 1000));
        t.mkdir_stat("dir", stat_full(0o755, 42, 42, 2000));
        t.inline_file_stat("dir/nested", stat_full(0o644, 42, 42, 2000), b"abc");
        t.fifo("fifo");
        t.inline_file_stat("hello", stat_full(0o644, 1000, 1000, 1500), b"hello");
        t.symlink("link", "/target");
        let vfs = t.validate();
        let img = mkfs_erofs(&vfs);
        let rt = erofs_to_filesystem::<Sha256HashValue>(&img).unwrap();
        assert_fs_eq(&vfs.0, &rt);
    }

    #[test]
    fn test_restrict_to_composefs_rejects_unsupported_features() {
        let vfs = TestTree::new().validate();
        let base_image = mkfs_erofs_with_options(
            &vfs,
            &ErofsOptions::composefs(RedirectMode::Cas).with_sb_checksum(false),
        );

        Image::open(&base_image)
            .unwrap()
            .restrict_to_composefs()
            .expect("unmodified image should be accepted");

        const SB_OFFSET: usize = EROFS_SUPER_OFFSET;
        const FEATURE_COMPAT: usize = SB_OFFSET + 8;
        const EXTSLOTS: usize = SB_OFFSET + 13;
        const META_BLKADDR: usize = SB_OFFSET + 40;
        const FEATURE_INCOMPAT: usize = SB_OFFSET + 80;
        const AVAILABLE_COMPR_ALGS: usize = SB_OFFSET + 84;
        const EXTRA_DEVICES: usize = SB_OFFSET + 86;
        const XATTR_PREFIX_COUNT: usize = SB_OFFSET + 91;
        const PACKED_NID: usize = SB_OFFSET + 96;

        enum Mutation {
            U8(usize, u8),
            U16(usize, u16),
            U32(usize, u32),
            U64(usize, u64),
        }

        struct Case {
            name: &'static str,
            mutation: Mutation,
            expected_substr: &'static str,
        }

        let cases = [
            Case {
                name: "feature_incompat: LZ4_0PADDING",
                mutation: Mutation::U32(FEATURE_INCOMPAT, 0x1),
                expected_substr: "unsupported feature_incompat",
            },
            Case {
                name: "feature_incompat: DEVICE_TABLE",
                mutation: Mutation::U32(FEATURE_INCOMPAT, 0x8),
                expected_substr: "unsupported feature_incompat",
            },
            Case {
                name: "feature_incompat: FRAGMENTS",
                mutation: Mutation::U32(FEATURE_INCOMPAT, 0x20),
                expected_substr: "unsupported feature_incompat",
            },
            Case {
                name: "feature_compat: unknown bit",
                mutation: Mutation::U32(FEATURE_COMPAT, 0x100),
                expected_substr: "unsupported feature_compat",
            },
            Case {
                name: "available_compr_algs != 0",
                mutation: Mutation::U16(AVAILABLE_COMPR_ALGS, 1),
                expected_substr: "compression",
            },
            Case {
                name: "extra_devices != 0",
                mutation: Mutation::U16(EXTRA_DEVICES, 1),
                expected_substr: "multi-device",
            },
            Case {
                name: "extslots != 0",
                mutation: Mutation::U8(EXTSLOTS, 1),
                expected_substr: "extslots",
            },
            Case {
                name: "packed_nid != 0",
                mutation: Mutation::U64(PACKED_NID, 1),
                expected_substr: "packed",
            },
            Case {
                name: "meta_blkaddr != 0",
                mutation: Mutation::U32(META_BLKADDR, 1),
                expected_substr: "meta_blkaddr",
            },
            Case {
                name: "xattr_prefix_count != 0",
                mutation: Mutation::U8(XATTR_PREFIX_COUNT, 1),
                expected_substr: "xattr prefixes",
            },
        ];

        for case in &cases {
            let mut image = base_image.clone();
            match case.mutation {
                Mutation::U8(off, val) => image[off] = val,
                Mutation::U16(off, val) => image[off..off + 2].copy_from_slice(&val.to_le_bytes()),
                Mutation::U32(off, val) => image[off..off + 4].copy_from_slice(&val.to_le_bytes()),
                Mutation::U64(off, val) => image[off..off + 8].copy_from_slice(&val.to_le_bytes()),
            }

            let result = Image::open(&image).and_then(|img| img.restrict_to_composefs());
            let err = result.expect_err(&format!("{}: should have been rejected", case.name));
            let msg = format!("{err}");
            assert!(
                msg.contains(case.expected_substr),
                "{}: expected error containing {:?}, got: {msg}",
                case.name,
                case.expected_substr,
            );
        }
    }

    #[test]
    fn test_rejects_corrupted_dot_and_dotdot() {
        let mut t = TestTree::new();
        t.mkdir("dir");
        t.inline_file("file", b"hello");
        let base_image = mkfs_erofs_with_options(
            &t.validate(),
            &ErofsOptions::default().with_sb_checksum(false),
        );

        erofs_to_filesystem::<Sha256HashValue>(&base_image).unwrap();
        if let Some(ok) = run_fsck_erofs(&base_image) {
            assert!(ok, "fsck.erofs should accept unmodified image");
        }

        let img = Image::open(&base_image).unwrap();
        let dir_nid = img.lookup_path(Path::new("/dir")).unwrap().unwrap();
        let dir_inode = img.inode(dir_nid).unwrap();
        let dir_inline = dir_inode.inline().unwrap();
        let inline_offset = dir_inline.as_ptr() as usize - base_image.as_ptr() as usize;
        drop(img);

        for (name, entry_byte_offset, expected_error) in [
            ("corrupted '.' entry", 0usize, "'.'"),
            ("corrupted '..' entry", 12usize, "'..'"),
        ] {
            let mut image = base_image.clone();
            let entry_start = inline_offset + entry_byte_offset;
            let hdr = DirectoryEntryHeader::mut_from_bytes(
                &mut image[entry_start..entry_start + size_of::<DirectoryEntryHeader>()],
            )
            .unwrap();
            hdr.inode_offset = zerocopy::little_endian::U64::new(0xDEAD);

            let err = erofs_to_filesystem::<Sha256HashValue>(&image).unwrap_err();
            let msg = format!("{err:#}");
            assert!(msg.contains(expected_error), "{name}: got {msg}");
            if let Some(ok) = run_fsck_erofs(&image) {
                assert!(!ok, "{name}: fsck.erofs should reject corrupted dot entry");
            }
        }
    }

    #[test]
    fn test_rejects_corrupted_nlink() {
        let mut t = TestTree::new();
        t.inline_file("file", b"hello");
        let base_image = mkfs_erofs_with_options(
            &t.validate(),
            &ErofsOptions::default().with_sb_checksum(false),
        );
        erofs_to_filesystem::<Sha256HashValue>(&base_image).unwrap();

        let img = Image::open(&base_image).unwrap();
        let file_nid = img.lookup_path(Path::new("/file")).unwrap().unwrap();
        let is_extended = matches!(img.inode(file_nid).unwrap(), InodeType::Extended(_));
        let inodes_start = img.image.len() - img.inodes.len();
        let inode_slot_start = inodes_start + file_nid as usize * 32;
        drop(img);

        let mut image = base_image.clone();
        let slot = &mut image[inode_slot_start..];
        if is_extended {
            let hdr = ExtendedInodeHeader::mut_from_bytes(
                &mut slot[..size_of::<ExtendedInodeHeader>()],
            )
            .unwrap();
            hdr.nlink = zerocopy::little_endian::U32::new(5);
        } else {
            let hdr =
                CompactInodeHeader::mut_from_bytes(&mut slot[..size_of::<CompactInodeHeader>()])
                    .unwrap();
            hdr.nlink = zerocopy::little_endian::U16::new(5);
        }

        let err = erofs_to_filesystem::<Sha256HashValue>(&image).unwrap_err();
        assert!(format!("{err:#}").contains("nlink mismatch"));
    }

    #[test]
    fn test_rejects_corrupted_directory_nlink() {
        let mut t = TestTree::new();
        t.mkdir("dir");
        t.inline_file("file", b"hello");
        let base_image = mkfs_erofs_with_options(
            &t.validate(),
            &ErofsOptions::default().with_sb_checksum(false),
        );
        erofs_to_filesystem::<Sha256HashValue>(&base_image).unwrap();

        let img = Image::open(&base_image).unwrap();
        let dir_nid = img.lookup_path(Path::new("/dir")).unwrap().unwrap();
        let is_extended = matches!(img.inode(dir_nid).unwrap(), InodeType::Extended(_));
        let inodes_start = img.image.len() - img.inodes.len();
        let inode_slot_start = inodes_start + dir_nid as usize * 32;
        drop(img);

        let mut image = base_image.clone();
        let slot = &mut image[inode_slot_start..];
        if is_extended {
            let hdr = ExtendedInodeHeader::mut_from_bytes(
                &mut slot[..size_of::<ExtendedInodeHeader>()],
            )
            .unwrap();
            hdr.nlink = zerocopy::little_endian::U32::new(99);
        } else {
            let hdr =
                CompactInodeHeader::mut_from_bytes(&mut slot[..size_of::<CompactInodeHeader>()])
                    .unwrap();
            hdr.nlink = zerocopy::little_endian::U16::new(99);
        }

        let err = erofs_to_filesystem::<Sha256HashValue>(&image).unwrap_err();
        assert!(format!("{err:#}").contains("nlink mismatch"));
    }

    #[test]
    fn test_inode_blocks_rejects_oversized_range() {
        let vfs = TestTree::new().validate();
        let mut image = mkfs_erofs_with_options(
            &vfs,
            &ErofsOptions::default().with_sb_checksum(false),
        );

        let img = Image::open(&image).unwrap();
        let root_nid = img.sb.root_nid.get() as u64;
        let block_size = img.block_size;
        let is_extended = matches!(img.inode(root_nid).unwrap(), InodeType::Extended(_));
        let inodes_start = img.image.len() - img.inodes.len();
        let inode_slot_start = inodes_start + root_nid as usize * 32;
        drop(img);

        let huge_size: u64 = (block_size as u64) * 1_000_000_000;
        let slot = &mut image[inode_slot_start..];
        if is_extended {
            let hdr = ExtendedInodeHeader::mut_from_bytes(
                &mut slot[..size_of::<ExtendedInodeHeader>()],
            )
            .unwrap();
            hdr.size = zerocopy::little_endian::U64::new(huge_size);
        } else {
            let hdr =
                CompactInodeHeader::mut_from_bytes(&mut slot[..size_of::<CompactInodeHeader>()])
                    .unwrap();
            hdr.size = zerocopy::little_endian::U32::new(huge_size as u32);
        }

        let img = Image::open(&image).unwrap();
        let root = img.root().unwrap();
        let err = img.inode_blocks(&root).unwrap_err().to_string();
        assert!(err.contains("exceeds image"), "unexpected error: {err}");
    }

    #[test]
    fn test_duplicate_dirent_rejected() {
        let mut t = TestTree::new();
        t.inline_file("aaa", b"hello");
        t.inline_file("bbb", b"world");
        let image = mkfs_erofs_with_options(
            &t.validate(),
            &ErofsOptions::default().with_sb_checksum(false),
        );

        erofs_to_filesystem::<Sha256HashValue>(&image).unwrap();

        let mut bad = image.clone();
        let pos = bad
            .windows(3)
            .position(|w| w == b"bbb")
            .expect("filename not found in image");
        bad[pos..pos + 3].copy_from_slice(b"aaa");

        let err = erofs_to_filesystem::<Sha256HashValue>(&bad).unwrap_err();
        assert!(format!("{err:#}").contains("Duplicate directory entry"));
    }

    #[test]
    fn test_symlink_block_boundary_euclean_regression() {
        let mut t = TestTree::with_root_mtime(0);
        for i in 0..120usize {
            t.fifo(&format!("filler{i:03}"));
        }
        let target = "/etc/pki/ca-trust/source";
        let mut sym_stat = stat_full(0o777, 0, 0, 0);
        sym_stat.xattrs.insert(
            Box::from(OsStr::new("security.selinux")),
            Box::from(&b"system_u:object_r:cert_t:s0\0system_u:object_r:cert_t:s0\0"[..54]),
        );
        t.symlink_stat("victim", sym_stat, target);

        let image = mkfs_erofs(&t.validate());
        Image::open(&image)
            .unwrap()
            .fsck_metadata()
            .expect("writer should produce valid inline symlink layout");

        let fs_rt = erofs_to_filesystem::<Sha256HashValue>(&image).unwrap();
        let victim_id = fs_rt.root.leaf_id(OsStr::new("victim")).unwrap();
        match &fs_rt.leaves[victim_id.0].content {
            LeafContent::Symlink(s) => assert_eq!(s.as_ref(), OsStr::new(target)),
            other => panic!("expected symlink, got {other:?}"),
        }
    }

    #[test]
    fn test_inline_layout_validator_catches_bad_layout() {
        let mut t = TestTree::with_root_mtime(0);
        for i in 0..55usize {
            t.fifo(&format!("f{i:02}"));
        }
        let target = "a".repeat(1024);
        t.symlink_stat("link", stat_full(0o777, 0, 0, 0), &target);
        let vfs = t.validate();
        let opts = ErofsOptions::default().with_sb_checksum(false);

        let good_image = mkfs_erofs_with_options(&vfs, &opts);
        Image::open(&good_image)
            .unwrap()
            .fsck_metadata()
            .expect("valid image should pass");

        let mut faults = WriterFaults::new(42);
        faults.skip_symlink_pad_rate = 1.0;
        let bad_image = mkfs_erofs_with_faults(&vfs, &opts, faults);

        let img = Image::open(&bad_image).unwrap();
        let link_nid = img.lookup_path(Path::new("/link")).unwrap().unwrap();
        let pos_in_block = ((link_nid * 32) as usize) % 4096;
        assert!(
            pos_in_block + 32 + target.len() > 4096,
            "expected crossing layout, got pos_in_block={pos_in_block}"
        );

        let msg = img.fsck_metadata().unwrap_err().to_string();
        assert!(msg.contains("EUCLEAN") || msg.contains("nid"), "got: {msg}");
    }

    #[test]
    fn test_negative_mtime_does_not_corrupt_build_time() {
        let mut t = TestTree::new();
        t.inline_file_stat("neg", stat_full(0o644, 0, 0, -1), b"");
        let image = mkfs_erofs(&t.validate());
        let img = Image::open(&image).unwrap();
        assert_eq!(img.sb.build_time.get(), 1000);
    }

    #[test]
    fn test_multiblock_directory_round_trip() {
        let mut t = TestTree::new();
        t.mkdir("bigdir");
        let mut expected_names = vec![".".to_string(), "..".to_string()];
        for i in 0..50usize {
            let name = format!("{:0>90}", i);
            t.inline_file(&format!("bigdir/{name}"), b"");
            expected_names.push(name);
        }
        let image = mkfs_erofs(&t.validate());
        let img = Image::open(&image).unwrap();

        let bigdir_nid = img.lookup_path(Path::new("/bigdir")).unwrap().unwrap();
        let expected_refs: Vec<&str> = expected_names.iter().map(|s| s.as_str()).collect();
        validate_directory_entries(&img, bigdir_nid, &expected_refs);

        erofs_to_filesystem::<Sha256HashValue>(&image).unwrap();
        if let Some(ok) = run_fsck_erofs(&image) {
            assert!(ok, "fsck.erofs failed on multi-block directory image");
        }
    }

    #[test]
    fn test_hardlinked_whiteout_writer_rejects() {
        let mut fs = FileSystem::<Sha256HashValue>::new(stat_mode(0o755));
        let leaf_id = fs.push_leaf(stat_mode(0o644), LeafContent::CharacterDevice(0));
        fs.root.insert(OsStr::new("whiteout"), Inode::leaf(leaf_id));
        fs.root
            .insert(OsStr::new("hardlink_to_whiteout"), Inode::leaf(leaf_id));

        let err = ValidatedFileSystem::new(fs).unwrap_err();
        assert!(err.to_string().contains("whiteout inode has nlink > 1"));
    }

    #[test]
    fn test_hardlinked_whiteout_reader_rejects() {
        let mut t = TestTree::new();
        let id = t.chrdev("chardev", 1, stat_mode(0o644));
        t.hardlink("hardlink_to_chardev", id);
        let base_image = mkfs_erofs_with_options(
            &t.validate(),
            &ErofsOptions::default().with_sb_checksum(false),
        );

        erofs_to_filesystem::<Sha256HashValue>(&base_image).unwrap();

        let img = Image::open(&base_image).unwrap();
        let chardev_nid = img.lookup_path(Path::new("/chardev")).unwrap().unwrap();
        let is_extended = matches!(img.inode(chardev_nid).unwrap(), InodeType::Extended(_));
        let inodes_start = img.image.len() - img.inodes.len();
        let inode_slot_start = inodes_start + chardev_nid as usize * 32;
        drop(img);

        let mut image = base_image.to_vec();
        let slot = &mut image[inode_slot_start..];
        if is_extended {
            let hdr = ExtendedInodeHeader::mut_from_bytes(
                &mut slot[..size_of::<ExtendedInodeHeader>()],
            )
            .unwrap();
            assert_eq!(hdr.u.get(), 1);
            hdr.u = zerocopy::little_endian::U32::new(0);
        } else {
            let hdr =
                CompactInodeHeader::mut_from_bytes(&mut slot[..size_of::<CompactInodeHeader>()])
                    .unwrap();
            assert_eq!(hdr.u.get(), 1);
            hdr.u = zerocopy::little_endian::U32::new(0);
        }

        let err = erofs_to_filesystem::<Sha256HashValue>(&image).unwrap_err();
        assert!(format!("{err:#}").contains("nlink"));
    }

    #[test]
    fn test_sb_checksum_valid_and_detects_corruption() {
        let mut t = TestTree::new();
        t.inline_file("file.txt", b"checksum test");
        let image = mkfs_erofs_with_options(&t.validate(), &ErofsOptions::default());

        let img = Image::open(&image).unwrap().validate_erofs().unwrap();
        img.verify_superblock_checksum().unwrap();
        erofs_to_filesystem::<Sha256HashValue>(&image).unwrap();
        if let Some(ok) = run_fsck_erofs(&image) {
            assert!(ok, "fsck.erofs must accept our CRC32C superblock checksum");
        }

        // Corrupt a field inside the superblock (volume_name byte in block 0).
        let mut corrupt_sb = image.to_vec();
        corrupt_sb[EROFS_SUPER_OFFSET + 48] ^= 0x01;
        let err = Image::open(&corrupt_sb)
            .unwrap()
            .verify_superblock_checksum()
            .unwrap_err();
        assert!(err.to_string().contains("checksum"), "got: {err}");
        assert!(erofs_to_filesystem::<Sha256HashValue>(&corrupt_sb).is_err());
        if let Some(out) = run_fsck_erofs_output(&corrupt_sb) {
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                !out.status.success() || stderr.contains("checksum"),
                "fsck.erofs must report superblock checksum error: stderr={stderr}"
            );
        }

        // Corrupt a byte in a block-0 inode (block 0 beyond superblock is covered by SB_CHKSUM).
        let mut corrupt_inode_blk0 = image.to_vec();
        corrupt_inode_blk0[EROFS_SUPER_OFFSET + size_of::<Superblock>() + 2] ^= 0x80;
        let err = Image::open(&corrupt_inode_blk0)
            .unwrap()
            .verify_superblock_checksum()
            .unwrap_err();
        assert!(err.to_string().contains("checksum"), "got: {err}");
        assert!(erofs_to_filesystem::<Sha256HashValue>(&corrupt_inode_blk0).is_err());
        if let Some(out) = run_fsck_erofs_output(&corrupt_inode_blk0) {
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                !out.status.success() || stderr.contains("checksum"),
                "fsck.erofs must report block-0 inode checksum error: stderr={stderr}"
            );
        }
    }

    #[test]
    fn test_pure_erofs_multiblock_files_and_fsck_extract() {
        let sizes = [0usize, 100, 2048, 2049, 4096, 4500, 10_000];
        let mut t = TestTree::new();
        t.with_root_xattr("security.selinux", b"system_u:object_r:root_t:s0");
        let mut expected = BTreeMap::new();

        for &sz in &sizes {
            let mut st = stat_mode(0o644);
            st.xattrs
                .insert(Box::from(OsStr::new("lustre.foo")), Box::from(b"bar".as_slice()));
            let payload: Vec<u8> = (0..sz).map(|i| ((i * 17 + sz) & 0xff) as u8).collect();
            let path = format!("data/f_{sz}");
            t.inline_file_stat(&path, st, &payload);
            expected.insert(path, payload);
        }
        let target_id = t.inline_file("shared_a", b"hardlink content");
        t.hardlink("shared_b", target_id);
        t.symlink("sym", "/data/f_100");

        let uuid = [0x42u8; 16];
        let opts = ErofsOptions::default()
            .with_uuid(uuid)
            .with_volume_name("test-vol")
            .unwrap();
        let vfs = t.validate();
        let image = mkfs_erofs_with_options(&vfs, &opts);

        let img = Image::open(&image).unwrap().validate_erofs().unwrap();
        assert!(img.composefs_header().is_none());
        assert_eq!(img.uuid(), uuid);
        assert_eq!(&img.superblock().volume_name[..8], b"test-vol");

        for (path, exp) in &expected {
            let nid = img.lookup_path(Path::new(path)).unwrap().unwrap();
            let inode = img.inode(nid).unwrap();
            assert_eq!(img.read_file_data(&inode).unwrap(), *exp, "read {path}");
        }

        let rt = erofs_to_filesystem::<Sha256HashValue>(&image).unwrap();
        assert_fs_eq(&vfs.0, &rt);

        if have_fsck_erofs() {
            let td = tempfile::TempDir::new().unwrap();
            let img_path = td.path().join("vol.erofs");
            let extract_dir = td.path().join("out");
            std::fs::write(&img_path, &image).unwrap();
            let status = std::process::Command::new("fsck.erofs")
                .arg(format!("--extract={}", extract_dir.display()))
                .arg(&img_path)
                .output()
                .unwrap();
            assert!(
                status.status.success(),
                "fsck.erofs --extract failed: {}",
                String::from_utf8_lossy(&status.stderr)
            );
            for (path, exp) in &expected {
                let got = std::fs::read(extract_dir.join(path)).unwrap();
                assert_eq!(got, *exp, "fsck.erofs extracted mismatch for {path}");
            }
            assert_eq!(
                std::fs::read(extract_dir.join("shared_a")).unwrap(),
                b"hardlink content"
            );
            assert_eq!(
                std::fs::read(extract_dir.join("shared_b")).unwrap(),
                b"hardlink content"
            );
        }
    }

    #[test]
    fn test_read_real_mkfs_erofs_image() {
        if !have_mkfs_erofs() {
            return;
        }
        let td = tempfile::TempDir::new().unwrap();
        let src = td.path().join("src");
        std::fs::create_dir_all(src.join("sub")).unwrap();

        let small: Vec<u8> = b"hello mkfs.erofs\n".to_vec();
        let medium: Vec<u8> = (0..5000).map(|i| (i & 0xff) as u8).collect();
        let large: Vec<u8> = (0..12_000).map(|i| ((i * 7) & 0xff) as u8).collect();

        std::fs::write(src.join("small.txt"), &small).unwrap();
        std::fs::write(src.join("sub/medium.bin"), &medium).unwrap();
        std::fs::write(src.join("sub/large.bin"), &large).unwrap();
        std::fs::hard_link(src.join("small.txt"), src.join("sub/small_link.txt")).unwrap();
        std::os::unix::fs::symlink("../small.txt", src.join("sub/sym")).unwrap();

        let img_path = td.path().join("real.erofs");
        let uuid_str = "01020304-0506-0708-090a-0b0c0d0e0f10";
        let output = std::process::Command::new("mkfs.erofs")
            .args(["-L", "mkfs-test", "-U", uuid_str])
            .arg(&img_path)
            .arg(&src)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "mkfs.erofs failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        let bytes = std::fs::read(&img_path).unwrap();
        let img = Image::open(&bytes).unwrap().validate_erofs().unwrap();
        assert!(img.composefs_header().is_none());
        assert_eq!(&img.superblock().volume_name[..9], b"mkfs-test");
        assert_eq!(
            img.uuid(),
            [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]
        );
        img.verify_superblock_checksum().unwrap();

        for (p, exp) in [
            ("small.txt", &small),
            ("sub/medium.bin", &medium),
            ("sub/large.bin", &large),
            ("sub/small_link.txt", &small),
        ] {
            let nid = img.lookup_path(Path::new(p)).unwrap().unwrap();
            let inode = img.inode(nid).unwrap();
            assert_eq!(&img.read_file_data(&inode).unwrap(), exp, "mismatch on {p}");
        }

        let sym_nid = img.lookup_path(Path::new("sub/sym")).unwrap().unwrap();
        let sym_inode = img.inode(sym_nid).unwrap();
        assert_eq!(img.read_file_data(&sym_inode).unwrap(), b"../small.txt");

        let fs_rt = erofs_to_filesystem::<Sha256HashValue>(&bytes).unwrap();
        assert!(fs_rt.root.leaf_id(OsStr::new("small.txt")).is_ok());
    }

    #[test]
    fn test_collect_external_files_cas_and_native_with_hardlinks() {
        let digest = Sha256HashValue::EMPTY;
        let cas_redirect = format!("/{}", digest.to_object_pathname());

        let dir_stat = Stat {
            st_mode: 0o755,
            st_uid: 0,
            st_gid: 0,
            st_mtim_sec: 0,
            st_mtim_nsec: 0,
            xattrs: BTreeMap::new(),
        };
        let mut root_dir = Directory::<Sha256HashValue>::new(dir_stat.clone());
        let mut bin_dir = Directory::<Sha256HashValue>::new(dir_stat);
        bin_dir.insert(OsStr::new("app"), Inode::leaf(LeafId(0)));
        bin_dir.insert(OsStr::new("app-link"), Inode::leaf(LeafId(0)));
        bin_dir.insert(OsStr::new("inline"), Inode::leaf(LeafId(1)));
        root_dir.insert(OsStr::new("bin"), Inode::Directory(Box::new(bin_dir)));

        let leaves = vec![
            Leaf {
                stat: Stat {
                    st_mode: 0o755,
                    st_uid: 0,
                    st_gid: 0,
                    st_mtim_sec: 0,
                    st_mtim_nsec: 0,
                    xattrs: BTreeMap::new(),
                },
                content: LeafContent::Regular(RegularFile::External(digest.clone(), 4096)),
            },
            Leaf {
                stat: Stat {
                    st_mode: 0o644,
                    st_uid: 0,
                    st_gid: 0,
                    st_mtim_sec: 0,
                    st_mtim_nsec: 0,
                    xattrs: BTreeMap::new(),
                },
                content: LeafContent::Regular(RegularFile::Inline(Box::from(b"hi".as_slice()))),
            },
        ];

        let fs = FileSystem {
            root: root_dir,
            leaves,
        };
        let validated = ValidatedFileSystem::new(fs).unwrap();

        let cas_img = mkfs_erofs(&validated);
        let cas_entries = collect_external_files(&cas_img).unwrap();
        assert_eq!(cas_entries.len(), 2);
        assert_eq!(cas_entries[0].path, b"/bin/app");
        assert_eq!(
            cas_entries[0].redirect.as_deref(),
            Some(cas_redirect.as_bytes())
        );
        assert_eq!(cas_entries[0].digest, <[u8; 32]>::from(digest.clone()));
        assert_eq!(cas_entries[0].size, 4096);
        assert_eq!(cas_entries[0].mode, 0o755);
        assert_eq!(cas_entries[1].path, b"/bin/app-link");

        let native_img = mkfs_erofs_with_redirect(&validated, RedirectMode::Native);
        let native_entries = collect_external_files(&native_img).unwrap();
        assert_eq!(native_entries.len(), 2);
        assert_eq!(native_entries[0].path, b"/bin/app");
        assert_eq!(
            native_entries[0].redirect.as_deref(),
            Some(b"/bin/app".as_slice())
        );
        assert_eq!(native_entries[1].path, b"/bin/app-link");
        assert_eq!(
            native_entries[1].redirect.as_deref(),
            Some(b"/bin/app".as_slice())
        );
    }

    #[test]
    fn test_rejects_unsafe_dirent_names() {
        let assert_all_readers_reject = |case: &str, bad: &[u8]| {
            assert!(
                erofs_to_filesystem::<Sha256HashValue>(bad).is_err(),
                "{case}: erofs_to_filesystem unexpectedly accepted unsafe dirent"
            );
            assert!(
                collect_objects::<Sha256HashValue>(bad).is_err(),
                "{case}: collect_objects unexpectedly accepted unsafe dirent"
            );
            assert!(
                collect_external_files(bad).is_err(),
                "{case}: collect_external_files unexpectedly accepted unsafe dirent"
            );
        };

        // 1. Valid 255-byte name still succeeds across all readers.
        let max_valid_name = "k".repeat(255);
        let mut t_max = TestTree::new();
        t_max.inline_file(&max_valid_name, b"ok");
        let valid_img = mkfs_erofs(&t_max.validate());
        erofs_to_filesystem::<Sha256HashValue>(&valid_img).unwrap();
        collect_objects::<Sha256HashValue>(&valid_img).unwrap();
        collect_external_files(&valid_img).unwrap();

        // 2. Slash and non-last embedded NUL, plus empty non-last and empty last names
        // in an inline root directory.
        let mut t_small = TestTree::new();
        t_small.inline_file("aaa_safe", b"1");
        t_small.inline_file("bbb_safe", b"2");
        t_small.inline_file("zzz_tail", b"3");
        let small_img = mkfs_erofs_with_options(
            &t_small.validate(),
            &ErofsOptions::default().with_sb_checksum(false),
        );

        for (case, needle, replacement) in [
            ("slash in dirent", b"aaa_safe".as_slice(), b"aaa/safe".as_slice()),
            (
                "embedded NUL in non-last dirent",
                b"aaa_safe".as_slice(),
                b"aaa\0safe".as_slice(),
            ),
            (
                "empty last dirent",
                b"zzz_tail".as_slice(),
                b"\0\0\0\0\0\0\0\0".as_slice(),
            ),
        ] {
            let mut bad = small_img.clone();
            let pos = bad
                .windows(needle.len())
                .position(|w| w == needle)
                .unwrap();
            bad[pos..pos + replacement.len()].copy_from_slice(replacement);
            assert_all_readers_reject(case, &bad);
        }

        // Empty non-last entry by making `bbb_safe` header name_offset == `aaa_safe` name_offset.
        {
            let img = Image::open(&small_img).unwrap();
            let root_nid = img.sb.root_nid.get() as u64;
            let root_inode = img.inode(root_nid).unwrap();
            let root_inline = root_inode.inline().unwrap();
            let inline_off = root_inline.as_ptr() as usize - small_img.as_ptr() as usize;
            let hdrs = DirectoryBlock::ref_from_bytes(root_inline)
                .unwrap()
                .get_entry_headers()
                .unwrap();
            let aaa_off = hdrs[2].name_offset.get();
            drop(img);

            let mut bad = small_img.clone();
            let bbb_hdr_off = inline_off + 3 * size_of::<DirectoryEntryHeader>();
            let bbb_hdr = DirectoryEntryHeader::mut_from_bytes(
                &mut bad[bbb_hdr_off..bbb_hdr_off + size_of::<DirectoryEntryHeader>()],
            )
            .unwrap();
            bbb_hdr.name_offset = zerocopy::little_endian::U16::new(aaa_off);
            assert_all_readers_reject("empty non-last dirent", &bad);
        }

        // 3. Full 4 KiB directory block: test embedded NUL in last entry and >255-byte name.
        let mut t_block = TestTree::new();
        for i in 0..160usize {
            t_block.inline_file(&format!("f{i:03}"), b"v");
        }
        t_block.inline_file("zzz", b"last");
        let block_img = mkfs_erofs_with_options(
            &t_block.validate(),
            &ErofsOptions::default().with_sb_checksum(false),
        );

        let img = Image::open(&block_img).unwrap();
        let root_inode = img.inode(img.sb.root_nid.get() as u64).unwrap();
        let blocks: Vec<u64> = img.inode_blocks(&root_inode).unwrap().collect();
        assert_eq!(blocks.len(), 1);
        let dir_block_bytes = img.block(blocks[0]).unwrap();
        let block_off = dir_block_bytes.as_ptr() as usize - block_img.as_ptr() as usize;
        let dir_block = DirectoryBlock::ref_from_bytes(dir_block_bytes).unwrap();
        let n_entries = dir_block.n_entries().unwrap();
        let last_name_off = dir_block
            .get_entry_header(n_entries - 1)
            .unwrap()
            .name_offset
            .get() as usize;
        assert!(4096 - last_name_off >= 260);
        drop(img);

        // Embedded NUL in last entry: `z\0zzz` followed by NUL padding.
        {
            let mut bad = block_img.clone();
            let start = block_off + last_name_off;
            bad[start..start + 5].copy_from_slice(b"z\0zzz");
            assert_all_readers_reject("embedded NUL in last dirent", &bad);
        }

        // 256-byte name in last entry (> 255).
        {
            let mut bad = block_img.clone();
            let start = block_off + last_name_off;
            bad[start..start + 256].fill(b'x');
            assert_all_readers_reject("256-byte dirent name", &bad);
        }
    }

    #[test]
    fn test_erofs_to_filesystem_rejects_directory_hardlinks() {
        // Build a depth-20 chain where every level has two subdirectories (`a` continuing
        // down, `b` sibling). Patching every `b` entry to point to `a` turns the tree into
        // a 2^20-path DAG with matching `.` and `..` entries.
        let mut t = TestTree::new();
        let mut prefix = String::new();
        for depth in 0..20 {
            let a_path = if prefix.is_empty() {
                format!("a{depth:02}")
            } else {
                format!("{prefix}/a{depth:02}")
            };
            let b_path = if prefix.is_empty() {
                format!("b{depth:02}")
            } else {
                format!("{prefix}/b{depth:02}")
            };
            t.mkdir(&a_path);
            t.mkdir(&b_path);
            prefix = a_path;
        }
        t.inline_file(&format!("{prefix}/leaf"), b"hi");

        let base_image = mkfs_erofs_with_options(
            &t.validate(),
            &ErofsOptions::default().with_sb_checksum(false),
        );

        let mut patch_pairs = Vec::new();
        {
            let img = Image::open(&base_image).unwrap();
            let mut cur_nid = img.sb.root_nid.get() as u64;
            for depth in 0..20 {
                let a_name = format!("a{depth:02}");
                let b_name = format!("b{depth:02}");
                let a_nid = img.find_child_nid(cur_nid, a_name.as_bytes()).unwrap().unwrap();
                let cur_inode = img.inode(cur_nid).unwrap();
                let inline = cur_inode.inline().unwrap();
                let inline_off = inline.as_ptr() as usize - base_image.as_ptr() as usize;
                let block = DirectoryBlock::ref_from_bytes(inline).unwrap();
                for (idx, entry) in block.entries().unwrap().enumerate() {
                    let entry = entry.unwrap();
                    if entry.name == b_name.as_bytes() {
                        patch_pairs.push((
                            inline_off + idx * size_of::<DirectoryEntryHeader>(),
                            a_nid,
                        ));
                    }
                }
                cur_nid = a_nid;
            }
        }
        assert_eq!(patch_pairs.len(), 20);

        let mut bad = base_image;
        for (hdr_off, target_nid) in patch_pairs {
            let hdr = DirectoryEntryHeader::mut_from_bytes(
                &mut bad[hdr_off..hdr_off + size_of::<DirectoryEntryHeader>()],
            )
            .unwrap();
            hdr.inode_offset = zerocopy::little_endian::U64::new(target_nid);
        }

        let err = erofs_to_filesystem::<Sha256HashValue>(&bad).unwrap_err();
        assert!(
            err.chain().any(|cause| {
                matches!(
                    cause.downcast_ref::<ErofsReaderError>(),
                    Some(ErofsReaderError::DirectoryHardlinks)
                )
            }),
            "expected DirectoryHardlinks error, got: {err:#}"
        );
        assert!(matches!(
            collect_external_files(&bad),
            Err(ErofsReaderError::DirectoryHardlinks)
        ));
    }

    #[test]
    fn test_inode_size_exceeding_image_rejected_without_composefs_header() {
        let mut t = TestTree::new();
        t.inline_file("tiny", b"abc");
        let base_image = mkfs_erofs_with_options(
            &t.validate(),
            &ErofsOptions::default().with_sb_checksum(false),
        );
        let img = Image::open(&base_image).unwrap().validate_erofs().unwrap();
        assert!(img.composefs_header().is_none());
        let nid = img.lookup_path(Path::new("/tiny")).unwrap().unwrap();
        let is_extended = matches!(img.inode(nid).unwrap(), InodeType::Extended(_));
        let inodes_start = img.image.len() - img.inodes.len();
        let inode_slot_start = inodes_start + nid as usize * 32;
        let oversize = (base_image.len() as u64) + 1;
        drop(img);

        let mut bad = base_image.clone();
        let slot = &mut bad[inode_slot_start..];
        if is_extended {
            let hdr = ExtendedInodeHeader::mut_from_bytes(
                &mut slot[..size_of::<ExtendedInodeHeader>()],
            )
            .unwrap();
            hdr.size = zerocopy::little_endian::U64::new(oversize);
        } else {
            let hdr =
                CompactInodeHeader::mut_from_bytes(&mut slot[..size_of::<CompactInodeHeader>()])
                    .unwrap();
            hdr.size = zerocopy::little_endian::U32::new(oversize as u32);
        }

        let img = Image::open(&bad).unwrap().validate_erofs().unwrap();
        let inode = img.inode(nid).unwrap();
        assert!(
            img.inode_blocks(&inode)
                .unwrap_err()
                .to_string()
                .contains("exceeds image")
        );
        assert!(erofs_to_filesystem::<Sha256HashValue>(&bad).is_err());
    }

    #[test]
    fn test_malformed_overlay_xattrs_always_rejected() {
        let assert_all_readers_reject = |case: &str, bad: &[u8]| {
            assert!(
                collect_objects::<Sha256HashValue>(bad).is_err(),
                "{case}: collect_objects must reject"
            );
            assert!(
                collect_external_files(bad).is_err(),
                "{case}: collect_external_files must reject"
            );
            assert!(
                erofs_to_filesystem::<Sha256HashValue>(bad).is_err(),
                "{case}: erofs_to_filesystem must reject"
            );
        };

        let digest_a = Sha256HashValue::from([0x11u8; 32]);
        let digest_b = Sha256HashValue::from([0x22u8; 32]);

        // (a) Truncated / wrong-length trusted.overlay.metacopy on non-composefs EROFS image.
        {
            let mut t = TestTree::new();
            let mut st = stat_mode(0o644);
            st.xattrs.insert(
                Box::from(OsStr::new("trusted.overlay.metacopy")),
                Box::from(b"short".as_slice()),
            );
            t.inline_file_stat("bad_meta", st, b"hi");
            let img = mkfs_erofs_with_options(
                &t.validate(),
                &ErofsOptions::default().with_sb_checksum(false),
            );
            assert_all_readers_reject("truncated overlay.metacopy", &img);
        }

        // (b) Invalid version / algo / flags in 36-byte trusted.overlay.metacopy.
        {
            let mut t = TestTree::new();
            t.external_file("ext", digest_a.clone(), 4096);
            let base = mkfs_erofs_with_options(
                &t.validate(),
                &ErofsOptions::default().with_sb_checksum(false),
            );
            let meta_bytes = OverlayMetacopy::new(&digest_a).as_bytes().to_vec();
            let pos = base
                .windows(meta_bytes.len())
                .position(|w| w == meta_bytes.as_slice())
                .unwrap();
            let mut bad = base.clone();
            bad[pos] = 9; // invalid version != 0
            assert_all_readers_reject("bad metacopy version", &bad);
        }

        // (c) Non-CAS redirect without metacopy digest (e.g. "/etc/shadow").
        {
            let mut t = TestTree::new();
            let mut st = stat_mode(0o644);
            st.xattrs.insert(
                Box::from(OsStr::new("trusted.overlay.redirect")),
                Box::from(b"/etc/shadow".as_slice()),
            );
            t.inline_file_stat("evil_redir", st, b"x");
            let img = mkfs_erofs_with_options(
                &t.validate(),
                &ErofsOptions::default().with_sb_checksum(false),
            );
            assert_all_readers_reject("non-CAS redirect without metacopy", &img);
        }

        // (d) Mismatched metacopy digest vs CAS redirect object pathname.
        {
            let mut t = TestTree::new();
            let mut st = stat_mode(0o644);
            st.xattrs.insert(
                Box::from(OsStr::new("trusted.overlay.metacopy")),
                Box::from(OverlayMetacopy::new(&digest_a).as_bytes()),
            );
            let bad_cas = format!("/{}", digest_b.to_object_pathname());
            st.xattrs.insert(
                Box::from(OsStr::new("trusted.overlay.redirect")),
                Box::from(bad_cas.as_bytes()),
            );
            t.inline_file_stat("mismatch", st, b"x");
            let img = mkfs_erofs_with_options(
                &t.validate(),
                &ErofsOptions::default().with_sb_checksum(false),
            );
            assert_all_readers_reject("metacopy/redirect digest mismatch", &img);
        }

        // (e) Redirect containing traversal segment `..`.
        {
            let mut t = TestTree::new();
            let mut st = stat_mode(0o644);
            st.xattrs.insert(
                Box::from(OsStr::new("trusted.overlay.metacopy")),
                Box::from(OverlayMetacopy::new(&digest_a).as_bytes()),
            );
            st.xattrs.insert(
                Box::from(OsStr::new("trusted.overlay.redirect")),
                Box::from(b"/bin/../etc/passwd".as_slice()),
            );
            t.inline_file_stat("dotdot_redir", st, b"x");
            let img = mkfs_erofs_with_options(
                &t.validate(),
                &ErofsOptions::default().with_sb_checksum(false),
            );
            assert_all_readers_reject("redirect with .. component", &img);
        }

        // (f) Overlay redirect attached to a directory inode.
        {
            let mut t = TestTree::new();
            let mut dstat = stat_mode(0o755);
            let cas_redir = format!("/{}", digest_a.to_object_pathname());
            dstat.xattrs.insert(
                Box::from(OsStr::new("trusted.overlay.redirect")),
                Box::from(cas_redir.as_bytes()),
            );
            t.mkdir_stat("evil_dir", dstat);
            let img = mkfs_erofs_with_options(
                &t.validate(),
                &ErofsOptions::default().with_sb_checksum(false),
            );
            assert_all_readers_reject("overlay xattr on directory", &img);
        }
    }

    #[test]
    fn test_path_length_capped_at_path_max() {
        let prefix = (0..16)
            .map(|i| format!("d{i:02}_{}", "x".repeat(246)))
            .collect::<Vec<_>>()
            .join("/");
        // 16 dirs * (1 + 250) = 4016 bytes.
        assert_eq!(prefix.len() + 1, 4016);

        // Leaf of 78 bytes -> 4016 + 1 + 78 = 4095 == PATH_MAX - 1 -> allowed.
        let ok_leaf = "a".repeat(78);
        let mut t_ok = TestTree::new();
        t_ok.external_file(&format!("{prefix}/{ok_leaf}"), Sha256HashValue::EMPTY, 128);
        let ok_img = mkfs_erofs(&t_ok.validate());
        let ok_entries = collect_external_files(&ok_img).unwrap();
        assert_eq!(ok_entries.len(), 1);
        assert_eq!(ok_entries[0].path.len(), PATH_MAX - 1);
        erofs_to_filesystem::<Sha256HashValue>(&ok_img).unwrap();

        // Leaf of 79 bytes -> 4016 + 1 + 79 = 4096 == PATH_MAX -> rejected.
        let bad_leaf = "b".repeat(79);
        let mut t_bad = TestTree::new();
        t_bad.external_file(&format!("{prefix}/{bad_leaf}"), Sha256HashValue::EMPTY, 128);
        let bad_img = mkfs_erofs(&t_bad.validate());
        assert!(matches!(
            collect_external_files(&bad_img),
            Err(ErofsReaderError::InvalidImage(_))
        ));
        let fs_err = erofs_to_filesystem::<Sha256HashValue>(&bad_img).unwrap_err();
        assert!(
            format!("{fs_err:#}").contains("path length"),
            "expected path length error, got: {fs_err:#}"
        );
    }

    #[test]
    fn test_directory_depth_capped_at_256() {
        // 255 nested single-char dirs + leaf -> max directory depth 255 < 256 -> allowed.
        let ok_prefix = vec!["a"; 255].join("/");
        let mut t_ok = TestTree::new();
        t_ok.external_file(&format!("{ok_prefix}/leaf"), Sha256HashValue::EMPTY, 128);
        let ok_img = mkfs_erofs(&t_ok.validate());
        assert_eq!(collect_external_files(&ok_img).unwrap().len(), 1);
        erofs_to_filesystem::<Sha256HashValue>(&ok_img).unwrap();

        // 256 nested single-char dirs -> directory at depth 256 >= 256 -> rejected.
        let bad_prefix = vec!["a"; 256].join("/");
        let mut t_bad = TestTree::new();
        t_bad.mkdir(&bad_prefix);
        let bad_img = mkfs_erofs(&t_bad.validate());
        assert!(matches!(
            collect_external_files(&bad_img),
            Err(ErofsReaderError::DepthExceeded)
        ));
        let fs_err = erofs_to_filesystem::<Sha256HashValue>(&bad_img).unwrap_err();
        assert!(
            fs_err
                .chain()
                .any(|c| matches!(c.downcast_ref::<ErofsReaderError>(), Some(ErofsReaderError::DepthExceeded))),
            "expected DepthExceeded, got: {fs_err:#}"
        );
    }
}
