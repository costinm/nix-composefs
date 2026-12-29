//! Lazy, block-verified EROFS reader built directly on `composefs::erofs::format` and
//! `soft_verity::VerifiedReader`.
//!
//! Zero whole-file RAM copy of the `.cfs` image: block 0, inodes, shared xattrs,
//! directory blocks, and embedded file ranges are read and verified on demand.

#![forbid(unsafe_code)]

use core::mem::size_of;
use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::Arc;

use anyhow::{bail, ensure, Context, Result};
use cfs_9p::{BufPool, PooledBuf};
use composefs::erofs::{
    composefs::OverlayMetacopy,
    format::{
        self, erofs_superblock_checksum, CompactInodeHeader, ComposefsHeader, DataLayout,
        ExtendedInodeHeader, FileType, InodeXAttrHeader, Superblock, COMPOSEFS_MAGIC,
        EROFS_SUPER_OFFSET, FEATURE_COMPAT_SB_CHKSUM, FEATURE_INCOMPAT_CHUNKED_FILE, MAGIC_V1,
        S_IFCHR, S_IFLNK, S_IFMT, S_IFREG, XATTR_PREFIXES, XAttrHeader,
    },
    reader::{DirectoryBlock, ErofsReaderError, XAttr},
};
use fs_verity::{parse_strict_object_pathname, Sha256HashValue};
use soft_verity::{SubSliceSource, VerifiedReader, VerifyError};
use zerocopy::FromBytes;

use crate::mmap::LocalByteSource;
use crate::trace::{AccessTracer, FuseStats};

const MAX_DIRECTORY_DEPTH: usize = 256;
const MAX_DIRENT_NAME_LEN: usize = 255;

/// Parsed directory entry metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntryInfo {
    pub nid: u64,
    pub name: Vec<u8>,
    pub file_type: u8,
}

/// Content classification for a parsed EROFS inode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InodeContent {
    Directory,
    /// External file stored in CAS or a `--native` backing directory.
    External {
        digest: [u8; 32],
        /// Relative path under `basedir` when `trusted.overlay.redirect` is present (no leading `/`).
        redirect_rel: Option<String>,
        size: u64,
    },
    /// Embedded `FlatPlain` / `FlatInline` regular file served directly from verified EROFS.
    Embedded {
        blocks: Range<u64>,
        inline_offset: Option<u64>,
        inline_len: usize,
        size: u64,
    },
    /// Sparse `ChunkBased` file with no external backing xattrs (zero-filled reads).
    Sparse { size: u64 },
    /// Symbolic link target bytes.
    Symlink { target: Vec<u8> },
    /// Block device, character device (including whiteouts), FIFO, or socket.
    Special { rdev: u32 },
}

/// Decoded POSIX metadata, user-visible xattrs, and content descriptor for an EROFS inode.
#[derive(Debug, Clone)]
pub struct ParsedInode {
    pub nid: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub nlink: u32,
    pub mtime_sec: u64,
    pub mtime_nsec: u32,
    pub rdev: u32,
    pub data_layout: DataLayout,
    pub blocks: Range<u64>,
    pub inline_offset: Option<u64>,
    pub inline_len: usize,
    pub xattrs: BTreeMap<Vec<u8>, Vec<u8>>,
    pub is_escaped_whiteout: bool,
    pub content: InodeContent,
}

impl ParsedInode {
    /// Returns `true` when this inode represents a directory.
    #[inline]
    pub fn is_dir(&self) -> bool {
        (self.mode & u32::from(S_IFMT)) == u32::from(format::S_IFDIR)
    }

    /// Returns `true` when this inode is a native or escaped V1 whiteout marker.
    #[inline]
    pub fn is_whiteout(&self) -> bool {
        ((self.mode & u32::from(S_IFMT)) == u32::from(S_IFCHR) && self.rdev == 0)
            || self.is_escaped_whiteout
    }

    /// Convert EROFS file type bits to POSIX `d_type` (`DT_*`).
    #[inline]
    pub fn dirent_type(&self) -> u8 {
        match (self.mode & u32::from(S_IFMT)) as u16 {
            format::S_IFREG => 8,  // DT_REG
            format::S_IFDIR => 4,  // DT_DIR
            format::S_IFCHR => 2,  // DT_CHR
            format::S_IFBLK => 6,  // DT_BLK
            format::S_IFIFO => 1,  // DT_FIFO
            format::S_IFLNK => 10, // DT_LNK
            format::S_IFSOCK => 12, // DT_SOCK
            _ => 0,
        }
    }
}

/// On-demand soft-verity-backed EROFS reader.
pub struct PagedErofs {
    reader: VerifiedReader<LocalByteSource, SubSliceSource<LocalByteSource>, Arc<BufPool>>,
    pool: Arc<BufPool>,
    stats: Arc<FuseStats>,
    tracer: Option<Arc<AccessTracer>>,
    is_composefs: bool,
    block_size: usize,
    meta_offset: u64,
    xattr_offset: u64,
    root_nid: u64,
    build_time: u64,
    build_time_nsec: u32,
    inos: u64,
    blocks: u32,
}

impl core::fmt::Debug for PagedErofs {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PagedErofs")
            .field("is_composefs", &self.is_composefs)
            .field("block_size", &self.block_size)
            .field("root_nid", &self.root_nid)
            .field("image_len", &self.reader.size())
            .finish_non_exhaustive()
    }
}

impl PagedErofs {
    /// Open and validate block 0 (composefs header, EROFS superblock, CRC32C checksum)
    /// through `soft-verity`.
    pub async fn open(
        reader: VerifiedReader<LocalByteSource, SubSliceSource<LocalByteSource>, Arc<BufPool>>,
        pool: Arc<BufPool>,
        stats: Arc<FuseStats>,
        tracer: Option<Arc<AccessTracer>>,
    ) -> Result<Self> {
        let image_len = reader.size();
        ensure!(
            image_len >= (EROFS_SUPER_OFFSET + size_of::<Superblock>()) as u64,
            "EROFS image too small ({image_len} bytes)"
        );

        // First read header + superblock region (up to 4096 bytes for CRC32C check).
        let probe_len = image_len.min(65536) as usize;
        let blk0_probe = reader
            .read_at(0, probe_len.min(4096), Some(&stats.erofs_verify))
            .await
            .context("reading verified EROFS block 0")?;
        let header = ComposefsHeader::read_from_bytes(
            blk0_probe
                .as_slice()
                .get(..size_of::<ComposefsHeader>())
                .context("image too short for composefs header")?,
        )
        .map_err(|_| anyhow::anyhow!("cannot parse composefs header"))?;
        let sb = Superblock::read_from_bytes(
            blk0_probe
                .as_slice()
                .get(EROFS_SUPER_OFFSET..EROFS_SUPER_OFFSET + size_of::<Superblock>())
                .context("image too short for EROFS superblock")?,
        )
        .map_err(|_| anyhow::anyhow!("cannot parse EROFS superblock"))?;

        ensure!(
            sb.magic == MAGIC_V1,
            "bad EROFS magic: expected {:#x}, got {:#x}",
            MAGIC_V1.get(),
            sb.magic.get()
        );
        let blkszbits = sb.blkszbits;
        ensure!(
            (9..=16).contains(&blkszbits),
            "unsupported blkszbits {blkszbits} (expected 9..=16)"
        );
        let block_size = 1usize << blkszbits;

        let incompat = sb.feature_incompat.get();
        let unsupported_incompat = incompat & !FEATURE_INCOMPAT_CHUNKED_FILE;
        ensure!(
            unsupported_incompat == 0,
            "unsupported EROFS feature_incompat flags: {unsupported_incompat:#x}"
        );
        ensure!(
            sb.available_compr_algs.get() == 0,
            "EROFS compression is not supported"
        );
        ensure!(
            sb.extra_devices.get() == 0,
            "EROFS multi-device is not supported (extra_devices={})",
            sb.extra_devices.get()
        );
        ensure!(
            sb.packed_nid.get() == 0,
            "EROFS packed inodes are not supported (packed_nid={})",
            sb.packed_nid.get()
        );
        ensure!(
            sb.xattr_prefix_count == 0,
            "EROFS long xattr prefixes are not supported (count={})",
            sb.xattr_prefix_count
        );

        if sb.feature_compat.get() & FEATURE_COMPAT_SB_CHKSUM != 0 {
            let full_blk0 = if blk0_probe.len() >= block_size {
                blk0_probe
            } else {
                reader
                    .read_at(0, block_size, Some(&stats.erofs_verify))
                    .await
                    .context("reading full EROFS block 0 for checksum")?
            };
            let expected = sb.checksum.get();
            let actual = erofs_superblock_checksum(full_blk0.as_slice(), blkszbits)
                .context("image too short for superblock checksum verification")?;
            ensure!(
                actual == expected,
                "bad EROFS superblock checksum: expected {expected:#010x}, computed {actual:#010x}"
            );
        }

        let meta_offset = (sb.meta_blkaddr.get() as u64)
            .checked_mul(block_size as u64)
            .context("EROFS meta_blkaddr overflow")?;
        let xattr_offset = (sb.xattr_blkaddr.get() as u64)
            .checked_mul(block_size as u64)
            .context("EROFS xattr_blkaddr overflow")?;
        ensure!(
            meta_offset <= image_len && xattr_offset <= image_len,
            "EROFS metadata region out of bounds"
        );

        let is_composefs = header.magic == COMPOSEFS_MAGIC;
        let root_nid = sb.root_nid.get() as u64;
        if let Some(t) = &tracer {
            t.record_erofs_block(0);
        }

        Ok(Self {
            reader,
            pool,
            stats,
            tracer,
            is_composefs,
            block_size,
            meta_offset,
            xattr_offset,
            root_nid,
            build_time: sb.build_time.get(),
            build_time_nsec: sb.build_time_nsec.get(),
            inos: sb.inos.get(),
            blocks: sb.blocks.get(),
        })
    }

    #[inline]
    pub fn is_composefs(&self) -> bool {
        self.is_composefs
    }

    #[inline]
    pub fn block_size(&self) -> usize {
        self.block_size
    }

    #[inline]
    pub fn root_nid(&self) -> u64 {
        self.root_nid
    }

    #[inline]
    pub fn inos(&self) -> u64 {
        self.inos
    }

    #[inline]
    pub fn blocks(&self) -> u32 {
        self.blocks
    }

    #[inline]
    pub fn image_len(&self) -> u64 {
        self.reader.size()
    }

    /// Collision-free bijection mapping EROFS `root_nid` <-> FUSE root inode `1`.
    #[inline]
    pub fn fuse_ino_from_nid(&self, nid: u64) -> u64 {
        if nid == self.root_nid {
            1
        } else {
            nid + 2
        }
    }

    /// Inverse of [`Self::fuse_ino_from_nid`].
    #[inline]
    pub fn nid_from_fuse_ino(&self, ino: u64) -> Option<u64> {
        if ino == 1 {
            Some(self.root_nid)
        } else if ino >= 2 {
            let nid = ino - 2;
            (nid != self.root_nid).then_some(nid)
        } else {
            None
        }
    }

    async fn read_erofs_bytes(&self, offset: u64, len: usize) -> Result<PooledBuf> {
        let buf = self
            .reader
            .read_at(offset, len, Some(&self.stats.erofs_verify))
            .await
            .map_err(|e| anyhow::Error::new(e).context("verifying EROFS image bytes"))?;
        if buf.len() != len {
            bail!(
                "truncated EROFS read at offset {offset}: expected {len} bytes, got {}",
                buf.len()
            );
        }
        if let Some(t) = &self.tracer {
            let first = offset / self.block_size as u64;
            let last = (offset + len.saturating_sub(1) as u64) / self.block_size as u64;
            for blk in first..=last {
                t.record_erofs_block(blk);
            }
        }
        Ok(buf)
    }

    async fn read_block(&self, blkid: u64) -> Result<PooledBuf> {
        let off = blkid
            .checked_mul(self.block_size as u64)
            .context("EROFS block offset overflow")?;
        self.read_erofs_bytes(off, self.block_size).await
    }

    async fn read_shared_xattr(&self, id: u32) -> Result<(u8, Vec<u8>, Vec<u8>)> {
        let off = self
            .xattr_offset
            .checked_add((id as u64) * 4)
            .context("shared xattr offset overflow")?;
        ensure!(
            off + 4 <= self.reader.size(),
            "shared xattr {id} header out of bounds"
        );
        let hdr_buf = self.read_erofs_bytes(off, 4).await?;
        let hdr = XAttrHeader::read_from_bytes(hdr_buf.as_slice())
            .map_err(|_| anyhow::anyhow!("shared xattr header decode failed"))?;
        let payload_len = hdr.calculate_n_elems();
        ensure!(
            off + 4 + payload_len as u64 <= self.reader.size(),
            "shared xattr {id} payload out of bounds"
        );
        let body = self.read_erofs_bytes(off + 4, payload_len).await?;
        let name_len = hdr.name_len as usize;
        let val_len = hdr.value_size.get() as usize;
        let suffix = body
            .as_slice()
            .get(..name_len)
            .context("shared xattr suffix out of bounds")?
            .to_vec();
        let value = body
            .as_slice()
            .get(name_len..name_len + val_len)
            .context("shared xattr value out of bounds")?
            .to_vec();
        Ok((hdr.name_index, suffix, value))
    }

    /// Read and parse a single EROFS inode (header, xattrs, overlay metadata, content info).
    pub async fn read_inode(&self, nid: u64) -> Result<ParsedInode> {
        let inode_off = self
            .meta_offset
            .checked_add(nid.checked_mul(32).context("inode offset overflow")?)
            .context("inode offset overflow")?;
        let avail = self
            .reader
            .size()
            .checked_sub(inode_off)
            .context("inode offset past EOF")?;
        ensure!(avail >= 32, "inode {nid} truncated");

        let peek_len = avail.min(64) as usize;
        let peek = self.read_erofs_bytes(inode_off, peek_len).await?;
        let is_extended = (peek.as_slice()[0] & 1) != 0;

        let (hdr_len, format, xattr_icount, mode, size, u, nlink, uid, gid, mtime_sec, mtime_nsec) =
            if is_extended {
                ensure!(peek.len() >= 64, "extended inode {nid} truncated");
                let h = ExtendedInodeHeader::read_from_bytes(&peek.as_slice()[..64])
                    .map_err(|_| anyhow::anyhow!("extended inode decode failed"))?;
                (
                    64usize,
                    h.format,
                    h.xattr_icount.get(),
                    u32::from(h.mode.0.get()),
                    h.size.get(),
                    h.u.get(),
                    h.nlink.get(),
                    h.uid.get(),
                    h.gid.get(),
                    h.mtime.get(),
                    h.mtime_nsec.get(),
                )
            } else {
                let h = CompactInodeHeader::read_from_bytes(&peek.as_slice()[..32])
                    .map_err(|_| anyhow::anyhow!("compact inode decode failed"))?;
                (
                    32usize,
                    h.format,
                    h.xattr_icount.get(),
                    u32::from(h.mode.0.get()),
                    u64::from(h.size.get()),
                    h.u.get(),
                    u32::from(h.nlink.get()),
                    u32::from(h.uid.get()),
                    u32::from(h.gid.get()),
                    self.build_time,
                    self.build_time_nsec,
                )
            };

        let data_layout: DataLayout = format
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid data layout in inode {nid}"))?;

        let xattr_size = match xattr_icount {
            0 => 0usize,
            n => (n as usize - 1) * 4 + 12,
        };

        let blocks = self.compute_inode_blocks(data_layout, size, u)?;

        let (inline_offset, inline_len) = match data_layout {
            DataLayout::FlatInline => {
                let rem = (size % self.block_size as u64) as usize;
                if rem > 0 {
                    let off = inode_off
                        .checked_add((hdr_len + xattr_size) as u64)
                        .context("inline offset overflow")?;
                    ensure!(
                        off + rem as u64 <= self.reader.size(),
                        "inode {nid} inline data out of bounds"
                    );
                    (Some(off), rem)
                } else {
                    (None, 0)
                }
            }
            DataLayout::FlatPlain | DataLayout::ChunkBased => (None, 0),
        };

        // Parse xattrs (shared + local), extracting overlay metacopy/redirect and user-visible xattrs.
        let mut raw_xattrs: Vec<(u8, Vec<u8>, Vec<u8>)> = Vec::new();
        if xattr_size > 0 {
            let xoff = inode_off + hdr_len as u64;
            ensure!(
                xoff + xattr_size as u64 <= self.reader.size(),
                "inode {nid} xattrs out of bounds"
            );
            let xbuf = self.read_erofs_bytes(xoff, xattr_size).await?;
            let xbytes = xbuf.as_slice();
            let xhdr = InodeXAttrHeader::read_from_bytes(
                xbytes.get(..12).context("xattr header truncated")?,
            )
            .map_err(|_| anyhow::anyhow!("inode xattr header decode failed"))?;
            let shared_count = xhdr.shared_count as usize;
            let shared_end = 12usize
                .checked_add(shared_count.checked_mul(4).context("shared xattr overflow")?)
                .context("shared xattr overflow")?;
            let shared_slice = xbytes
                .get(12..shared_end)
                .context("shared xattr id array out of bounds")?;
            for chunk in shared_slice.chunks_exact(4) {
                let id = u32::from_le_bytes(chunk.try_into().expect("4 bytes"));
                raw_xattrs.push(self.read_shared_xattr(id).await?);
            }
            let mut local = xbytes
                .get(shared_end..)
                .context("local xattr slice out of bounds")?;
            while !local.is_empty() {
                let (xa, rest) = XAttr::from_prefix(local)
                    .map_err(|e| anyhow::anyhow!("invalid local xattr on inode {nid}: {e}"))?;
                raw_xattrs.push((
                    xa.header.name_index,
                    xa.suffix()?.to_vec(),
                    xa.value()?.to_vec(),
                ));
                local = rest;
            }
        }

        let mut metacopy_seen = false;
        let mut redirect_seen = false;
        let mut metacopy_digest: Option<[u8; 32]> = None;
        let mut redirect_raw: Option<Vec<u8>> = None;
        let mut redirect_object_id: Option<[u8; 32]> = None;
        let mut is_escaped_whiteout = false;
        let mut xattrs = BTreeMap::new();

        for (name_index, suffix, value) in raw_xattrs {
            let prefix = *XATTR_PREFIXES
                .get(name_index as usize)
                .with_context(|| format!("xattr name_index {name_index} out of range"))?;
            let mut full_name = Vec::with_capacity(prefix.len() + suffix.len());
            full_name.extend_from_slice(prefix);
            full_name.extend_from_slice(&suffix);

            if name_index == 4 && suffix == b"overlay.metacopy" {
                ensure!(!metacopy_seen, "duplicate trusted.overlay.metacopy xattr");
                metacopy_seen = true;
                if !value.is_empty() {
                    let meta = OverlayMetacopy::<Sha256HashValue>::read_from_bytes(&value)
                        .map_err(|_| {
                            anyhow::anyhow!(
                                "malformed trusted.overlay.metacopy xattr ({} bytes)",
                                value.len()
                            )
                        })?;
                    ensure!(meta.valid(), "invalid trusted.overlay.metacopy header");
                    metacopy_digest = Some(meta.digest.into());
                }
            } else if name_index == 4 && suffix == b"overlay.redirect" {
                ensure!(!redirect_seen, "duplicate trusted.overlay.redirect xattr");
                redirect_seen = true;
                validate_redirect_path(&value)?;
                redirect_object_id =
                    parse_strict_object_pathname::<Sha256HashValue>(&value).map(Into::into);
                redirect_raw = Some(value.clone());
            }

            if self.is_composefs
                && (mode & u32::from(S_IFMT)) == u32::from(S_IFREG)
                && full_name == format::XATTR_OVERLAY_WHITEOUT
            {
                is_escaped_whiteout = true;
            }

            if let Some((out_name, out_val)) =
                transform_xattr_kv(full_name, value, self.is_composefs)
            {
                xattrs.insert(out_name, out_val);
            }
        }

        if metacopy_seen || redirect_seen {
            ensure!(
                (mode & u32::from(S_IFMT)) == u32::from(S_IFREG),
                "overlay metacopy/redirect xattr on non-regular inode {nid}"
            );
            if let (Some(m), Some(r)) = (metacopy_digest, redirect_object_id) {
                ensure!(
                    m == r,
                    "trusted.overlay.metacopy digest disagrees with CAS redirect on inode {nid}"
                );
            }
            if redirect_raw.is_some() && metacopy_digest.is_none() && redirect_object_id.is_none() {
                bail!(
                    "trusted.overlay.redirect without valid CAS path or metacopy digest on inode {nid}"
                );
            }
        }

        let (final_mode, final_rdev, content) = if is_escaped_whiteout {
            let perm = mode & 0o7777;
            (
                u32::from(S_IFCHR) | perm,
                0u32,
                InodeContent::Special { rdev: 0 },
            )
        } else {
            let ftype = (mode & u32::from(S_IFMT)) as u16;
            let content = match ftype {
                format::S_IFDIR => InodeContent::Directory,
                format::S_IFREG => {
                    if let Some(digest) = metacopy_digest {
                        let redirect_rel = redirect_raw
                            .as_deref()
                            .map(strip_leading_slash_utf8)
                            .transpose()?;
                        InodeContent::External {
                            digest,
                            redirect_rel,
                            size,
                        }
                    } else if let Some(digest) = redirect_object_id {
                        InodeContent::External {
                            digest,
                            redirect_rel: None,
                            size,
                        }
                    } else if data_layout == DataLayout::ChunkBased {
                        InodeContent::Sparse { size }
                    } else {
                        InodeContent::Embedded {
                            blocks: blocks.clone(),
                            inline_offset,
                            inline_len,
                            size,
                        }
                    }
                }
                S_IFLNK => {
                    let target = self
                        .read_embedded_all(&blocks, inline_offset, inline_len, size)
                        .await?;
                    InodeContent::Symlink { target }
                }
                format::S_IFBLK | format::S_IFCHR | format::S_IFIFO | format::S_IFSOCK => {
                    InodeContent::Special { rdev: u }
                }
                other => bail!("unknown file type {other:#o} on inode {nid}"),
            };
            (mode, u, content)
        };

        Ok(ParsedInode {
            nid,
            mode: final_mode,
            uid,
            gid,
            size,
            nlink,
            mtime_sec,
            mtime_nsec,
            rdev: final_rdev,
            data_layout,
            blocks,
            inline_offset,
            inline_len,
            xattrs,
            is_escaped_whiteout,
            content,
        })
    }

    fn compute_inode_blocks(
        &self,
        layout: DataLayout,
        size: u64,
        u: u32,
    ) -> Result<Range<u64>> {
        let bs = self.block_size as u64;
        if !matches!(layout, DataLayout::ChunkBased) {
            ensure!(
                size <= self.reader.size(),
                "inode size {size} exceeds image size {}",
                self.reader.size()
            );
        }
        let start = u as u64;
        let range = match layout {
            DataLayout::FlatPlain => {
                start..start
                    .checked_add(size.div_ceil(bs))
                    .context("block range overflow")?
            }
            DataLayout::FlatInline => {
                start..start
                    .checked_add(size / bs)
                    .context("block range overflow")?
            }
            DataLayout::ChunkBased => start..start,
        };
        if !range.is_empty() {
            let max_block = self.reader.size() / bs;
            ensure!(
                range.end <= max_block,
                "inode block range {}..{} exceeds image ({max_block} blocks)",
                range.start,
                range.end
            );
        }
        Ok(range)
    }

    async fn read_embedded_all(
        &self,
        blocks: &Range<u64>,
        inline_offset: Option<u64>,
        inline_len: usize,
        size: u64,
    ) -> Result<Vec<u8>> {
        let file_size = usize::try_from(size).context("embedded file too large for usize")?;
        if file_size == 0 {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(file_size);
        for blkid in blocks.clone() {
            let blk = self.read_block(blkid).await?;
            out.extend_from_slice(blk.as_slice());
        }
        if let Some(off) = inline_offset {
            let inl = self.read_erofs_bytes(off, inline_len).await?;
            out.extend_from_slice(inl.as_slice());
        }
        ensure!(out.len() >= file_size, "embedded file truncated");
        out.truncate(file_size);
        Ok(out)
    }

    /// Read `[offset .. offset + len)` from a `FlatPlain` / `FlatInline` embedded regular file
    /// directly through `soft-verity` (zero whole-file RAM load).
    pub async fn read_embedded_range(
        &self,
        inode: &ParsedInode,
        offset: u64,
        len: usize,
    ) -> Result<PooledBuf> {
        let pool = self.pool();
        if offset >= inode.size || len == 0 {
            return Ok(pool.acquire(0));
        }
        let read_len = (len as u64).min(inode.size - offset) as usize;
        let bs = self.block_size as u64;
        let data_blocks_end = (inode.blocks.end - inode.blocks.start) * bs;

        let mut out = pool.acquire_cap(read_len);
        let mut cur_off = offset;
        let mut rem = read_len;

        while rem > 0 && cur_off < data_blocks_end {
            let blk_idx = cur_off / bs;
            let in_blk = (cur_off % bs) as usize;
            let take = rem.min(self.block_size - in_blk);
            let phys_off = (inode.blocks.start + blk_idx) * bs + in_blk as u64;
            let chunk = self.read_erofs_bytes(phys_off, take).await?;
            out.append_slice(chunk.as_slice());
            cur_off += take as u64;
            rem -= take;
        }
        if rem > 0 {
            let inl_off = inode
                .inline_offset
                .context("embedded range extends past data blocks without inline tail")?;
            let rel = (cur_off - data_blocks_end) as usize;
            ensure!(rel + rem <= inode.inline_len, "embedded inline read past end");
            let chunk = self.read_erofs_bytes(inl_off + rel as u64, rem).await?;
            out.append_slice(chunk.as_slice());
        }
        Ok(out)
    }

    fn pool(&self) -> Arc<BufPool> {
        Arc::clone(&self.pool)
    }

    /// Read all entries from a directory inode, filtering composefs V1 root whiteout stubs.
    pub async fn read_dir_entries(&self, dir_nid: u64) -> Result<Vec<DirEntryInfo>> {
        let dir_inode = self.read_inode(dir_nid).await?;
        ensure!(dir_inode.is_dir(), "inode {dir_nid} is not a directory");
        ensure!(
            dir_inode.data_layout != DataLayout::ChunkBased,
            "directory inode {dir_nid} cannot use chunk-based layout"
        );
        let mut raw_entries: Vec<(u64, Vec<u8>, u8)> = Vec::new();
        for blkid in dir_inode.blocks.clone() {
            let buf = self.read_block(blkid).await?;
            let block = DirectoryBlock::ref_from_bytes(buf.as_slice())
                .map_err(|_| ErofsReaderError::OutOfBounds)?;
            for entry in block.entries()? {
                let entry = entry?;
                raw_entries.push((
                    entry.nid(),
                    entry.name.to_vec(),
                    erofs_ft_to_dt(FileType::from(entry.header.file_type)),
                ));
            }
        }
        if let Some(off) = dir_inode.inline_offset {
            let buf = self.read_erofs_bytes(off, dir_inode.inline_len).await?;
            let block = DirectoryBlock::ref_from_bytes(buf.as_slice())
                .map_err(|_| ErofsReaderError::OutOfBounds)?;
            for entry in block.entries()? {
                let entry = entry?;
                raw_entries.push((
                    entry.nid(),
                    entry.name.to_vec(),
                    erofs_ft_to_dt(FileType::from(entry.header.file_type)),
                ));
            }
        }

        let is_root = self.is_composefs && dir_nid == self.root_nid;
        let mut out = Vec::with_capacity(raw_entries.len());
        for (nid, name, file_type) in raw_entries {
            if is_root
                && name.len() == 2
                && name.iter().all(|b| b.is_ascii_hexdigit())
            {
                let child = self.read_inode(nid).await?;
                if child.is_whiteout() {
                    continue;
                }
            }
            out.push(DirEntryInfo {
                nid,
                name,
                file_type,
            });
        }
        Ok(out)
    }

    /// Look up a single child name inside `parent_nid`, filtering V1 root whiteout stubs.
    pub async fn lookup_child(
        &self,
        parent_nid: u64,
        target: &[u8],
    ) -> Result<Option<(u64, ParsedInode)>> {
        if target.is_empty() || target.len() > MAX_DIRENT_NAME_LEN || target.contains(&b'/') {
            return Ok(None);
        }
        let dir_inode = self.read_inode(parent_nid).await?;
        ensure!(dir_inode.is_dir(), "inode {parent_nid} is not a directory");

        let is_root_hex = self.is_composefs
            && parent_nid == self.root_nid
            && target.len() == 2
            && target.iter().all(|b| b.is_ascii_hexdigit());

        for blkid in dir_inode.blocks.clone() {
            let buf = self.read_block(blkid).await?;
            let block = DirectoryBlock::ref_from_bytes(buf.as_slice())
                .map_err(|_| ErofsReaderError::OutOfBounds)?;
            for entry in block.entries()? {
                let entry = entry?;
                if entry.name == target {
                    let nid = entry.nid();
                    let child = self.read_inode(nid).await?;
                    if is_root_hex && child.is_whiteout() {
                        return Ok(None);
                    }
                    return Ok(Some((nid, child)));
                }
            }
        }
        if let Some(off) = dir_inode.inline_offset {
            let buf = self.read_erofs_bytes(off, dir_inode.inline_len).await?;
            let block = DirectoryBlock::ref_from_bytes(buf.as_slice())
                .map_err(|_| ErofsReaderError::OutOfBounds)?;
            for entry in block.entries()? {
                let entry = entry?;
                if entry.name == target {
                    let nid = entry.nid();
                    let child = self.read_inode(nid).await?;
                    if is_root_hex && child.is_whiteout() {
                        return Ok(None);
                    }
                    return Ok(Some((nid, child)));
                }
            }
        }
        let _ = MAX_DIRECTORY_DEPTH;
        Ok(None)
    }

    /// Expose underlying verification error helper check.
    pub fn is_verify_err(err: &anyhow::Error) -> bool {
        err.chain().any(|e| e.downcast_ref::<VerifyError>().is_some())
    }
}

fn erofs_ft_to_dt(ft: FileType) -> u8 {
    match ft {
        FileType::Fifo => 1,
        FileType::CharacterDevice => 2,
        FileType::Directory => 4,
        FileType::BlockDevice => 6,
        FileType::RegularFile => 8,
        FileType::Symlink => 10,
        FileType::Socket => 12,
        FileType::Unknown => 0,
    }
}

fn validate_redirect_path(value: &[u8]) -> Result<()> {
    let rest = value
        .strip_prefix(b"/")
        .context("trusted.overlay.redirect missing leading '/'")?;
    ensure!(!rest.is_empty(), "trusted.overlay.redirect cannot be root '/'");
    ensure!(
        !value.contains(&0),
        "trusted.overlay.redirect contains NUL byte"
    );
    for comp in rest.split(|&b| b == b'/') {
        ensure!(
            !comp.is_empty() && comp != b"." && comp != b".." && comp.len() <= MAX_DIRENT_NAME_LEN,
            "invalid path component in trusted.overlay.redirect"
        );
    }
    Ok(())
}

fn strip_leading_slash_utf8(raw: &[u8]) -> Result<String> {
    let stripped = raw.strip_prefix(b"/").unwrap_or(raw);
    let s = core::str::from_utf8(stripped).context("redirect path is not valid UTF-8")?;
    Ok(s.to_owned())
}

fn transform_xattr_kv(
    full_name: Vec<u8>,
    value: Vec<u8>,
    is_composefs: bool,
) -> Option<(Vec<u8>, Vec<u8>)> {
    if full_name == format::XATTR_OVERLAY_METACOPY || full_name == format::XATTR_OVERLAY_REDIRECT {
        return None;
    }
    if is_composefs {
        if full_name == format::XATTR_OVERLAY_WHITEOUT
            || full_name == format::XATTR_OVERLAY_WHITEOUTS
            || full_name == format::XATTR_OVERLAY_OPAQUE
            || full_name == format::XATTR_USERXATTR_WHITEOUT
            || full_name == format::XATTR_USERXATTR_WHITEOUTS
            || full_name == format::XATTR_USERXATTR_OPAQUE
        {
            return None;
        }
        if let Some(rest) = full_name.strip_prefix(format::XATTR_OVERLAY_ESCAPED_PREFIX) {
            let mut unescaped = format::XATTR_OVERLAY_PREFIX.to_vec();
            unescaped.extend_from_slice(rest);
            return Some((unescaped, value));
        }
        if full_name.starts_with(format::XATTR_OVERLAY_PREFIX) {
            return None;
        }
    }
    Some((full_name, value))
}
