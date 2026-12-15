//! Safe pure-Rust composefs EROFS metadata parser for collecting CAS object digests
//! and native-redirect entries.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use anyhow::{bail, ensure, Context, Result};

use super::verity::parse_object_pathname;

const BLOCK_SIZE: usize = 4096;
const MAX_IMAGE_SIZE: usize = 1 << 30; // 1 GiB
const MAX_DIR_DEPTH: usize = 256;

const COMPOSEFS_MAGIC: u32 = 0xd078_629a;
const COMPOSEFS_FORMAT_VERSION: u32 = 1;
const EROFS_MAGIC_V1: u32 = 0xE0F5_E1E2;

const FEATURE_COMPAT_SUPPORTED: u32 = 0x0000_0007;
const FEATURE_INCOMPAT_CHUNKED_FILE: u32 = 0x0000_0004;

const INODE_EXTENDED_BIT: u16 = 1;
const DATA_LAYOUT_MASK: u16 = 0b1110;
const DATA_LAYOUT_FLAT_PLAIN: u16 = 0;
const DATA_LAYOUT_FLAT_INLINE: u16 = 4;
const DATA_LAYOUT_CHUNK_BASED: u16 = 8;

const S_IFMT: u16 = 0o170000;
const S_IFREG: u16 = 0o100000;
const S_IFDIR: u16 = 0o040000;

const XATTR_INDEX_TRUSTED: u8 = 4;
const FS_VERITY_HASH_ALG_SHA256: u8 = 1;

/// External regular-file entry extracted from a composefs EROFS image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErofsExternalFile {
    /// Tree path inside the EROFS image (leading `/`, e.g. `b"/bin/app"`).
    pub path: Vec<u8>,
    /// Value of `trusted.overlay.redirect` xattr if present.
    pub redirect: Option<Vec<u8>>,
    /// 32-byte `fsverity-sha256-12` digest from `trusted.overlay.metacopy` (or CAS redirect).
    pub digest: [u8; 32],
    /// File byte length from the EROFS inode header.
    pub size: u64,
    /// POSIX permission bits (`mode & 0o7777`).
    pub mode: u16,
}

fn parse_erofs_header(image: &[u8]) -> Result<(u64, &[u8])> {
    ensure!(
        image.len() <= MAX_IMAGE_SIZE,
        "EROFS image size {} exceeds maximum {MAX_IMAGE_SIZE}",
        image.len()
    );
    ensure!(
        image.len() >= 1024 + 128,
        "EROFS image too small ({} bytes)",
        image.len()
    );

    let cf_magic = le_u32(image, 0)?;
    ensure!(
        cf_magic == COMPOSEFS_MAGIC,
        "bad composefs magic: expected {COMPOSEFS_MAGIC:#x}, got {cf_magic:#x}"
    );
    let cf_version = le_u32(image, 4)?;
    ensure!(
        cf_version == COMPOSEFS_FORMAT_VERSION,
        "bad EROFS format version in composefs header: {cf_version}"
    );
    let cf_composefs_ver = le_u32(image, 12)?;
    ensure!(
        matches!(cf_composefs_ver, 0..=2),
        "unknown composefs_version {cf_composefs_ver}"
    );

    let sb = &image[1024..1152];
    let sb_magic = le_u32(sb, 0)?;
    ensure!(
        sb_magic == EROFS_MAGIC_V1,
        "bad EROFS superblock magic: expected {EROFS_MAGIC_V1:#x}, got {sb_magic:#x}"
    );
    let feature_compat = le_u32(sb, 8)?;
    ensure!(
        (feature_compat & !FEATURE_COMPAT_SUPPORTED) == 0,
        "unsupported EROFS feature_compat flags: {:#x}",
        feature_compat & !FEATURE_COMPAT_SUPPORTED
    );
    let blkszbits = sb[12];
    ensure!(blkszbits == 12, "composefs requires blkszbits=12, got {blkszbits}");
    let extslots = sb[13];
    ensure!(extslots == 0, "composefs does not support extslots={extslots}");
    let root_nid = le_u16(sb, 14)? as u64;
    let meta_blkaddr = le_u32(sb, 40)? as usize;
    ensure!(
        meta_blkaddr == 0,
        "composefs requires meta_blkaddr=0, got {meta_blkaddr}"
    );
    let xattr_blkaddr = le_u32(sb, 44)? as usize;
    let feature_incompat = le_u32(sb, 80)?;
    ensure!(
        (feature_incompat & !FEATURE_INCOMPAT_CHUNKED_FILE) == 0,
        "unsupported EROFS feature_incompat flags: {:#x}",
        feature_incompat & !FEATURE_INCOMPAT_CHUNKED_FILE
    );
    let available_compr_algs = le_u16(sb, 84)?;
    ensure!(
        available_compr_algs == 0,
        "composefs does not support compression"
    );
    let extra_devices = le_u16(sb, 86)?;
    ensure!(extra_devices == 0, "composefs does not support extra devices");
    let xattr_prefix_count = sb[91];
    ensure!(
        xattr_prefix_count == 0,
        "composefs does not support custom xattr prefixes"
    );
    let packed_nid = le_u64(sb, 96)?;
    ensure!(packed_nid == 0, "composefs does not support packed inodes");

    let xattrs_start = xattr_blkaddr
        .checked_mul(BLOCK_SIZE)
        .context("EROFS xattr_blkaddr overflow")?;
    let shared_xattrs = image
        .get(xattrs_start..)
        .context("EROFS xattr_blkaddr out of bounds")?;
    Ok((root_nid, shared_xattrs))
}

struct ParsedInode<'a> {
    data_layout: u16,
    mode: u16,
    size: u64,
    u: u64,
    xattr_buf: Option<&'a [u8]>,
    inline_tail: Option<&'a [u8]>,
}

fn parse_inode(image: &[u8], nid: u64) -> Result<ParsedInode<'_>> {
    let inode_off = usize::try_from(nid)
        .ok()
        .and_then(|n| n.checked_mul(32))
        .context("EROFS nid overflow")?;
    let inode_data = image
        .get(inode_off..)
        .with_context(|| format!("EROFS inode {nid} out of bounds"))?;
    let format = le_u16(inode_data, 0)?;
    let extended = (format & INODE_EXTENDED_BIT) != 0;
    let header_len = if extended { 64 } else { 32 };
    ensure!(
        inode_data.len() >= header_len,
        "truncated EROFS inode header for nid {nid}"
    );

    let data_layout = format & DATA_LAYOUT_MASK;
    ensure!(
        matches!(
            data_layout,
            DATA_LAYOUT_FLAT_PLAIN | DATA_LAYOUT_FLAT_INLINE | DATA_LAYOUT_CHUNK_BASED
        ),
        "invalid EROFS data layout {data_layout} on nid {nid}"
    );

    let xattr_icount = le_u16(inode_data, 2)? as usize;
    let mode = le_u16(inode_data, 4)?;
    let size: u64 = if extended {
        le_u64(inode_data, 8)?
    } else {
        le_u32(inode_data, 8)? as u64
    };
    let u = le_u32(inode_data, 16)? as u64;

    let xattr_size = if xattr_icount == 0 {
        0
    } else {
        (xattr_icount - 1) * 4 + 12
    };
    let tail = inode_data
        .get(header_len..)
        .with_context(|| format!("missing inode tail for nid {nid}"))?;
    let xattr_buf = if xattr_size > 0 {
        Some(
            tail.get(..xattr_size)
                .with_context(|| format!("truncated inode xattrs for nid {nid}"))?,
        )
    } else {
        None
    };

    if (mode & S_IFMT) != S_IFDIR && data_layout != DATA_LAYOUT_CHUNK_BASED {
        ensure!(
            size <= image.len() as u64,
            "non-chunk inode nid {nid} size {size} exceeds image size {}",
            image.len()
        );
    }

    let inline_tail = if (mode & S_IFMT) == S_IFDIR && data_layout == DATA_LAYOUT_FLAT_INLINE {
        ensure!(
            size <= image.len() as u64,
            "directory nid {nid} size {size} exceeds image size {}",
            image.len()
        );
        let rem = (size % BLOCK_SIZE as u64) as usize;
        if rem > 0 {
            Some(
                tail.get(xattr_size..xattr_size + rem)
                    .with_context(|| format!("truncated inline directory for nid {nid}"))?,
            )
        } else {
            None
        }
    } else {
        None
    };

    Ok(ParsedInode {
        data_layout,
        mode,
        size,
        u,
        xattr_buf,
        inline_tail,
    })
}

/// Collect all 32-byte `fsverity-sha256-12` CAS object digests referenced by a
/// composefs V0/V1/V2 EROFS image.
pub fn collect_objects(image: &[u8]) -> Result<BTreeSet<[u8; 32]>> {
    let (root_nid, shared_xattrs) = parse_erofs_header(image)?;

    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    let mut objects = BTreeSet::new();

    visited.insert(root_nid);
    queue.push_back(root_nid);

    while let Some(nid) = queue.pop_front() {
        let inode = parse_inode(image, nid)?;
        if let Some(xattr_buf) = inode.xattr_buf {
            collect_inode_xattrs(xattr_buf, shared_xattrs, &mut objects)?;
        }

        if (inode.mode & S_IFMT) == S_IFDIR {
            if inode.data_layout == DATA_LAYOUT_CHUNK_BASED {
                bail!("directory nid {nid} cannot use chunk-based layout");
            }
            ensure!(
                inode.size <= image.len() as u64,
                "directory nid {nid} size {} exceeds image size {}",
                inode.size,
                image.len()
            );

            let full_blocks = if inode.data_layout == DATA_LAYOUT_FLAT_PLAIN {
                inode.size.div_ceil(BLOCK_SIZE as u64)
            } else {
                inode.size / BLOCK_SIZE as u64
            };
            let max_blocks = (image.len() / BLOCK_SIZE) as u64;
            let end_blk = inode
                .u
                .checked_add(full_blocks)
                .context("directory block range overflow")?;
            ensure!(
                end_blk <= max_blocks,
                "directory block range {}..{end_blk} exceeds image ({max_blocks} blocks)",
                inode.u
            );
            for blk in inode.u..end_blk {
                let start = (blk as usize) * BLOCK_SIZE;
                let block = image
                    .get(start..start + BLOCK_SIZE)
                    .context("directory block out of bounds")?;
                visit_directory_block(block, &mut visited, &mut queue)?;
            }

            if let Some(inline_block) = inode.inline_tail {
                visit_directory_block(inline_block, &mut visited, &mut queue)?;
            }
        }
    }

    Ok(objects)
}

#[derive(Clone)]
struct CachedExternalInode {
    redirect: Option<Vec<u8>>,
    digest: [u8; 32],
    size: u64,
    mode: u16,
}

/// Walk the directory tree of a composefs EROFS image and return every external regular-file entry
/// with its tree path, `trusted.overlay.redirect`, digest, size, and POSIX permission bits.
///
/// Hardlinked files sharing one inode ID produce one entry per directory path pointing to that inode.
pub fn collect_external_files(image: &[u8]) -> Result<Vec<ErofsExternalFile>> {
    let (root_nid, shared_xattrs) = parse_erofs_header(image)?;
    let root_inode = parse_inode(image, root_nid)?;
    ensure!(
        (root_inode.mode & S_IFMT) == S_IFDIR,
        "EROFS root inode {root_nid} is not a directory"
    );

    let mut visited_dirs: HashSet<u64> = HashSet::new();
    visited_dirs.insert(root_nid);

    let mut queue: VecDeque<(u64, Vec<u8>, usize)> = VecDeque::new();
    queue.push_back((root_nid, Vec::new(), 0));

    let mut leaf_cache: HashMap<u64, Option<CachedExternalInode>> = HashMap::new();
    let mut out = Vec::new();

    while let Some((dir_nid, dir_path, depth)) = queue.pop_front() {
        let dir_inode = parse_inode(image, dir_nid)?;
        ensure!(
            (dir_inode.mode & S_IFMT) == S_IFDIR,
            "EROFS nid {dir_nid} expected directory"
        );
        if dir_inode.data_layout == DATA_LAYOUT_CHUNK_BASED {
            bail!("directory nid {dir_nid} cannot use chunk-based layout");
        }
        ensure!(
            dir_inode.size <= image.len() as u64,
            "directory nid {dir_nid} size {} exceeds image size {}",
            dir_inode.size,
            image.len()
        );

        let full_blocks = if dir_inode.data_layout == DATA_LAYOUT_FLAT_PLAIN {
            dir_inode.size.div_ceil(BLOCK_SIZE as u64)
        } else {
            dir_inode.size / BLOCK_SIZE as u64
        };
        let max_blocks = (image.len() / BLOCK_SIZE) as u64;
        let end_blk = dir_inode
            .u
            .checked_add(full_blocks)
            .context("directory block range overflow")?;
        ensure!(
            end_blk <= max_blocks,
            "directory block range {}..{end_blk} exceeds image ({max_blocks} blocks)",
            dir_inode.u
        );

        let mut dir_entries: Vec<(u64, Vec<u8>)> = Vec::new();
        for blk in dir_inode.u..end_blk {
            let start = (blk as usize) * BLOCK_SIZE;
            let block = image
                .get(start..start + BLOCK_SIZE)
                .context("directory block out of bounds")?;
            collect_dir_block_entries(block, &mut dir_entries)?;
        }
        if let Some(inline_block) = dir_inode.inline_tail {
            collect_dir_block_entries(inline_block, &mut dir_entries)?;
        }

        for (child_nid, name) in dir_entries {
            let mut child_path = Vec::with_capacity(dir_path.len() + 1 + name.len());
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

            let child_inode = parse_inode(image, child_nid)?;
            if (child_inode.mode & S_IFMT) == S_IFDIR {
                ensure!(
                    depth < MAX_DIR_DEPTH,
                    "EROFS directory nesting exceeds maximum {MAX_DIR_DEPTH}"
                );
                ensure!(
                    visited_dirs.insert(child_nid),
                    "hardlinked or cyclic directory nid {child_nid} in EROFS image"
                );
                queue.push_back((child_nid, child_path, depth + 1));
                continue;
            }

            let cached = if (child_inode.mode & S_IFMT) == S_IFREG {
                if let Some(xattr_buf) = child_inode.xattr_buf {
                    let details = collect_inode_xattr_details(xattr_buf, shared_xattrs)?;
                    details.digest.map(|digest| CachedExternalInode {
                        redirect: details.redirect,
                        digest,
                        size: child_inode.size,
                        mode: child_inode.mode & 0o7777,
                    })
                } else {
                    None
                }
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

#[derive(Default)]
struct InodeXattrDetails {
    digest: Option<[u8; 32]>,
    cas_redirect_digest: Option<[u8; 32]>,
    redirect: Option<Vec<u8>>,
}

fn collect_inode_xattr_details(
    xattr_buf: &[u8],
    shared_xattrs: &[u8],
) -> Result<InodeXattrDetails> {
    ensure!(xattr_buf.len() >= 12, "truncated inode xattr header");
    let shared_count = xattr_buf[4] as usize;
    let ids_end = 12usize
        .checked_add(shared_count * 4)
        .context("shared xattr count overflow")?;
    ensure!(
        ids_end <= xattr_buf.len(),
        "shared xattr list extends past inode xattr section"
    );

    let mut details = InodeXattrDetails::default();
    for i in 0..shared_count {
        let id = le_u32(xattr_buf, 12 + i * 4)? as usize;
        let off = id
            .checked_mul(4)
            .context("shared xattr offset overflow")?;
        let slice = shared_xattrs
            .get(off..)
            .with_context(|| format!("shared xattr id {id} out of bounds"))?;
        let _ = parse_one_xattr_details(slice, &mut details)?;
    }

    let mut pos = ids_end;
    while pos < xattr_buf.len() {
        let consumed = parse_one_xattr_details(&xattr_buf[pos..], &mut details)?;
        pos += consumed;
    }

    if details.digest.is_none() {
        details.digest = details.cas_redirect_digest;
    }
    Ok(details)
}

fn collect_inode_xattrs(
    xattr_buf: &[u8],
    shared_xattrs: &[u8],
    objects: &mut BTreeSet<[u8; 32]>,
) -> Result<()> {
    ensure!(xattr_buf.len() >= 12, "truncated inode xattr header");
    let shared_count = xattr_buf[4] as usize;
    let ids_end = 12usize
        .checked_add(shared_count * 4)
        .context("shared xattr count overflow")?;
    ensure!(
        ids_end <= xattr_buf.len(),
        "shared xattr list extends past inode xattr section"
    );

    for i in 0..shared_count {
        let id = le_u32(xattr_buf, 12 + i * 4)? as usize;
        let off = id
            .checked_mul(4)
            .context("shared xattr offset overflow")?;
        let slice = shared_xattrs
            .get(off..)
            .with_context(|| format!("shared xattr id {id} out of bounds"))?;
        let _ = parse_one_xattr(slice, objects)?;
    }

    let mut pos = ids_end;
    while pos < xattr_buf.len() {
        let consumed = parse_one_xattr(&xattr_buf[pos..], objects)?;
        pos += consumed;
    }
    Ok(())
}

fn parse_one_xattr_details(slice: &[u8], details: &mut InodeXattrDetails) -> Result<usize> {
    ensure!(slice.len() >= 4, "truncated xattr entry header");
    let name_len = slice[0] as usize;
    let name_index = slice[1];
    let value_size = le_u16(slice, 2)? as usize;
    let payload_len = (name_len + value_size + 3) & !3;
    let total_len = 4 + payload_len;
    ensure!(slice.len() >= total_len, "truncated xattr entry body");

    if name_index == XATTR_INDEX_TRUSTED {
        let suffix = &slice[4..4 + name_len];
        let value = &slice[4 + name_len..4 + name_len + value_size];
        if suffix == b"overlay.metacopy" {
            if value.len() == 36
                && value[0] == 0
                && value[1] == 36
                && value[2] == 0
                && value[3] == FS_VERITY_HASH_ALG_SHA256
            {
                let mut digest = [0u8; 32];
                digest.copy_from_slice(&value[4..36]);
                details.digest = Some(digest);
            }
        } else if suffix == b"overlay.redirect" {
            details.redirect = Some(value.to_vec());
            let trimmed = value.strip_prefix(b"/").unwrap_or(value);
            if let Some(digest) = parse_object_pathname(trimmed) {
                details.cas_redirect_digest = Some(digest);
            }
        }
    }
    Ok(total_len)
}

fn parse_one_xattr(slice: &[u8], objects: &mut BTreeSet<[u8; 32]>) -> Result<usize> {
    let mut details = InodeXattrDetails::default();
    let total_len = parse_one_xattr_details(slice, &mut details)?;
    if let Some(d) = details.digest {
        objects.insert(d);
    }
    if let Some(d) = details.cas_redirect_digest {
        objects.insert(d);
    }
    Ok(total_len)
}

fn collect_dir_block_entries(block: &[u8], out: &mut Vec<(u64, Vec<u8>)>) -> Result<()> {
    ensure!(block.len() >= 12, "directory block smaller than one entry");
    let first_name_off = le_u16(block, 8)? as usize;
    ensure!(
        first_name_off >= 12 && first_name_off.is_multiple_of(12) && first_name_off <= block.len(),
        "invalid directory block name_offset {first_name_off}"
    );
    let n_entries = first_name_off / 12;
    for i in 0..n_entries {
        let entry_off = i * 12;
        let child_nid = le_u64(block, entry_off)?;
        let name_start = le_u16(block, entry_off + 8)? as usize;
        let name = if i + 1 < n_entries {
            let next_start = le_u16(block, (i + 1) * 12 + 8)? as usize;
            block
                .get(name_start..next_start)
                .context("directory entry name out of bounds")?
        } else {
            let tail = block
                .get(name_start..)
                .context("last directory entry name out of bounds")?;
            let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
            &tail[..end]
        };
        if name != b"." && name != b".." {
            out.push((child_nid, name.to_vec()));
        }
    }
    Ok(())
}

fn visit_directory_block(
    block: &[u8],
    visited: &mut HashSet<u64>,
    queue: &mut VecDeque<u64>,
) -> Result<()> {
    let mut entries = Vec::new();
    collect_dir_block_entries(block, &mut entries)?;
    for (child_nid, _) in entries {
        if visited.insert(child_nid) {
            queue.push_back(child_nid);
        }
    }
    Ok(())
}

fn le_u16(buf: &[u8], off: usize) -> Result<u16> {
    let slice = buf
        .get(off..off + 2)
        .with_context(|| format!("out-of-bounds u16 read at offset {off}"))?;
    Ok(u16::from_le_bytes(slice.try_into().unwrap()))
}

fn le_u32(buf: &[u8], off: usize) -> Result<u32> {
    let slice = buf
        .get(off..off + 4)
        .with_context(|| format!("out-of-bounds u32 read at offset {off}"))?;
    Ok(u32::from_le_bytes(slice.try_into().unwrap()))
}

fn le_u64(buf: &[u8], off: usize) -> Result<u64> {
    let slice = buf
        .get(off..off + 8)
        .with_context(|| format!("out-of-bounds u64 read at offset {off}"))?;
    Ok(u64::from_le_bytes(slice.try_into().unwrap()))
}
