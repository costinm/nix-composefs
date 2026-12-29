//! 9P-ready [`ObjectProvider`] trait, local CAS/`--native` implementation, and
//! deterministic `.sverity` pack builder (shared between `build-verity` and first mount).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::future::Future;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use anyhow::{bail, ensure, Context, Result};
use cfs_9p::BufPool;
use composefs::erofs::reader::collect_external_files;
use fs_verity::digest_to_object_pathname;
use rustix::fs::{fstat, openat, renameat, unlinkat, AtFlags, FileType, Mode, OFlags, CWD};
use soft_verity::{
    AsyncPackReader, Digest32, MerkleBlockCache, PackView, PackWriter, SubSliceSource,
    VerifiedReader, VerifyError, DEFAULT_LG_BLOCKSIZE,
};

use crate::mmap::{LocalByteSource, PreAdSource, ReadOnlyMmap};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Opened, top-block-verified external object handle.
#[derive(Debug)]
pub struct VerifiedObjectHandle {
    reader: VerifiedReader<PreAdSource, SubSliceSource<LocalByteSource>, Arc<BufPool>>,
}

impl VerifiedObjectHandle {
    /// Read and verify `[offset .. offset + len)` into a pooled buffer.
    pub async fn read_at(
        &self,
        offset: u64,
        len: usize,
        stats: Option<&soft_verity::VerifyStats>,
    ) -> Result<cfs_9p::PooledBuf, VerifyError> {
        self.reader.read_at(offset, len, stats).await
    }

    /// Underlying verified reader reference.
    pub fn reader(
        &self,
    ) -> &VerifiedReader<PreAdSource, SubSliceSource<LocalByteSource>, Arc<BufPool>> {
        &self.reader
    }
}

/// Abstract async provider resolving composefs external objects into block-verified handles.
///
/// Implemented today by [`LocalObjectProvider`]; a future `NinePObjectProvider` can plug
/// straight in using `cfs_9p::Client9p` + sparse local caching without modifying FUSE or EROFS.
pub trait ObjectProvider: Send + Sync {
    /// Open and top-block-verify an external backing object.
    fn open_object<'a>(
        &'a self,
        digest: Digest32,
        redirect_rel: Option<&'a str>,
        expected_size: u64,
    ) -> impl Future<Output = Result<VerifiedObjectHandle>> + Send + 'a;
}

/// Opened `.sverity` pack source backed by `mmap` (default) or `pread` (`--no-mmap`).
pub struct PackSource {
    pub reader: AsyncPackReader<LocalByteSource, Arc<BufPool>>,
    pub bytes: LocalByteSource,
}

impl core::fmt::Debug for PackSource {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PackSource")
            .field("lg_blocksize", &self.reader.lg_blocksize())
            .field("algorithm", &self.reader.algorithm())
            .finish_non_exhaustive()
    }
}

/// Summary returned by [`build_verity_pack`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerityPackReport {
    /// Hex-encoded `fsverity-sha256-12` digest of the EROFS image.
    pub erofs_digest: String,
    /// Number of unique external objects checked (including `<= 4 KiB` objects).
    pub objects_checked: usize,
    /// Number of Merkle trees stored inside the `.sverity` pack (entries `> 4 KiB`).
    pub pack_entries: usize,
    /// Final `.sverity` file size in bytes.
    pub pack_bytes: u64,
}

/// Open a `.sverity` pack file using `mmap` (default) or `pread` (`no_mmap = true`),
/// validating header magic, version, fanout table, and `expected_erofs_digest`.
pub async fn open_pack_source(
    pack_path: &Path,
    expected_erofs_digest: &Digest32,
    pool: Arc<BufPool>,
    no_mmap: bool,
) -> Result<PackSource> {
    let file = File::open(pack_path)
        .with_context(|| format!("opening soft-verity pack {pack_path:?}"))?;
    let fd: OwnedFd = file.into();
    let st = fstat(&fd).with_context(|| format!("statting soft-verity pack {pack_path:?}"))?;
    ensure!(
        FileType::from_raw_mode(st.st_mode) == FileType::RegularFile,
        "soft-verity pack {pack_path:?} is not a regular file"
    );
    let len = u64::try_from(st.st_size).context("negative .sverity pack size")?;
    let bytes = if no_mmap {
        LocalByteSource::PreAd(PreAdSource::new(fd, len))
    } else {
        let len_usize = usize::try_from(len).context(".sverity pack exceeds address space")?;
        let map = ReadOnlyMmap::from_file(fd.as_fd(), len_usize, true)
            .with_context(|| format!("mapping soft-verity pack {pack_path:?}"))?;
        let map_arc = Arc::new(map);
        // Validate header + fanout immediately against expected_erofs_digest.
        PackView::parse(map_arc.as_slice(), Some(expected_erofs_digest))
            .map_err(|e| anyhow::Error::new(e).context(format!("validating {pack_path:?}")))?;
        LocalByteSource::Mmap(map_arc)
    };
    let reader = AsyncPackReader::open(bytes.clone(), pool, Some(expected_erofs_digest))
        .await
        .map_err(|e| anyhow::Error::new(e).context(format!("validating {pack_path:?}")))?;
    Ok(PackSource { reader, bytes })
}

/// Local CAS / `--native` object provider backed by `openat(..., O_NOFOLLOW)`, `pread`,
/// and an immutable `.sverity` pack.
pub struct LocalObjectProvider {
    basedir_fd: OwnedFd,
    pack_reader: AsyncPackReader<LocalByteSource, Arc<BufPool>>,
    pack_bytes_source: LocalByteSource,
    pool: Arc<BufPool>,
    merkle_cache: Option<Arc<MerkleBlockCache>>,
}

impl core::fmt::Debug for LocalObjectProvider {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LocalObjectProvider")
            .field("lg_blocksize", &self.pack_reader.lg_blocksize())
            .finish_non_exhaustive()
    }
}

impl LocalObjectProvider {
    /// Create a provider reading external files strictly beneath `basedir_fd`.
    pub fn new(
        basedir_fd: OwnedFd,
        pack_reader: AsyncPackReader<LocalByteSource, Arc<BufPool>>,
        pack_bytes_source: LocalByteSource,
        pool: Arc<BufPool>,
        merkle_cache: Option<Arc<MerkleBlockCache>>,
    ) -> Self {
        Self {
            basedir_fd,
            pack_reader,
            pack_bytes_source,
            pool,
            merkle_cache,
        }
    }

    /// Look up the EROFS image's own trimmed-tail Merkle source from the pack.
    pub async fn erofs_merkle_source(
        &self,
        erofs_digest: &Digest32,
        erofs_len: u64,
    ) -> Result<SubSliceSource<LocalByteSource>> {
        lookup_sub_source(&self.pack_reader, &self.pack_bytes_source, erofs_digest, erofs_len).await
    }

    /// Borrow the underlying pack source.
    #[inline]
    pub fn pack_reader(&self) -> &AsyncPackReader<LocalByteSource, Arc<BufPool>> {
        &self.pack_reader
    }
}

async fn lookup_sub_source(
    pack_reader: &AsyncPackReader<LocalByteSource, Arc<BufPool>>,
    pack_source: &LocalByteSource,
    digest: &Digest32,
    expected_size: u64,
) -> Result<SubSliceSource<LocalByteSource>> {
    let block_size = 1u64 << pack_reader.lg_blocksize();
    if expected_size <= block_size {
        return Ok(SubSliceSource::empty(pack_source.clone()));
    }
    let Some((info, sub)) = pack_reader
        .lookup(digest)
        .await
        .map_err(|e| anyhow::Error::new(e).context("looking up Merkle tree in .sverity pack"))?
    else {
        bail!(
            "missing Merkle tree in .sverity pack for digest {} (size {expected_size})",
            hex::encode(digest)
        );
    };
    ensure!(
        info.data_size == expected_size,
        "size mismatch in .sverity pack for {}: expected {expected_size}, got {}",
        hex::encode(digest),
        info.data_size
    );
    Ok(sub)
}

impl ObjectProvider for LocalObjectProvider {
    async fn open_object<'a>(
        &'a self,
        digest: Digest32,
        redirect_rel: Option<&'a str>,
        expected_size: u64,
    ) -> Result<VerifiedObjectHandle> {
        let rel = match redirect_rel {
            Some(r) => validate_relative_path(r)?,
            None => digest_to_object_pathname(&digest),
        };
        let fd = open_relative_regular_nofollow(&self.basedir_fd, &rel)?;
        let st = fstat(&fd).with_context(|| format!("statting backing object {rel:?}"))?;
        ensure!(
            FileType::from_raw_mode(st.st_mode) == FileType::RegularFile,
            "backing object {rel:?} is not a regular file"
        );
        let actual_size = u64::try_from(st.st_size).context("negative backing object size")?;
        ensure!(
            actual_size == expected_size,
            "backing object {rel:?} size mismatch: expected {expected_size}, got {actual_size}"
        );

        let data_src = PreAdSource::new(fd, actual_size);
        let merkle_src = lookup_sub_source(
            &self.pack_reader,
            &self.pack_bytes_source,
            &digest,
            expected_size,
        )
        .await?;
        let reader = VerifiedReader::open(
            data_src,
            merkle_src,
            Arc::clone(&self.pool),
            self.pack_reader.algorithm(),
            self.pack_reader.lg_blocksize(),
            soft_verity::DigestBytes::Sha256(digest),
            Some(expected_size),
            self.merkle_cache.clone(),
        )
        .await
        .map_err(|e| anyhow::Error::new(e).context(format!("opening verified object {rel:?}")))?;
        Ok(VerifiedObjectHandle { reader })
    }
}

fn validate_relative_path(raw: &str) -> Result<String> {
    let rel = raw.strip_prefix('/').unwrap_or(raw);
    ensure!(
        !rel.is_empty() && !rel.as_bytes().contains(&0) && !rel.ends_with('/'),
        "invalid relative backing path {raw:?}"
    );
    ensure!(
        rel.split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != ".."),
        "invalid relative backing path {raw:?}"
    );
    Ok(rel.to_owned())
}

/// Open a regular file strictly beneath `basedir_fd` component-by-component with `O_NOFOLLOW`.
pub fn open_relative_regular_nofollow(basedir_fd: &OwnedFd, rel: &str) -> Result<OwnedFd> {
    let mut parts = rel.split('/');
    let leaf = parts
        .next_back()
        .filter(|s| !s.is_empty())
        .with_context(|| format!("empty relative backing object path {rel:?}"))?;
    let mut cur_fd: Option<OwnedFd> = None;
    for dir in parts {
        let parent = cur_fd.as_ref().unwrap_or(basedir_fd);
        let next = openat(
            parent,
            dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| format!("opening backing directory {dir:?} for {rel:?}"))?;
        cur_fd = Some(next);
    }
    let parent = cur_fd.as_ref().unwrap_or(basedir_fd);
    openat(
        parent,
        leaf,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening backing object {rel:?}"))
}

/// Build a deterministic `.sverity` pack covering the EROFS image itself and every unique
/// external regular file referenced by it, verifying every computed digest against the
/// trusted digests before atomically renaming the pack into `out_path`.
pub fn build_verity_pack(
    erofs_path: &Path,
    erofs_bytes: &[u8],
    erofs_digest: Digest32,
    basedir_fd: &OwnedFd,
    out_path: &Path,
) -> Result<VerityPackReport> {
    let external =
        collect_external_files(erofs_bytes).context("validating and scanning EROFS metadata")?;

    // Map digest -> (relative_path, expected_size), checking consistency on duplicate digests.
    let mut unique: BTreeMap<Digest32, (String, u64)> = BTreeMap::new();
    for entry in external {
        let rel = match entry.redirect.as_deref() {
            Some(raw) => {
                let s = core::str::from_utf8(raw.strip_prefix(b"/").unwrap_or(raw))
                    .context("EROFS redirect path is not valid UTF-8")?;
                validate_relative_path(s)?
            }
            None => digest_to_object_pathname(&entry.digest),
        };
        if let Some((prev_rel, prev_size)) = unique.get(&entry.digest) {
            ensure!(
                *prev_size == entry.size,
                "conflicting sizes for digest {}: {prev_size} vs {}",
                hex::encode(entry.digest),
                entry.size
            );
            let _ = prev_rel;
            continue;
        }
        unique.insert(entry.digest, (rel, entry.size));
    }

    // Build sorted worklist including the EROFS image itself.
    enum EntrySource {
        Erofs,
        Object(String),
    }
    let mut work: BTreeMap<Digest32, (EntrySource, u64)> = BTreeMap::new();
    for (d, (rel, size)) in &unique {
        work.insert(*d, (EntrySource::Object(rel.clone()), *size));
    }
    if let Some((prev_src, prev_size)) = work.get(&erofs_digest) {
        let _ = prev_src;
        ensure!(
            *prev_size == erofs_bytes.len() as u64,
            "EROFS digest collides with external file of different size"
        );
    } else {
        work.insert(
            erofs_digest,
            (EntrySource::Erofs, erofs_bytes.len() as u64),
        );
    }

    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .with_context(|| format!("creating .sverity output directory {parent:?}"))?;
    let parent_fd = openat(
        CWD,
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening .sverity parent directory {parent:?}"))?;
    let leaf_name = out_path
        .file_name()
        .context(".sverity output path missing filename")?;

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".tmp.{}.{}.sverity", std::process::id(), seq);
    struct TempGuard<'a> {
        dirfd: &'a OwnedFd,
        name: Option<String>,
    }
    impl Drop for TempGuard<'_> {
        fn drop(&mut self) {
            if let Some(n) = self.name.take() {
                let _ = unlinkat(self.dirfd, &n, AtFlags::empty());
            }
        }
    }
    let mut guard = TempGuard {
        dirfd: &parent_fd,
        name: Some(tmp_name.clone()),
    };
    let tmp_fd = openat(
        &parent_fd,
        &tmp_name,
        OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o644),
    )
    .with_context(|| format!("creating temporary .sverity file {tmp_name:?}"))?;
    let mut tmp_file = File::from(tmp_fd);
    let mut writer = PackWriter::new(&mut tmp_file, erofs_digest, DEFAULT_LG_BLOCKSIZE)
        .context("initializing .sverity pack writer")?;

    for (digest, (src, exp_size)) in &work {
        match src {
            EntrySource::Erofs => {
                let mut cursor = std::io::Cursor::new(erofs_bytes);
                writer
                    .add_entry(*digest, Some(*exp_size), &mut cursor)
                    .with_context(|| format!("hashing EROFS image {erofs_path:?}"))?;
            }
            EntrySource::Object(rel) => {
                let fd = open_relative_regular_nofollow(basedir_fd, rel)?;
                let st = fstat(&fd).with_context(|| format!("statting {rel:?}"))?;
                ensure!(
                    FileType::from_raw_mode(st.st_mode) == FileType::RegularFile,
                    "backing object {rel:?} is not a regular file"
                );
                let mut f = File::from(fd);
                writer
                    .add_entry(*digest, Some(*exp_size), &mut f)
                    .with_context(|| format!("hashing backing object {rel:?}"))?;
            }
        }
    }

    let (pack_entries, pack_bytes) = writer.finish().context("finalizing .sverity pack")?;
    tmp_file.sync_all().context("syncing .sverity pack")?;
    drop(tmp_file);

    renameat(&parent_fd, &tmp_name, &parent_fd, leaf_name)
        .with_context(|| format!("publishing .sverity pack {out_path:?}"))?;
    guard.name = None;
    drop(guard);
    let _ = File::from(parent_fd).sync_all();

    Ok(VerityPackReport {
        erofs_digest: hex::encode(erofs_digest),
        objects_checked: unique.len(),
        pack_entries,
        pack_bytes,
    })
}
