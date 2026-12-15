//! Build a composefs metadata image from a Nix store completion.
//!
//! Pipeline:
//!   1. For each store path in the completion, run the composefs-rs scanner
//!      (`read_filesystem_with_opts`) with a composefs-rs [`FlatDigestStore`] as
//!      the object store (`<cas>/objects`). The scanner walks `/nix/store`
//!      entries and stores regular files larger than 64 bytes by fs-verity
//!      SHA-256 digest (enabling kernel fs-verity when supported, or falling back
//!      to userspace digest calculation).
//!   2. Small files (<= 64 bytes) are inlined in the EROFS image.
//!   3. The merged tree is validated and written as an EROFS composefs
//!      image into `objects/xx/<digest>`, linked at `images/<digest>`
//!      and `images/refs/<image>`. No `meta.json` is required or created.

use std::collections::{BTreeMap, HashSet};
use std::ffi::{CStr, OsStr, OsString};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use anyhow::{bail, ensure, Context, Result};
use composefs::erofs::writer::{mkfs_erofs_with_redirect, RedirectMode, ValidatedFileSystem};
use composefs::fs::{
    read_filesystem_with_opts, FlatDigestStore, HardlinkBehavior, ObjectStore, ReadFilesystemOpts,
};
use composefs::fsverity::{
    compute_verity, measure_verity_opt, Algorithm, FsVerityHashValue, FsVerityHasher,
    Sha256HashValue,
};
use composefs::generic_tree::{Directory, Inode, Leaf, LeafContent, LeafId, Stat};
use composefs::repository::read_repo_algorithm;
use composefs::tree::{FileSystem, RegularFile};
use rustix::fs::{
    fchmod, flock, fstat, getxattr, ioctl_ficlone, linkat, listxattr, mkdirat, open, openat,
    readlinkat, renameat, statat, symlinkat, unlinkat, AtFlags, FileType, FlockOperation, Mode,
    OFlags,
};
use rustix::io::Errno;
use rustix::process::geteuid;
use tokio::sync::Semaphore;

use composefs_sync::index::{IndexedSource, ObjectIndex, SourceRecord, SourcesIndex};

use crate::inplace::{scan_completion_in_place, scan_source_dir_in_place, InPlaceStats};
use crate::store::StorePath;

static REFLINK_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// How object files are populated into `<cas>/objects`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BuildMode {
    /// Copy into `<cas>/objects` (automatically using CoW `FICLONE` reflinks when on the same filesystem).
    #[default]
    Copy,
    /// For Nix closures: auto-use in-place hardlink+verity when `<store>` and `<cas>/objects` share `st_dev`
    /// and the current user can modify store files (`euid == 0` or store + first entry owned by `euid`);
    /// otherwise fall back to `Copy` (with CoW `FICLONE` reflinks on same-FS btrfs/xfs).
    /// For arbitrary source directories: defaults to `Copy` (with reflinks) so editable sources stay untouched.
    Auto,
    /// Strictly require in-place hardlink+verity (fail fast on cross-FS or permission error).
    InPlace,
    /// Index original file paths in `<cas>/sources.fval` after userspace fs-verity hashing,
    /// without copying object payloads into `<cas>/objects` (for builders/CI serving directly).
    Direct,
}

/// Build options.
#[derive(Debug, Clone)]
pub struct BuildOptions {
    /// Root of the Nix store (e.g. /nix/store).
    pub store: PathBuf,
    /// Composefs repository root (created if missing; `meta.json` is optional).
    pub cas: PathBuf,
    /// Name of the image reference created in `<cas>/images/refs`.
    pub image: String,
    /// Number of scanner worker threads (0 = one per CPU).
    pub threads: usize,
    /// Object population mode (copy/reflink, auto, strict in-place, or direct `sources.fval`).
    pub mode: BuildMode,
    /// Emit native tree-relative `trusted.overlay.redirect` paths (`/<path>`) and store the
    /// EROFS image directly under `<cas>/images/<64-hex>` without populating `<cas>/objects/`.
    pub native_redirects: bool,
}

/// Build result summary.
#[derive(Debug, Clone, Default)]
pub struct BuildReport {
    pub entries: usize,
    pub symlinks: usize,
    pub image_size: u64,
    pub external_files: usize,
    pub external_bytes: u64,
    pub unique_objects: usize,
    pub unique_bytes: u64,
    pub used_in_place: bool,
    pub reflinked: usize,
    pub objects_added: usize,
    pub objects_reused: usize,
    pub in_place_linked: usize,
    pub duplicates_deduped: usize,
    pub bytes_deduped: u64,
    pub verity_enabled: usize,
    pub verity_already_enabled: usize,
    pub mode_mismatch_kept: usize,
    pub direct_indexed: usize,
    pub direct_cache_hits: usize,
    pub elapsed_ms: u64,
}

fn compute_verity_from_fd(fd: &OwnedFd, size: u64) -> Result<Sha256HashValue> {
    if let Some(id) = measure_verity_opt::<Sha256HashValue>(fd)? {
        return Ok(id);
    }
    let mut reader = BufReader::with_capacity(
        64 * 1024,
        File::from(fd.try_clone().context("cloning fd for fs-verity hash")?),
    );
    let mut hasher = FsVerityHasher::<Sha256HashValue>::new();
    let mut total = 0u64;
    loop {
        let buf = reader.fill_buf().context("reading object for digest")?;
        if buf.is_empty() {
            break;
        }
        let chunk_len = buf.len().min(FsVerityHasher::<Sha256HashValue>::BLOCK_SIZE);
        hasher.add_block(&buf[..chunk_len]);
        total += chunk_len as u64;
        reader.consume(chunk_len);
    }
    ensure!(
        total == size,
        "object size mismatch: expected {size}, read {total}"
    );
    Ok(hasher.digest())
}

struct DirectIndexStore {
    existing: SourcesIndex,
    records: Mutex<Vec<SourceRecord>>,
    indexed_count: AtomicUsize,
    cache_hits: AtomicUsize,
    semaphore: Arc<Semaphore>,
}

impl DirectIndexStore {
    fn new(cas: &Path, threads: usize) -> Self {
        Self {
            existing: SourcesIndex::open(cas),
            records: Mutex::new(Vec::new()),
            indexed_count: AtomicUsize::new(0),
            cache_hits: AtomicUsize::new(0),
            semaphore: Arc::new(Semaphore::new(threads.max(1))),
        }
    }

    fn flush_to_cas(&self, cas: &Path) -> Result<(usize, usize)> {
        let records = self
            .records
            .lock()
            .expect("direct source records mutex poisoned");
        SourcesIndex::record_batch(cas, &records)?;
        Ok((
            self.indexed_count.load(Ordering::Relaxed),
            self.cache_hits.load(Ordering::Relaxed),
        ))
    }
}

impl ObjectStore<Sha256HashValue> for DirectIndexStore {
    fn ensure_object_from_fd(&self, fd: OwnedFd, size: u64) -> Result<Sha256HashValue> {
        let path = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()))
            .context("resolving source file path from fd for `--no-copy` index")?;
        ensure!(
            path.is_absolute(),
            "resolved non-absolute source path {:?} for `--no-copy` index",
            path
        );
        let st = fstat(&fd).context("statting source file for `--no-copy` index")?;
        let dev = st.st_dev as u64;
        let ino = st.st_ino as u64;
        let mtime_sec = st.st_mtime;
        let mtime_nsec = st.st_mtime_nsec as u32;

        let mut stat_hit = false;
        let (id, digest) = if let Some(id) = measure_verity_opt::<Sha256HashValue>(&fd)? {
            let mut raw = [0u8; 32];
            hex::decode_to_slice(id.to_hex(), &mut raw)
                .expect("Sha256HashValue::to_hex always yields 32 bytes");
            (id, raw)
        } else if let Some(cached) =
            self.existing
                .lookup_stat(dev, ino, size, mtime_sec, mtime_nsec)?
        {
            stat_hit = true;
            self.cache_hits.fetch_add(1, Ordering::Relaxed);
            (Sha256HashValue::from(cached), cached)
        } else {
            let id = compute_verity_from_fd(&fd, size)?;
            let mut raw = [0u8; 32];
            hex::decode_to_slice(id.to_hex(), &mut raw)
                .expect("Sha256HashValue::to_hex always yields 32 bytes");
            (id, raw)
        };

        self.indexed_count.fetch_add(1, Ordering::Relaxed);
        if !(stat_hit && self.existing.has_path_for_digest(&digest, &path)) {
            self.records
                .lock()
                .expect("direct source records mutex poisoned")
                .push(SourceRecord {
                    digest,
                    source: IndexedSource {
                        path,
                        dev,
                        ino,
                        size,
                        mtime_sec,
                        mtime_nsec,
                    },
                });
        }
        Ok(id)
    }

    fn write_semaphore(&self) -> Arc<Semaphore> {
        Arc::clone(&self.semaphore)
    }
}

#[derive(Default)]
struct TreeStats {
    entries: usize,
    symlinks: usize,
    external_files: usize,
    external_bytes: u64,
    unique_objects: usize,
    unique_bytes: u64,
}

/// Same-filesystem object store that clones file extents via `FICLONE` CoW reflinks
/// when supported (falling back to streaming copy) without enabling kernel `fs-verity`.
struct ReflinkObjectStore {
    root: Arc<OwnedFd>,
    semaphore: Arc<Semaphore>,
    objects_added: AtomicUsize,
    objects_reused: AtomicUsize,
    reflinked: AtomicUsize,
}

impl ReflinkObjectStore {
    fn open(objects_fd: OwnedFd, concurrency: usize) -> Self {
        Self {
            root: Arc::new(objects_fd),
            semaphore: Arc::new(Semaphore::new(concurrency.max(1))),
            objects_added: AtomicUsize::new(0),
            objects_reused: AtomicUsize::new(0),
            reflinked: AtomicUsize::new(0),
        }
    }

    fn clone_or_copy_into(&self, tmpfile_fd: &OwnedFd, fd: OwnedFd, size: u64) -> Result<()> {
        if ioctl_ficlone(tmpfile_fd, &fd).is_ok() {
            let st = fstat(tmpfile_fd).context("statting reflinked tmpfile")?;
            ensure!(
                u64::try_from(st.st_size).unwrap_or(0) == size,
                "reflinked object size mismatch: expected {size}, got {}",
                st.st_size
            );
            self.reflinked.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }

        let mut src_file = File::from(fd);
        src_file
            .seek(SeekFrom::Start(0))
            .context("rewinding fd after hashing")?;
        let mut src = BufReader::with_capacity(64 * 1024, src_file);
        let mut dst = File::from(
            tmpfile_fd
                .try_clone()
                .context("cloning reflink tmpfile fd")?,
        );
        let copied =
            std::io::copy(&mut src, &mut dst).context("copying object data to tmpfile")?;
        ensure!(
            copied == size,
            "object size mismatch: expected {size}, copied {copied}"
        );
        Ok(())
    }
}

impl ObjectStore<Sha256HashValue> for ReflinkObjectStore {
    fn ensure_object_from_fd(&self, fd: OwnedFd, size: u64) -> Result<Sha256HashValue> {
        let id = compute_verity_from_fd(&fd, size)?;

        let obj_path = id.to_object_pathname();
        if statat(self.root.as_fd(), &obj_path, AtFlags::SYMLINK_NOFOLLOW).is_ok() {
            self.objects_reused.fetch_add(1, Ordering::Relaxed);
            return Ok(id);
        }

        let ro_fd = match openat(
            self.root.as_fd(),
            ".",
            OFlags::RDWR | OFlags::TMPFILE | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o644),
        ) {
            Ok(tmpfile_fd) => {
                self.clone_or_copy_into(&tmpfile_fd, fd, size)?;
                let proc_path = format!("/proc/self/fd/{}", tmpfile_fd.as_raw_fd());
                let ro = open(&proc_path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty())
                    .context("reopening reflink tmpfile read-only")?;
                drop(tmpfile_fd);
                ro
            }
            Err(Errno::OPNOTSUPP | Errno::NOSYS) => {
                let seq = REFLINK_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
                let tmp_name = format!(".reflink-tmp.{}.{}", std::process::id(), seq);
                let _ = unlinkat(self.root.as_fd(), &tmp_name, AtFlags::empty());
                let tmpfile_fd = openat(
                    self.root.as_fd(),
                    &tmp_name,
                    OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
                    Mode::from_raw_mode(0o644),
                )
                .with_context(|| format!("creating temporary object file {}", tmp_name))?;

                let clone_or_copy = self.clone_or_copy_into(&tmpfile_fd, fd, size);
                let ro = openat(
                    self.root.as_fd(),
                    &tmp_name,
                    OFlags::RDONLY | OFlags::CLOEXEC,
                    Mode::empty(),
                );
                let _ = unlinkat(self.root.as_fd(), &tmp_name, AtFlags::empty());
                drop(tmpfile_fd);
                clone_or_copy?;
                ro.context("reopening temporary object read-only")?
            }
            Err(e) => return Err(e).context("creating O_TMPFILE in digest store"),
        };

        let (dir_name, file_name) = obj_path
            .split_once('/')
            .expect("to_object_pathname always has '/'");

        match mkdirat(self.root.as_fd(), dir_name, Mode::from_raw_mode(0o755)) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("creating digest store subdirectory {dir_name:?}"));
            }
        }

        let subdir = openat(
            self.root.as_fd(),
            dir_name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| format!("opening digest store subdirectory {dir_name:?}"))?;

        let proc_path = format!("/proc/self/fd/{}", ro_fd.as_raw_fd());
        match linkat(
            rustix::fs::CWD,
            &proc_path,
            &subdir,
            file_name,
            AtFlags::SYMLINK_FOLLOW,
        ) {
            Ok(()) => {
                self.objects_added.fetch_add(1, Ordering::Relaxed);
            }
            Err(Errno::EXIST) => {
                self.objects_reused.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("linking object into digest store: {obj_path:?}"));
            }
        }

        Ok(id)
    }

    fn write_semaphore(&self) -> Arc<Semaphore> {
        Arc::clone(&self.semaphore)
    }
}

fn should_use_in_place_for_closure(
    mode: BuildMode,
    store_fd: &OwnedFd,
    objects_fd: &OwnedFd,
    store: &Path,
    completion: &[StorePath],
) -> Result<bool> {
    match mode {
        BuildMode::Copy | BuildMode::Direct => Ok(false),
        BuildMode::InPlace => Ok(true),
        BuildMode::Auto => {
            let store_st = fstat(store_fd)?;
            let objects_st = fstat(objects_fd)?;
            if store_st.st_dev != objects_st.st_dev {
                return Ok(false);
            }
            let euid = geteuid().as_raw();
            if euid == 0 {
                return Ok(true);
            }
            if store_st.st_uid as u32 != euid {
                return Ok(false);
            }
            for sp in completion {
                if let Ok(st) = std::fs::symlink_metadata(sp.path(store)) {
                    return Ok(st.uid() == euid);
                }
            }
            Ok(false)
        }
    }
}

fn select_copy_object_store(
    src_fd: &OwnedFd,
    objects_fd: &OwnedFd,
    flat_store: &Arc<FlatDigestStore>,
    threads: usize,
) -> Result<(Arc<dyn ObjectStore<Sha256HashValue>>, Option<Arc<ReflinkObjectStore>>)> {
    if fstat(src_fd)?.st_dev == fstat(objects_fd)?.st_dev {
        let reflink_store = Arc::new(ReflinkObjectStore::open(
            objects_fd.try_clone().context("cloning objects fd")?,
            threads,
        ));
        Ok((
            Arc::clone(&reflink_store) as Arc<dyn ObjectStore<Sha256HashValue>>,
            Some(reflink_store),
        ))
    } else {
        Ok((
            Arc::clone(flat_store) as Arc<dyn ObjectStore<Sha256HashValue>>,
            None,
        ))
    }
}

/// Build a composefs EROFS image and populate its `<cas>/objects` digest store
/// from a Nix store closure.
pub fn build(completion: &[StorePath], opts: &BuildOptions) -> Result<BuildReport> {
    let started = Instant::now();
    let (cas_fd, cas, mut rt) = prepare_cas_and_runtime(&opts.cas, &opts.image, opts.threads)?;

    let store_fd = open(
        &opts.store,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening store root {:?}", opts.store))?;

    let objects_fd = openat(
        &cas_fd,
        "objects",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening {:?}/objects", opts.cas))?;

    let use_direct = matches!(opts.mode, BuildMode::Direct);
    let use_in_place =
        should_use_in_place_for_closure(opts.mode, &store_fd, &objects_fd, &opts.store, completion)?;

    let (tree, n_symlink_entries, mut in_place_stats, reflink_store, direct_store) = if use_in_place
    {
        let (tree, symlinks, stats) =
            scan_completion_in_place(completion, &opts.store, &store_fd, &objects_fd, opts.threads)?;
        (tree, symlinks, stats, None, None)
    } else if use_direct {
        let ds = Arc::new(DirectIndexStore::new(&opts.cas, opts.threads));
        let obj_store = Arc::clone(&ds) as Arc<dyn ObjectStore<Sha256HashValue>>;
        let (tree, symlinks) = scan_completion(completion, &opts.store, &store_fd, &obj_store, &mut rt)?;
        (tree, symlinks, InPlaceStats::default(), None, Some(ds))
    } else {
        let (obj_store, reflink_store) =
            select_copy_object_store(&store_fd, &objects_fd, &cas, opts.threads)?;
        let (tree, symlinks) = scan_completion(completion, &opts.store, &store_fd, &obj_store, &mut rt)?;
        (tree, symlinks, InPlaceStats::default(), reflink_store, None)
    };

    let mut reflinked = 0usize;
    if let Some(rs) = reflink_store {
        in_place_stats.objects_added = rs.objects_added.load(Ordering::Relaxed);
        in_place_stats.objects_reused = rs.objects_reused.load(Ordering::Relaxed);
        reflinked = rs.reflinked.load(Ordering::Relaxed);
    }
    let (direct_indexed, direct_cache_hits) = match &direct_store {
        Some(ds) => ds.flush_to_cas(&opts.cas)?,
        None => (0, 0),
    };

    let tree_stats = count_tree_stats(&tree.root, &tree.leaves);
    let mut report = publish_tree(
        tree,
        completion.len(),
        n_symlink_entries,
        &tree_stats,
        &in_place_stats,
        use_in_place,
        reflinked,
        direct_indexed,
        direct_cache_hits,
        !use_in_place && !use_direct,
        opts.native_redirects,
        &opts.cas,
        &cas_fd,
        &cas,
        &opts.image,
    )?;
    report.elapsed_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
    Ok(report)
}

/// Build a composefs EROFS image and populate its `<cas>/objects` digest store
/// from an arbitrary source directory (not tied to `/nix/store`).
pub fn build_source_dir(source: &Path, opts: &BuildOptions) -> Result<BuildReport> {
    let started = Instant::now();
    let (cas_fd, cas, rt) = prepare_cas_and_runtime(&opts.cas, &opts.image, opts.threads)?;

    let source_fd = open(
        source,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening source directory {:?}", source))?;

    let objects_fd = openat(
        &cas_fd,
        "objects",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening {:?}/objects", opts.cas))?;

    let use_direct = matches!(opts.mode, BuildMode::Direct);
    let use_in_place = matches!(opts.mode, BuildMode::InPlace);

    let (tree, mut in_place_stats, reflink_store, direct_store): (
        FileSystem<Sha256HashValue>,
        InPlaceStats,
        Option<Arc<ReflinkObjectStore>>,
        Option<Arc<DirectIndexStore>>,
    ) = if use_in_place {
        let (tree, stats) = scan_source_dir_in_place(source, &source_fd, &objects_fd, opts.threads)?;
        (tree, stats, None, None)
    } else if use_direct {
        let ds = Arc::new(DirectIndexStore::new(&opts.cas, opts.threads));
        let obj_store = Arc::clone(&ds) as Arc<dyn ObjectStore<Sha256HashValue>>;
        let tree = rt
            .block_on(read_filesystem_with_opts(
                source_fd,
                PathBuf::from("."),
                ReadFilesystemOpts {
                    store: Some(obj_store),
                    semaphore: None,
                    hardlinks: HardlinkBehavior::Tracked,
                    ..Default::default()
                },
            ))
            .with_context(|| format!("scanning source directory {:?}", source))?;
        (tree, InPlaceStats::default(), None, Some(ds))
    } else {
        let (obj_store, reflink_store) =
            select_copy_object_store(&source_fd, &objects_fd, &cas, opts.threads)?;
        let tree = rt
            .block_on(read_filesystem_with_opts(
                source_fd,
                PathBuf::from("."),
                ReadFilesystemOpts {
                    store: Some(obj_store),
                    semaphore: None,
                    hardlinks: HardlinkBehavior::Tracked,
                    ..Default::default()
                },
            ))
            .with_context(|| format!("scanning source directory {:?}", source))?;
        (tree, InPlaceStats::default(), reflink_store, None)
    };

    let mut reflinked = 0usize;
    if let Some(rs) = reflink_store {
        in_place_stats.objects_added = rs.objects_added.load(Ordering::Relaxed);
        in_place_stats.objects_reused = rs.objects_reused.load(Ordering::Relaxed);
        reflinked = rs.reflinked.load(Ordering::Relaxed);
    }
    let (direct_indexed, direct_cache_hits) = match &direct_store {
        Some(ds) => ds.flush_to_cas(&opts.cas)?,
        None => (0, 0),
    };

    let tree_stats = count_tree_stats(&tree.root, &tree.leaves);
    let mut report = publish_tree(
        tree,
        tree_stats.entries,
        tree_stats.symlinks,
        &tree_stats,
        &in_place_stats,
        use_in_place,
        reflinked,
        direct_indexed,
        direct_cache_hits,
        !use_in_place && !use_direct,
        opts.native_redirects,
        &opts.cas,
        &cas_fd,
        &cas,
        &opts.image,
    )?;
    report.elapsed_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
    Ok(report)
}

fn prepare_cas_and_runtime(
    cas_path: &Path,
    image_name: &str,
    threads: usize,
) -> Result<(OwnedFd, Arc<FlatDigestStore>, tokio::runtime::Runtime)> {
    validate_ref_name(image_name)?;

    let objects_dir = cas_path.join("objects");
    let images_dir = cas_path.join("images");
    let refs_dir = images_dir.join("refs");
    std::fs::create_dir_all(&objects_dir)
        .with_context(|| format!("creating objects directory {:?}", objects_dir))?;
    std::fs::create_dir_all(&refs_dir)
        .with_context(|| format!("creating refs directory {:?}", refs_dir))?;

    let cas_fd = open(
        cas_path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening repository root {:?}", cas_path))?;

    flock(&cas_fd, FlockOperation::LockShared)
        .with_context(|| format!("locking repository root {:?}", cas_path))?;

    if let Some(alg) = read_repo_algorithm(&cas_fd)? {
        if alg != Algorithm::SHA256 {
            bail!(
                "repository algorithm {alg} does not match expected {}",
                Algorithm::SHA256
            );
        }
    }

    // Builders compute fs-verity digests in userspace when kernel fs-verity is
    // unavailable (insecure = true). Receivers validate digests and enable
    // kernel fs-verity on import/checkout.
    let cas = Arc::new(
        FlatDigestStore::open(&objects_dir, threads.max(1), true)
            .with_context(|| format!("opening digest store {:?}", objects_dir))?,
    );

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(threads.max(1))
        .enable_all()
        .build()
        .context("building tokio runtime")?;

    Ok((cas_fd, cas, rt))
}

#[allow(clippy::too_many_arguments)]
fn publish_tree(
    tree: FileSystem<Sha256HashValue>,
    entries: usize,
    symlinks: usize,
    tree_stats: &TreeStats,
    in_place_stats: &InPlaceStats,
    used_in_place: bool,
    reflinked: usize,
    direct_indexed: usize,
    direct_cache_hits: usize,
    finalize_external: bool,
    native_redirects: bool,
    cas_path: &Path,
    cas_fd: &OwnedFd,
    cas: &FlatDigestStore,
    image_name: &str,
) -> Result<BuildReport> {
    let external_modes: Vec<(Sha256HashValue, u32)> = if finalize_external {
        tree.leaves
            .iter()
            .filter_map(|leaf| match &leaf.content {
                LeafContent::Regular(
                    RegularFile::External(id, _) | RegularFile::ExternalNoVerity(id, _),
                ) => Some((id.clone(), (leaf.stat.st_mode & 0o7777) & !0o222)),
                _ => None,
            })
            .collect()
    } else {
        Vec::new()
    };

    let validated = ValidatedFileSystem::new(tree).context("validating merged tree")?;
    let redirect = if native_redirects {
        RedirectMode::Native
    } else {
        RedirectMode::Cas
    };
    let image = mkfs_erofs_with_redirect(&validated, redirect);
    if native_redirects {
        write_image_direct(cas_path, cas_fd, image_name, &image)
            .context("recording native image in composefs repository")?;
        if !external_modes.is_empty() {
            finalize_object_permissions(cas_fd, &external_modes, None)?;
        }
    } else {
        let image_id = write_image_to_cas(cas_path, cas_fd, cas, image_name, &image)
            .context("recording image in composefs repository")?;
        finalize_object_permissions(cas_fd, &external_modes, Some(&image_id))?;
    }

    Ok(BuildReport {
        entries,
        symlinks,
        image_size: image.len() as u64,
        external_files: tree_stats.external_files,
        external_bytes: tree_stats.external_bytes,
        unique_objects: tree_stats.unique_objects,
        unique_bytes: tree_stats.unique_bytes,
        used_in_place,
        reflinked,
        objects_added: in_place_stats.objects_added,
        objects_reused: in_place_stats.objects_reused,
        in_place_linked: in_place_stats.in_place_linked,
        duplicates_deduped: in_place_stats.duplicates_deduped,
        bytes_deduped: in_place_stats.bytes_deduped,
        verity_enabled: in_place_stats.verity_enabled,
        verity_already_enabled: in_place_stats.verity_already_enabled,
        mode_mismatch_kept: in_place_stats.mode_mismatch_kept,
        direct_indexed,
        direct_cache_hits,
        elapsed_ms: 0,
    })
}

fn finalize_object_permissions(
    cas_fd: &OwnedFd,
    external_modes: &[(Sha256HashValue, u32)],
    image_id: Option<&Sha256HashValue>,
) -> Result<()> {
    let objects_fd = openat(
        cas_fd,
        "objects",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .context("opening objects/ to finalize object permissions")?;

    for (id, target_mode) in external_modes {
        set_object_readonly_mode(&objects_fd, id, *target_mode)?;
    }
    if let Some(id) = image_id {
        set_object_readonly_mode(&objects_fd, id, 0o444)?;
    }
    Ok(())
}

fn set_object_readonly_mode(
    objects_fd: &OwnedFd,
    id: &Sha256HashValue,
    target_mode: u32,
) -> Result<()> {
    let rel = id.to_object_pathname();
    let fd = openat(
        objects_fd,
        &rel,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening CAS object {} for chmod", rel))?;
    let st = fstat(&fd).with_context(|| format!("stat CAS object {}", rel))?;
    if st.st_nlink > 1 && (st.st_mode & 0o222) == 0 {
        return Ok(());
    }
    if (st.st_mode & 0o7777) != target_mode {
        if let Err(e) = fchmod(&fd, Mode::from_raw_mode(target_mode)) {
            if !matches!(e, Errno::PERM | Errno::ACCESS | Errno::ROFS) {
                return Err(e).with_context(|| format!("chmod CAS object {}", rel));
            }
        }
    }
    Ok(())
}

fn count_tree_stats(
    dir: &Directory<RegularFile<Sha256HashValue>>,
    leaves: &[Leaf<RegularFile<Sha256HashValue>>],
) -> TreeStats {
    let mut stats = TreeStats::default();
    let mut seen_objects = HashSet::new();
    collect_tree_stats(dir, leaves, &mut stats, &mut seen_objects);
    stats
}

fn collect_tree_stats(
    dir: &Directory<RegularFile<Sha256HashValue>>,
    leaves: &[Leaf<RegularFile<Sha256HashValue>>],
    stats: &mut TreeStats,
    seen_objects: &mut HashSet<Sha256HashValue>,
) {
    for (_, inode) in dir.entries() {
        stats.entries += 1;
        match inode {
            Inode::Directory(sub) => {
                collect_tree_stats(sub, leaves, stats, seen_objects);
            }
            Inode::Leaf(id, _) => match &leaves[id.0].content {
                LeafContent::Symlink(_) => stats.symlinks += 1,
                LeafContent::Regular(
                    RegularFile::External(digest, size)
                    | RegularFile::ExternalNoVerity(digest, size),
                ) => {
                    stats.external_files += 1;
                    stats.external_bytes += *size;
                    if seen_objects.insert(digest.clone()) {
                        stats.unique_objects += 1;
                        stats.unique_bytes += *size;
                    }
                }
                _ => {}
            },
        }
    }
}

fn validate_ref_name(name: &str) -> Result<Vec<String>> {
    ensure!(!name.is_empty(), "image ref name cannot be empty");
    let mut parts = Vec::new();
    for component in Path::new(name).components() {
        match component {
            Component::Normal(p) => {
                let s = p
                    .to_str()
                    .with_context(|| format!("image ref name is not valid UTF-8: {name:?}"))?;
                parts.push(s.to_owned());
            }
            _ => bail!("invalid image ref name: {name:?}"),
        }
    }
    ensure!(!parts.is_empty(), "invalid image ref name: {name:?}");
    Ok(parts)
}

fn write_image_direct(
    cas_path: &Path,
    cas_fd: &OwnedFd,
    ref_name: &str,
    image: &[u8],
) -> Result<Sha256HashValue> {
    let image_id: Sha256HashValue = compute_verity(image);
    let hex = image_id.to_hex();
    let images_fd = openat(
        cas_fd,
        "images",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .context("opening images/ directory")?;

    let seq = REFLINK_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".image-tmp.{}.{}", std::process::id(), seq);
    struct DirectTmpCleanup<'a> {
        dirfd: &'a OwnedFd,
        name: Option<String>,
    }
    impl Drop for DirectTmpCleanup<'_> {
        fn drop(&mut self) {
            if let Some(name) = self.name.take() {
                let _ = unlinkat(self.dirfd, &name, AtFlags::empty());
            }
        }
    }
    let mut cleanup = DirectTmpCleanup {
        dirfd: &images_fd,
        name: Some(tmp_name.clone()),
    };

    let tmp_fd = openat(
        &images_fd,
        &tmp_name,
        OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .with_context(|| format!("creating temporary image file images/{tmp_name}"))?;
    let mut file = std::fs::File::from(tmp_fd);
    file.write_all(image)
        .context("writing native EROFS image to tempfile")?;
    fchmod(&file, Mode::from_raw_mode(0o444))
        .context("chmod 0444 on native EROFS image tempfile")?;
    drop(file);

    renameat(&images_fd, &tmp_name, &images_fd, &hex)
        .with_context(|| format!("publishing images/{hex}"))?;
    cleanup.name = None;
    drop(cleanup);

    link_ref_to_image_id(cas_path, &images_fd, ref_name, &hex)?;
    Ok(image_id)
}

fn write_image_to_cas(
    cas_path: &Path,
    cas_fd: &OwnedFd,
    store: &FlatDigestStore,
    ref_name: &str,
    image: &[u8],
) -> Result<Sha256HashValue> {
    let objects_dir = cas_path.join("objects");
    let objects_fd = openat(
        cas_fd,
        "objects",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening {:?}/objects", cas_path))?;

    let ro_fd = match openat(
        &objects_fd,
        ".",
        OFlags::RDWR | OFlags::TMPFILE | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o644),
    ) {
        Ok(tmp) => {
            let mut file = std::fs::File::from(tmp);
            file.write_all(image)
                .context("writing EROFS image to tmpfile")?;
            let proc_path = format!("/proc/self/fd/{}", file.as_raw_fd());
            let ro = open(
                proc_path,
                OFlags::RDONLY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .context("re-opening EROFS image tmpfile read-only")?;
            drop(file);
            ro
        }
        Err(Errno::OPNOTSUPP | Errno::NOSYS) => {
            let tmp_name = format!(".image-tmp.{}", std::process::id());
            let _ = unlinkat(&objects_fd, &tmp_name, AtFlags::empty());
            let fd = openat(
                &objects_fd,
                &tmp_name,
                OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o644),
            )
            .with_context(|| format!("creating temporary image file {:?}", objects_dir.join(&tmp_name)))?;
            let mut file = std::fs::File::from(fd);
            let write_res = file.write_all(image);
            let ro = openat(
                &objects_fd,
                &tmp_name,
                OFlags::RDONLY | OFlags::CLOEXEC,
                Mode::empty(),
            );
            let _ = unlinkat(&objects_fd, &tmp_name, AtFlags::empty());
            drop(file);
            write_res.context("writing temporary EROFS image file")?;
            ro.context("re-opening temporary EROFS image read-only")?
        }
        Err(e) => return Err(e).context("creating tmpfile for EROFS image"),
    };

    let image_id: Sha256HashValue =
        ObjectStore::<Sha256HashValue>::ensure_object_from_fd(store, ro_fd, image.len() as u64)?;
    let hex = image_id.to_hex();

    let images_fd = openat(
        cas_fd,
        "images",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .context("opening images/ directory")?;
    let obj_target = format!("../objects/{}", image_id.to_object_pathname());
    replace_symlinkat(Path::new(&obj_target), &images_fd, Path::new(&hex))
        .with_context(|| format!("linking images/{hex}"))?;

    link_ref_to_image_id(cas_path, &images_fd, ref_name, &hex)?;
    Ok(image_id)
}

fn link_ref_to_image_id(
    cas_path: &Path,
    images_fd: &OwnedFd,
    ref_name: &str,
    hex: &str,
) -> Result<()> {
    let parts = validate_ref_name(ref_name)?;
    let ref_parent = Path::new(ref_name).parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(parent) = ref_parent {
        std::fs::create_dir_all(cas_path.join("images/refs").join(parent))
            .with_context(|| format!("creating images/refs/{}", parent.display()))?;
    }
    let refs_fd = openat(
        &images_fd,
        "refs",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .context("opening images/refs/ directory")?;
    let ref_target = format!("{}{hex}", "../".repeat(parts.len()));
    let (target_dirfd, link_name) = if let Some(parent) = ref_parent {
        let dirfd = openat(
            &refs_fd,
            parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| format!("opening images/refs/{}", parent.display()))?;
        let leaf = Path::new(ref_name)
            .file_name()
            .expect("validated ref has leaf name");
        (Some(dirfd), Path::new(leaf))
    } else {
        (None, Path::new(ref_name))
    };
    let parent_fd = target_dirfd.as_ref().unwrap_or(&refs_fd);
    replace_symlinkat(Path::new(&ref_target), parent_fd, link_name)
        .with_context(|| format!("linking images/refs/{ref_name}"))?;

    Ok(())
}

pub(crate) fn replace_symlinkat(target: &Path, dirfd: impl AsFd, name: &Path) -> Result<()> {
    match symlinkat(target, &dirfd, name) {
        Ok(()) => return Ok(()),
        Err(Errno::EXIST) => {}
        Err(e) => return Err(e.into()),
    }

    if let Ok(current) = readlinkat(&dirfd, name, []) {
        if current.into_bytes() == target.as_os_str().as_bytes() {
            return Ok(());
        }
    }

    let tmp_name = format!(
        ".symlink-{}-{}",
        std::process::id(),
        name.file_name()
            .map(|n| n.to_string_lossy())
            .unwrap_or_default()
    );
    let _ = unlinkat(&dirfd, &tmp_name, AtFlags::empty());
    symlinkat(target, &dirfd, &tmp_name)?;
    if let Err(e) = renameat(&dirfd, &tmp_name, &dirfd, name) {
        let _ = unlinkat(&dirfd, &tmp_name, AtFlags::empty());
        return Err(e.into());
    }
    Ok(())
}

/// Scan every completion entry and merge the trees under a single root.
fn scan_completion(
    completion: &[StorePath],
    store: &Path,
    store_fd: &OwnedFd,
    cas: &Arc<dyn ObjectStore<Sha256HashValue>>,
    rt: &mut tokio::runtime::Runtime,
) -> Result<(FileSystem<Sha256HashValue>, usize)> {
    let mut leaves: Vec<Leaf<RegularFile<Sha256HashValue>>> = Vec::new();
    let mut n_symlink_entries = 0usize;

    let root_stat = {
        let st = std::fs::metadata(store)?;
        Stat {
            st_mode: 0o755,
            st_uid: st.uid(),
            st_gid: st.gid(),
            st_mtim_sec: 0,
            st_mtim_nsec: 0,
            xattrs: Default::default(),
        }
    };
    let mut root = Directory::new(root_stat);

    for sp in completion {
        let entry = sp.entry();
        let entry_path = sp.path(store);
        let st = std::fs::symlink_metadata(&entry_path)
            .with_context(|| format!("store entry not found: {entry_path:?}"))?;

        if st.file_type().is_symlink() {
            // Store entry is a symlink (rare; CA derivations, ...).
            let target = std::fs::read_link(&entry_path)
                .with_context(|| format!("reading symlink {entry_path:?}"))?;
            let stat = Stat {
                st_mode: 0o777,
                st_uid: 0,
                st_gid: 0,
                st_mtim_sec: 0,
                st_mtim_nsec: 0,
                xattrs: Default::default(),
            };
            let leaf = Leaf {
                stat,
                content: LeafContent::Symlink(OsString::from(target).into()),
            };
            let id = leaves.len();
            leaves.push(leaf);
            root.insert(OsStr::new(entry.as_str()), Inode::leaf(LeafId(id)));
            n_symlink_entries += 1;
            continue;
        }

        if st.is_file() {
            let leaf = scan_regular_store_entry(store_fd, &entry, cas)?;
            let id = leaves.len();
            leaves.push(leaf);
            root.insert(OsStr::new(entry.as_str()), Inode::leaf(LeafId(id)));
            continue;
        }

        if !st.is_dir() {
            anyhow::bail!("unsupported store entry type: {entry_path:?}");
        }

        let fs: FileSystem<Sha256HashValue> = rt
            .block_on(read_filesystem_with_opts(
                store_fd.try_clone().context("cloning store fd")?,
                PathBuf::from(entry.clone()),
                ReadFilesystemOpts {
                    store: Some(Arc::clone(cas)),
                    semaphore: None,
                    hardlinks: HardlinkBehavior::Tracked,
                    ..Default::default()
                },
            ))
            .with_context(|| format!("scanning store entry {entry}"))?;
        // Leaf ids inside a per-entry tree are local; offset them so they
        // index into the merged leaves table.
        let base = leaves.len();
        let mut entry_inode = Inode::Directory(Box::new(fs.root));
        remap_leaf_ids(&mut entry_inode, base);
        root.insert(OsStr::new(entry.as_str()), entry_inode);
        leaves.extend(fs.leaves);
    }

    Ok((FileSystem { root, leaves }, n_symlink_entries))
}

/// Scan a regular file that is itself a Nix store path.
///
/// `read_filesystem_with_opts` intentionally scans directory roots. Nix
/// closures also contain generated singleton files, so retain their
/// permissions and use the same inline/external split as composefs-rs.
fn scan_regular_store_entry(
    store_fd: &OwnedFd,
    entry: &str,
    cas: &Arc<dyn ObjectStore<Sha256HashValue>>,
) -> Result<Leaf<RegularFile<Sha256HashValue>>> {
    let fd = openat(
        store_fd,
        entry,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening regular store entry {entry}"))?;
    let st = fstat(&fd)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        anyhow::bail!("store entry type changed while scanning: {entry}");
    }
    let size: u64 = st
        .st_size
        .try_into()
        .context("regular store entry has a negative size")?;
    let stat = Stat {
        st_mode: st.st_mode & 0o7777,
        st_uid: st.st_uid,
        st_gid: st.st_gid,
        st_mtim_sec: st.st_mtime,
        st_mtim_nsec: st.st_mtime_nsec as u32,
        xattrs: read_xattrs(&fd)?,
    };
    let content = if size <= composefs::INLINE_CONTENT_MAX_V0 as u64 {
        let mut data = Vec::with_capacity(size as usize);
        std::fs::File::from(fd)
            .read_to_end(&mut data)
            .context("reading inline regular store entry")?;
        RegularFile::Inline(data.into_boxed_slice())
    } else {
        RegularFile::External(cas.ensure_object_from_fd(fd, size)?, size)
    };
    Ok(Leaf {
        stat,
        content: LeafContent::Regular(content),
    })
}

/// Read xattrs from a descriptor without following an independently supplied
/// path. This is the small leaf-root counterpart to composefs-rs' directory
/// scanner, which uses the same `/proc/self/fd` pattern.
pub(crate) fn read_xattrs(fd: &OwnedFd) -> Result<BTreeMap<Box<OsStr>, Box<[u8]>>> {
    let proc_fd = PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()));
    let mut xattrs = BTreeMap::new();
    let mut names = [MaybeUninit::new(0); 65536];
    let (names, _) = listxattr(&proc_fd, &mut names)?;

    for name in names.split_inclusive(|c| *c == 0) {
        let name = CStr::from_bytes_with_nul(name)?;
        let mut value = [MaybeUninit::new(0); 65536];
        let (value, _) = getxattr(&proc_fd, name, &mut value)?;
        xattrs.insert(
            Box::from(OsStr::from_bytes(name.to_bytes())),
            Box::from(value),
        );
    }
    Ok(xattrs)
}

/// Offset every leaf id in a subtree by `offset` (used when merging
/// independently-scanned trees into one leaves table).
pub(crate) fn remap_leaf_ids(inode: &mut Inode<RegularFile<Sha256HashValue>>, offset: usize) {
    match inode {
        Inode::Leaf(id, _) => *id = LeafId(id.0 + offset),
        Inode::Directory(d) => {
            let names: Vec<OsString> = d.entries().map(|(n, _)| n.to_os_string()).collect();
            for name in names {
                if let Some(mut child) = d.pop(&name) {
                    remap_leaf_ids(&mut child, offset);
                    d.insert(&name, child);
                }
            }
        }
    }
}
