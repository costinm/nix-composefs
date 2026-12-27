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

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use anyhow::{bail, ensure, Context, Result};
use cfs_cas::erofs::validate_opt_entry_name;
use cfs_cas::index::{IndexedSource, ObjectIndex, SourceRecord, SourcesIndex};
use cfs_cas::store::{replace_symlinkat, validate_ref_name};
use composefs::erofs::writer::{
    mkfs_erofs_with_options, mkfs_erofs_with_redirect, ErofsOptions, RedirectMode,
    ValidatedFileSystem,
};
use composefs::fs::{
    read_filesystem_with_opts, read_xattrs, FlatDigestStore, HardlinkBehavior, ObjectStore,
    ReadFilesystemOpts,
};
use composefs::generic_tree::{Directory, Inode, Leaf, LeafContent, LeafId, Stat};
use composefs::tree::{FileSystem, RegularFile};
use composefs::INLINE_CONTENT_MAX_V0;
use fs_verity::{
    compute_verity, compute_verity_from_fd, enable_verity_with_retry, enable_verity_with_temp_write,
    is_verity_unsupported_enable, is_verity_unsupported_measure, measure_verity,
    measure_verity_opt, EnableVerityError, FsVerityHashValue, MeasureVerityError, Sha256HashValue,
};
use rustix::fs::{
    fchmod, flock, fstat, ioctl_ficlone, linkat, mkdirat, open, openat, renameat, statat, unlinkat,
    AtFlags, FileType, FlockOperation, Mode, OFlags,
};
use rustix::io::Errno;
use rustix::process::geteuid;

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
    /// Index original file paths in `<cas>/sources.redb` after userspace fs-verity hashing,
    /// without copying object payloads into `<cas>/objects` (for builders/CI serving directly).
    Direct,
}

/// Build options.
#[derive(Debug, Clone, Default)]
pub struct BuildOptions {
    /// Root of the Nix store (e.g. /nix/store).
    pub store: PathBuf,
    /// Composefs repository root (created if missing; `meta.json` is optional).
    pub cas: PathBuf,
    /// Name of the image reference created in `<cas>/images/refs`.
    pub image: String,
    /// Number of scanner worker threads (0 = one per CPU).
    pub threads: usize,
    /// Object population mode (copy/reflink, auto, strict in-place, or direct `sources.redb`).
    pub mode: BuildMode,
    /// Emit native tree-relative `trusted.overlay.redirect` paths (`/<path>`) and store the
    /// EROFS image directly under `<cas>/images/<64-hex>` without populating `<cas>/objects/`.
    pub native_redirects: bool,
    /// Re-hash existing CAS objects in userspace when kernel fs-verity is not enabled.
    pub verify_existing: bool,
    /// Skip kernel `FS_IOC_ENABLE_VERITY` ioctls and per-object `sync_all()` while
    /// keeping userspace `fsverity-sha256-12` hashing (regular-user mode).
    pub skip_verity: bool,
    /// Normalize POSIX metadata (`uid=0`, `gid=0`, normalized modes, uniform mtime, stripped xattrs).
    pub normalize: bool,
    /// Optional timestamp used when `normalize` is enabled (defaults to `$SOURCE_DATE_EPOCH` or `0`).
    pub mtime: Option<i64>,
}

/// Options for building a standalone composefs V1 EROFS image without a CAS repository.
#[derive(Debug, Clone, Default)]
pub struct MkImageOptions {
    /// Optional flat digest store (`<DIR>/xx/<62-hex>`). When `None`, computes digests without writing objects.
    pub digest_store: Option<PathBuf>,
    /// Scanner worker threads (0 = default).
    pub threads: usize,
    /// Normalize uid/gid to 0, mode to 0755/0644/0777, uniform mtime, and strip xattrs.
    pub normalize: bool,
    /// Override inode and superblock mtime in epoch seconds.
    /// With `normalize = false`, clamps only mtime while preserving uid/gid/mode/xattrs.
    pub mtime: Option<i64>,
}

/// Options for assembling a flat non-Nix application bundle (`nix-cfs pack`).
#[derive(Debug, Clone)]
pub struct PackOptions {
    pub cas: PathBuf,
    pub image: String,
    /// Executables placed at `/bin/<NAME>` (`mode=0755`).
    pub bins: Vec<(PathBuf, String)>,
    /// Individual files placed at `/<DEST>`.
    pub files: Vec<(PathBuf, PathBuf)>,
    /// Host directories merged at root (empty dest) or `/<DEST>`.
    pub dirs: Vec<(PathBuf, PathBuf)>,
    /// Symlinks placed at `/<DEST>` pointing to `<TARGET>`.
    pub symlinks: Vec<(PathBuf, String)>,
    /// Optional app name creating `/opt/<NAME> -> ..` inside the image (for Option B `--link-opt`).
    pub opt_name: Option<String>,
    pub threads: usize,
    pub mode: BuildMode,
    pub native_redirects: bool,
    pub verify_existing: bool,
    pub skip_verity: bool,
    pub normalize: bool,
    pub mtime: Option<i64>,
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

struct DirectIndexStore {
    existing: RwLock<Option<SourcesIndex>>,
    records: Mutex<Vec<SourceRecord>>,
    indexed_count: AtomicUsize,
    cache_hits: AtomicUsize,
    concurrency: usize,
}

impl DirectIndexStore {
    fn new(cas: &Path, threads: usize) -> Self {
        Self {
            existing: RwLock::new(Some(SourcesIndex::open(cas))),
            records: Mutex::new(Vec::new()),
            indexed_count: AtomicUsize::new(0),
            cache_hits: AtomicUsize::new(0),
            concurrency: threads.max(1),
        }
    }

    fn flush_to_cas(&self, cas: &Path) -> Result<(usize, usize)> {
        // Close the read-only index handle before opening a read-write transaction.
        drop(
            self.existing
                .write()
                .expect("direct source index lock poisoned")
                .take(),
        );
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
        } else if let Some(cached) = self
            .existing
            .read()
            .expect("direct source index lock poisoned")
            .as_ref()
            .map(|idx| idx.lookup_stat(dev, ino, size, mtime_sec, mtime_nsec))
            .transpose()?
            .flatten()
        {
            stat_hit = true;
            self.cache_hits.fetch_add(1, Ordering::Relaxed);
            (Sha256HashValue::from(cached), cached)
        } else {
            let id = compute_verity_from_fd::<Sha256HashValue>(&fd, Some(size))
                .context("computing fs-verity digest")?;
            let mut raw = [0u8; 32];
            hex::decode_to_slice(id.to_hex(), &mut raw)
                .expect("Sha256HashValue::to_hex always yields 32 bytes");
            (id, raw)
        };

        self.indexed_count.fetch_add(1, Ordering::Relaxed);
        let already_recorded = stat_hit
            && self
                .existing
                .read()
                .expect("direct source index lock poisoned")
                .as_ref()
                .is_some_and(|idx| idx.has_path_for_digest(&digest, &path));
        if !already_recorded {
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

    fn concurrency(&self) -> usize {
        self.concurrency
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

/// Object store that clones file extents via `FICLONE` CoW reflinks when on the
/// same filesystem (falling back to streaming copy) and enables kernel `fs-verity`
/// best-effort before linking read-only (`0444`) objects into `objects/xx/<62-hex>`.
struct ReflinkObjectStore {
    root: Arc<OwnedFd>,
    concurrency: usize,
    verify_existing: bool,
    try_reflink: bool,
    skip_verity: bool,
    verity_unsupported: AtomicBool,
    objects_added: AtomicUsize,
    objects_reused: AtomicUsize,
    reflinked: AtomicUsize,
    verity_enabled: AtomicUsize,
    verity_already_enabled: AtomicUsize,
}

impl ReflinkObjectStore {
    fn open(
        objects_fd: OwnedFd,
        concurrency: usize,
        verify_existing: bool,
        try_reflink: bool,
        skip_verity: bool,
    ) -> Self {
        Self {
            root: Arc::new(objects_fd),
            concurrency: concurrency.max(1),
            verify_existing,
            try_reflink,
            skip_verity,
            verity_unsupported: AtomicBool::new(skip_verity),
            objects_added: AtomicUsize::new(0),
            objects_reused: AtomicUsize::new(0),
            reflinked: AtomicUsize::new(0),
            verity_enabled: AtomicUsize::new(0),
            verity_already_enabled: AtomicUsize::new(0),
        }
    }

    fn seal_new_object_verity(&self, ro_fd: &OwnedFd, expected: &Sha256HashValue) -> Result<()> {
        if self.verity_unsupported.load(Ordering::Relaxed) {
            return Ok(());
        }
        match enable_verity_with_retry::<Sha256HashValue>(ro_fd) {
            Ok(()) => {
                let measured = measure_verity::<Sha256HashValue>(ro_fd)
                    .context("measuring fs-verity after enable on new CAS object")?;
                ensure!(
                    &measured == expected,
                    "kernel fs-verity mismatch on new CAS object: expected {}, got {}",
                    expected.to_hex(),
                    measured.to_hex()
                );
                self.verity_enabled.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(EnableVerityError::AlreadyEnabled) => {
                let measured = measure_verity::<Sha256HashValue>(ro_fd)
                    .context("measuring already-enabled fs-verity on new CAS object")?;
                ensure!(
                    &measured == expected,
                    "kernel fs-verity mismatch on new CAS object: expected {}, got {}",
                    expected.to_hex(),
                    measured.to_hex()
                );
                self.verity_already_enabled.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(ref e) if is_verity_unsupported_enable(e) => {
                self.verity_unsupported.store(true, Ordering::Relaxed);
                Ok(())
            }
            Err(EnableVerityError::Io(ref io_e))
                if matches!(
                    io_e.kind(),
                    std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
                ) =>
            {
                Ok(())
            }
            Err(e) => Err(anyhow::Error::new(e)).context("enabling fs-verity on new CAS object"),
        }
    }

    fn clone_or_copy_into(&self, tmpfile_fd: &OwnedFd, fd: OwnedFd, size: u64) -> Result<()> {
        if self.try_reflink && ioctl_ficlone(tmpfile_fd, &fd).is_ok() {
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

    fn verify_existing_if_present(
        &self,
        obj_path: &str,
        expected: &Sha256HashValue,
        size: u64,
    ) -> Result<bool> {
        if !self.verify_existing && self.verity_unsupported.load(Ordering::Relaxed) {
            match statat(self.root.as_fd(), obj_path, AtFlags::SYMLINK_NOFOLLOW) {
                Err(Errno::NOENT) => return Ok(false),
                Err(e) => {
                    return Err(e).with_context(|| format!("statting existing object {obj_path:?}"));
                }
                Ok(st) => {
                    ensure!(
                        FileType::from_raw_mode(st.st_mode) == FileType::RegularFile,
                        "existing CAS entry {obj_path:?} is not a regular file"
                    );
                    let actual_size = u64::try_from(st.st_size)
                        .with_context(|| format!("negative size on existing CAS object {obj_path:?}"))?;
                    ensure!(
                        actual_size == size,
                        "existing CAS object {obj_path:?} size mismatch: expected {size}, got {actual_size}"
                    );
                    let mode = (st.st_mode as u32) & 0o7777;
                    if matches!(mode, 0o444 | 0o555) {
                        return Ok(true);
                    }
                }
            }
        }

        let fd = match openat(
            self.root.as_fd(),
            obj_path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(false),
            Err(Errno::LOOP) => {
                bail!("existing CAS entry {obj_path:?} is not a regular file (symlink)")
            }
            Err(e) => return Err(e).with_context(|| format!("opening existing object {obj_path:?}")),
        };
        let st = fstat(&fd).with_context(|| format!("statting existing object {obj_path:?}"))?;
        ensure!(
            FileType::from_raw_mode(st.st_mode) == FileType::RegularFile,
            "existing CAS entry {obj_path:?} is not a regular file"
        );
        let actual_size = u64::try_from(st.st_size)
            .with_context(|| format!("negative size on existing CAS object {obj_path:?}"))?;
        ensure!(
            actual_size == size,
            "existing CAS object {obj_path:?} size mismatch: expected {size}, got {actual_size}"
        );
        let mut verity_missing = false;
        if !self.verity_unsupported.load(Ordering::Relaxed) {
            match measure_verity::<Sha256HashValue>(&fd) {
                Ok(actual_id) => {
                    ensure!(
                        &actual_id == expected,
                        "existing CAS object {obj_path:?} digest mismatch: expected {}, got {}",
                        expected.to_hex(),
                        actual_id.to_hex()
                    );
                    self.verity_already_enabled.fetch_add(1, Ordering::Relaxed);
                    return Ok(true);
                }
                Err(MeasureVerityError::VerityMissing) => {
                    verity_missing = true;
                }
                Err(ref e) if is_verity_unsupported_measure(e) => {
                    self.verity_unsupported.store(true, Ordering::Relaxed);
                }
                Err(e) => {
                    return Err(anyhow::Error::new(e)).with_context(|| {
                        format!("measuring fs-verity on existing CAS object {obj_path:?}")
                    });
                }
            }
        }
        if verity_missing && !self.verity_unsupported.load(Ordering::Relaxed) {
            let actual_id = compute_verity_from_fd::<Sha256HashValue>(&fd, Some(size))
                .with_context(|| format!("hashing existing CAS object {obj_path:?}"))?;
            ensure!(
                &actual_id == expected,
                "existing CAS object {obj_path:?} digest mismatch: expected {}, got {}",
                expected.to_hex(),
                actual_id.to_hex()
            );
            match enable_verity_with_temp_write::<Sha256HashValue>(&fd, Some(0o444)) {
                Ok(()) => {
                    let measured = measure_verity::<Sha256HashValue>(&fd).with_context(|| {
                        format!("measuring fs-verity after enable on {obj_path:?}")
                    })?;
                    ensure!(
                        &measured == expected,
                        "existing CAS object {obj_path:?} digest mismatch: expected {}, got {}",
                        expected.to_hex(),
                        measured.to_hex()
                    );
                    self.verity_enabled.fetch_add(1, Ordering::Relaxed);
                }
                Err(EnableVerityError::AlreadyEnabled) => {
                    let measured = measure_verity::<Sha256HashValue>(&fd).with_context(|| {
                        format!("measuring existing fs-verity on {obj_path:?}")
                    })?;
                    ensure!(
                        &measured == expected,
                        "existing CAS object {obj_path:?} digest mismatch: expected {}, got {}",
                        expected.to_hex(),
                        measured.to_hex()
                    );
                    self.verity_already_enabled.fetch_add(1, Ordering::Relaxed);
                }
                Err(ref e) if is_verity_unsupported_enable(e) => {
                    self.verity_unsupported.store(true, Ordering::Relaxed);
                }
                Err(EnableVerityError::Io(ref io_e))
                    if matches!(
                        io_e.kind(),
                        std::io::ErrorKind::PermissionDenied
                            | std::io::ErrorKind::ReadOnlyFilesystem
                    ) => {}
                Err(e) => {
                    return Err(anyhow::Error::new(e)).with_context(|| {
                        format!("enabling fs-verity on existing CAS object {obj_path:?}")
                    });
                }
            }
            return Ok(true);
        }
        let mode = (st.st_mode as u32) & 0o7777;
        if !self.verify_existing && matches!(mode, 0o444 | 0o555) {
            return Ok(true);
        }
        let actual_id = compute_verity_from_fd::<Sha256HashValue>(&fd, Some(size))
            .with_context(|| format!("hashing existing CAS object {obj_path:?}"))?;
        ensure!(
            &actual_id == expected,
            "existing CAS object {obj_path:?} digest mismatch: expected {}, got {}",
            expected.to_hex(),
            actual_id.to_hex()
        );
        Ok(true)
    }
}

impl ObjectStore<Sha256HashValue> for ReflinkObjectStore {
    fn ensure_object_from_fd(&self, fd: OwnedFd, size: u64) -> Result<Sha256HashValue> {
        let id = if self.skip_verity {
            compute_verity_from_fd::<Sha256HashValue>(&fd, Some(size))
                .context("computing fs-verity digest")?
        } else {
            match measure_verity_opt::<Sha256HashValue>(&fd)? {
                Some(id) => id,
                None => compute_verity_from_fd::<Sha256HashValue>(&fd, Some(size))
                    .context("computing fs-verity digest")?,
            }
        };

        let obj_path = id.to_object_pathname();
        if self.verify_existing_if_present(&obj_path, &id, size)? {
            self.objects_reused.fetch_add(1, Ordering::Relaxed);
            return Ok(id);
        }

        let ro_fd = match openat(
            self.root.as_fd(),
            ".",
            OFlags::RDWR | OFlags::TMPFILE | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        ) {
            Ok(tmpfile_fd) => {
                self.clone_or_copy_into(&tmpfile_fd, fd, size)?;
                if !self.skip_verity {
                    File::from(
                        tmpfile_fd
                            .try_clone()
                            .context("cloning tmpfile fd for sync")?,
                    )
                    .sync_all()
                    .context("syncing object tmpfile before link")?;
                }
                let proc_path = format!("/proc/self/fd/{}", tmpfile_fd.as_raw_fd());
                let ro = open(&proc_path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty())
                    .context("reopening reflink tmpfile read-only")?;
                drop(tmpfile_fd);
                self.seal_new_object_verity(&ro, &id)?;
                fchmod(&ro, Mode::from_raw_mode(0o444))
                    .context("chmod 0444 on object tmpfile")?;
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
                    Mode::from_raw_mode(0o600),
                )
                .with_context(|| format!("creating temporary object file {}", tmp_name))?;

                let prep = self.clone_or_copy_into(&tmpfile_fd, fd, size).and_then(|()| {
                    if !self.skip_verity {
                        File::from(
                            tmpfile_fd
                                .try_clone()
                                .context("cloning tmpfile fd for sync")?,
                        )
                        .sync_all()
                        .context("syncing object tmpfile before link")?;
                    }
                    Ok(())
                });
                let ro = openat(
                    self.root.as_fd(),
                    &tmp_name,
                    OFlags::RDONLY | OFlags::CLOEXEC,
                    Mode::empty(),
                );
                let _ = unlinkat(self.root.as_fd(), &tmp_name, AtFlags::empty());
                drop(tmpfile_fd);
                prep?;
                let ro = ro.context("reopening temporary object read-only")?;
                self.seal_new_object_verity(&ro, &id)?;
                fchmod(&ro, Mode::from_raw_mode(0o444))
                    .context("chmod 0444 on object tmpfile")?;
                ro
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
                ensure!(
                    self.verify_existing_if_present(&obj_path, &id, size)?,
                    "existing CAS object {obj_path:?} vanished during concurrent link"
                );
                self.objects_reused.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("linking object into digest store: {obj_path:?}"));
            }
        }

        Ok(id)
    }

    fn concurrency(&self) -> usize {
        self.concurrency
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
    _flat_store: &Arc<FlatDigestStore>,
    threads: usize,
    verify_existing: bool,
    skip_verity: bool,
) -> Result<(Arc<dyn ObjectStore<Sha256HashValue>>, Option<Arc<ReflinkObjectStore>>)> {
    // Use `ReflinkObjectStore` for both same-FS reflinks and cross-FS copies so
    // `nix-cfs build` / `import` seals CAS objects with kernel `fs-verity`
    // while keeping `crates/composefs` free of kernel ioctls.
    let same_fs = fstat(src_fd)?.st_dev == fstat(objects_fd)?.st_dev;
    let reflink_store = Arc::new(ReflinkObjectStore::open(
        objects_fd.try_clone().context("cloning objects fd")?,
        threads,
        verify_existing,
        same_fs,
        skip_verity,
    ));
    Ok((
        Arc::clone(&reflink_store) as Arc<dyn ObjectStore<Sha256HashValue>>,
        Some(reflink_store),
    ))
}

/// Build a composefs EROFS container rootfs image from a Nix store closure.
pub fn build(completion: &[StorePath], opts: &BuildOptions) -> Result<BuildReport> {
    let profile_target = (completion.len() == 1).then(|| &completion[0]);
    build_closure(completion, profile_target, opts)
}

/// Build a composefs EROFS container rootfs image from a Nix store closure,
/// exposing `profile_target` (when provided) via `/nix/var/nix/profiles/default`,
/// `/opt/<stem>`, `/bin/*`, and `/etc/*`.
pub fn build_closure(
    completion: &[StorePath],
    profile_target: Option<&StorePath>,
    opts: &BuildOptions,
) -> Result<BuildReport> {
    let started = Instant::now();
    let (cas_fd, cas) =
        prepare_cas(&opts.cas, &opts.image, opts.threads, opts.verify_existing)?;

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
        let (tree, symlinks) = scan_completion(completion, &opts.store, &store_fd, &obj_store)?;
        (tree, symlinks, InPlaceStats::default(), None, Some(ds))
    } else {
        let (obj_store, reflink_store) = select_copy_object_store(
            &store_fd,
            &objects_fd,
            &cas,
            opts.threads,
            opts.verify_existing,
            opts.skip_verity,
        )?;
        let (tree, symlinks) = scan_completion(completion, &opts.store, &store_fd, &obj_store)?;
        (tree, symlinks, InPlaceStats::default(), reflink_store, None)
    };

    let mut reflinked = 0usize;
    if let Some(rs) = reflink_store {
        in_place_stats.objects_added = rs.objects_added.load(Ordering::Relaxed);
        in_place_stats.objects_reused = rs.objects_reused.load(Ordering::Relaxed);
        in_place_stats.verity_enabled = rs.verity_enabled.load(Ordering::Relaxed);
        in_place_stats.verity_already_enabled = rs.verity_already_enabled.load(Ordering::Relaxed);
        reflinked = rs.reflinked.load(Ordering::Relaxed);
    }
    let (direct_indexed, direct_cache_hits) = match &direct_store {
        Some(ds) => ds.flush_to_cas(&opts.cas)?,
        None => (0, 0),
    };

    let tree = wrap_nix_container_rootfs(tree, &opts.image, profile_target);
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
        opts.native_redirects,
        opts.skip_verity,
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
    let (cas_fd, cas) =
        prepare_cas(&opts.cas, &opts.image, opts.threads, opts.verify_existing)?;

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
        let tree = read_filesystem_with_opts(
            source_fd,
            PathBuf::from("."),
            ReadFilesystemOpts {
                store: Some(obj_store),
                concurrency: None,
                hardlinks: HardlinkBehavior::Tracked,
                ..Default::default()
            },
        )
        .with_context(|| format!("scanning source directory {:?}", source))?;
        (tree, InPlaceStats::default(), None, Some(ds))
    } else {
        let (obj_store, reflink_store) = select_copy_object_store(
            &source_fd,
            &objects_fd,
            &cas,
            opts.threads,
            opts.verify_existing,
            opts.skip_verity,
        )?;
        let tree = read_filesystem_with_opts(
            source_fd,
            PathBuf::from("."),
            ReadFilesystemOpts {
                store: Some(obj_store),
                concurrency: None,
                hardlinks: HardlinkBehavior::Tracked,
                ..Default::default()
            },
        )
        .with_context(|| format!("scanning source directory {:?}", source))?;
        (tree, InPlaceStats::default(), reflink_store, None)
    };

    let mut reflinked = 0usize;
    if let Some(rs) = reflink_store {
        in_place_stats.objects_added = rs.objects_added.load(Ordering::Relaxed);
        in_place_stats.objects_reused = rs.objects_reused.load(Ordering::Relaxed);
        in_place_stats.verity_enabled = rs.verity_enabled.load(Ordering::Relaxed);
        in_place_stats.verity_already_enabled = rs.verity_already_enabled.load(Ordering::Relaxed);
        reflinked = rs.reflinked.load(Ordering::Relaxed);
    }
    let (direct_indexed, direct_cache_hits) = match &direct_store {
        Some(ds) => ds.flush_to_cas(&opts.cas)?,
        None => (0, 0),
    };

    let mut tree = tree;
    if opts.normalize {
        normalize_tree(&mut tree, resolve_normalized_mtime(opts.mtime));
    }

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
        opts.native_redirects,
        opts.skip_verity,
        &opts.cas,
        &cas_fd,
        &cas,
        &opts.image,
    )?;
    report.elapsed_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
    Ok(report)
}

/// Resolve the deterministic mtime for normalized images (`explicit` -> `$SOURCE_DATE_EPOCH` -> `0`).
pub fn resolve_normalized_mtime(explicit: Option<i64>) -> i64 {
    if let Some(ts) = explicit {
        return ts;
    }
    std::env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|v| v.trim().parse::<i64>().ok())
        .unwrap_or(0)
}

/// Normalize all inode ownership, modes, timestamps, and xattrs across a composefs tree.
pub fn normalize_tree(tree: &mut FileSystem<Sha256HashValue>, mtime: i64) {
    fn norm_dir(dir: &mut Directory<RegularFile<Sha256HashValue>>, mtime: i64) {
        dir.stat = Stat {
            st_mode: 0o755,
            st_uid: 0,
            st_gid: 0,
            st_mtim_sec: mtime,
            st_mtim_nsec: 0,
            xattrs: Default::default(),
        };
        let names: Vec<OsString> = dir.entries().map(|(n, _)| n.to_os_string()).collect();
        for name in names {
            if let Ok(sub) = dir.get_directory_mut(&name) {
                norm_dir(sub, mtime);
            }
        }
    }

    norm_dir(&mut tree.root, mtime);
    for leaf in &mut tree.leaves {
        let mode = match &leaf.content {
            LeafContent::Symlink(_) => 0o777,
            LeafContent::Regular(_) => {
                if (leaf.stat.st_mode & 0o111) != 0 {
                    0o755
                } else {
                    0o644
                }
            }
            _ => leaf.stat.st_mode & 0o7777,
        };
        leaf.stat = Stat {
            st_mode: mode,
            st_uid: 0,
            st_gid: 0,
            st_mtim_sec: mtime,
            st_mtim_nsec: 0,
            xattrs: Default::default(),
        };
    }
}

fn clamp_tree_mtime(tree: &mut FileSystem<Sha256HashValue>, mtime: i64) {
    fn clamp_dir(dir: &mut Directory<RegularFile<Sha256HashValue>>, mtime: i64) {
        dir.stat.st_mtim_sec = mtime;
        dir.stat.st_mtim_nsec = 0;
        let names: Vec<OsString> = dir.entries().map(|(n, _)| n.to_os_string()).collect();
        for name in names {
            if let Ok(sub) = dir.get_directory_mut(&name) {
                clamp_dir(sub, mtime);
            }
        }
    }

    clamp_dir(&mut tree.root, mtime);
    for leaf in &mut tree.leaves {
        leaf.stat.st_mtim_sec = mtime;
        leaf.stat.st_mtim_nsec = 0;
    }
}

/// Build a standalone composefs V1 EROFS image from `source` and write it to `output`
/// without creating a CAS repository or ref. Returns the image's fs-verity SHA-256 digest.
pub fn build_standalone_image(
    source: &Path,
    output: &Path,
    opts: &MkImageOptions,
) -> Result<Sha256HashValue> {
    let threads = if opts.threads == 0 {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(1, 64)
    } else {
        opts.threads
    };
    let source_fd = open(
        source,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening source directory {:?}", source))?;

    let store = match &opts.digest_store {
        Some(store_dir) => {
            std::fs::create_dir_all(store_dir)
                .with_context(|| format!("creating digest store {:?}", store_dir))?;
            let flat = FlatDigestStore::open(store_dir, threads)?;
            Some(Arc::new(flat) as Arc<dyn ObjectStore<Sha256HashValue>>)
        }
        None => None,
    };

    let mut tree = read_filesystem_with_opts(
        source_fd,
        PathBuf::from("."),
        ReadFilesystemOpts {
            store,
            concurrency: Some(threads),
            hardlinks: HardlinkBehavior::Tracked,
            ..Default::default()
        },
    )
    .with_context(|| format!("scanning source directory {:?}", source))?;

    let build_time = if opts.normalize {
        let ts = resolve_normalized_mtime(opts.mtime);
        normalize_tree(&mut tree, ts);
        Some((ts.max(0) as u64, 0))
    } else if let Some(ts) = opts.mtime {
        clamp_tree_mtime(&mut tree, ts);
        Some((ts.max(0) as u64, 0))
    } else {
        None
    };

    let validated = ValidatedFileSystem::new(tree).context("validating source tree")?;
    let mut erofs_opts = ErofsOptions::composefs(RedirectMode::Cas);
    erofs_opts.build_time = build_time;
    let image = mkfs_erofs_with_options(&validated, &erofs_opts);
    let digest: Sha256HashValue = compute_verity(&image);

    if let Some(parent) = output.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating output directory {:?}", parent))?;
        let seq = REFLINK_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(
            ".{}.tmp.{}.{}",
            output
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("image"),
            std::process::id(),
            seq
        );
        let tmp_path = parent.join(tmp_name);
        std::fs::write(&tmp_path, &image)
            .with_context(|| format!("writing temporary image {:?}", tmp_path))?;
        if let Err(rename_err) = std::fs::rename(&tmp_path, output) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(rename_err).with_context(|| format!("moving image to {:?}", output));
        }
    } else {
        std::fs::write(output, &image)
            .with_context(|| format!("writing EROFS image {:?}", output))?;
    }

    Ok(digest)
}

fn validate_rel_parts(rel: &Path, allow_empty: bool) -> Result<Vec<String>> {
    use std::path::Component;
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(s) => {
                let text = s
                    .to_str()
                    .with_context(|| format!("non-UTF-8 destination path component in {:?}", rel))?;
                ensure!(!text.is_empty(), "empty path component in {:?}", rel);
                parts.push(text.to_owned());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!("invalid relative destination path {:?} (must be relative without '..')", rel);
            }
        }
    }
    ensure!(
        allow_empty || !parts.is_empty(),
        "destination path {:?} must not be empty",
        rel
    );
    Ok(parts)
}

fn ensure_pack_dir<'a>(
    mut dir: &'a mut Directory<RegularFile<Sha256HashValue>>,
    parts: &[String],
) -> Result<&'a mut Directory<RegularFile<Sha256HashValue>>> {
    for part in parts {
        let key = OsStr::new(part);
        if !dir_has_entry(dir, key) {
            dir.insert(key, Inode::Directory(Box::new(Directory::new(zero_stat(0o755)))));
        } else if dir.get_directory_mut(key).is_err() {
            bail!("destination path collision: {:?} already exists and is not a directory", part);
        }
        dir = dir
            .get_directory_mut(key)
            .map_err(|_| anyhow::anyhow!("destination path {:?} is not a directory", part))?;
    }
    Ok(dir)
}

fn merge_scanned_directory(
    dst: &mut Directory<RegularFile<Sha256HashValue>>,
    mut src: Directory<RegularFile<Sha256HashValue>>,
) -> Result<()> {
    dst.stat = src.stat.clone();
    let names: Vec<OsString> = src.entries().map(|(n, _)| n.to_os_string()).collect();
    for name in names {
        let Some(inode) = src.pop(&name) else {
            continue;
        };
        match inode {
            Inode::Directory(src_sub) => {
                match dst.pop(&name) {
                    Some(Inode::Directory(mut dst_sub)) => {
                        merge_scanned_directory(&mut dst_sub, *src_sub)?;
                        dst.insert(&name, Inode::Directory(dst_sub));
                    }
                    Some(other) => {
                        dst.insert(&name, other);
                        bail!(
                            "directory merge collision at {:?}: existing entry is not a directory",
                            name
                        );
                    }
                    None => {
                        dst.insert(&name, Inode::Directory(src_sub));
                    }
                }
            }
            Inode::Leaf(id, p) => {
                if let Some((_, Inode::Directory(_))) =
                    dst.entries().find(|(n, _)| *n == name.as_os_str())
                {
                    bail!(
                        "directory merge collision at {:?}: cannot overwrite directory with non-directory",
                        name
                    );
                }
                dst.insert(&name, Inode::Leaf(id, p));
            }
        }
    }
    Ok(())
}

fn insert_pack_leaf(
    root: &mut Directory<RegularFile<Sha256HashValue>>,
    leaves: &mut Vec<Leaf<RegularFile<Sha256HashValue>>>,
    parts: &[String],
    leaf: Leaf<RegularFile<Sha256HashValue>>,
) -> Result<()> {
    let (file_name, parent_parts) = parts
        .split_last()
        .context("destination file path cannot be empty")?;
    let parent = ensure_pack_dir(root, parent_parts)?;
    let key = OsStr::new(file_name);
    ensure!(
        !dir_has_entry(parent, key),
        "duplicate destination path {:?} in pack inputs",
        parts.join("/")
    );
    let id = leaves.len();
    leaves.push(leaf);
    parent.insert(key, Inode::leaf(LeafId(id)));
    Ok(())
}

fn pack_regular_file(
    host_path: &Path,
    dest_parts: &[String],
    force_mode: Option<u32>,
    obj_store: &Arc<dyn ObjectStore<Sha256HashValue>>,
    root: &mut Directory<RegularFile<Sha256HashValue>>,
    leaves: &mut Vec<Leaf<RegularFile<Sha256HashValue>>>,
) -> Result<()> {
    let fd = open(host_path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty())
        .with_context(|| format!("opening pack input file {:?}", host_path))?;
    let st = fstat(&fd).with_context(|| format!("statting pack input file {:?}", host_path))?;
    ensure!(
        FileType::from_raw_mode(st.st_mode) == FileType::RegularFile,
        "pack input {:?} is not a regular file",
        host_path
    );
    let size = u64::try_from(st.st_size)
        .with_context(|| format!("negative file size on {:?}", host_path))?;
    let mode = force_mode.unwrap_or_else(|| (st.st_mode as u32) & 0o7777);
    let stat = Stat {
        st_mode: mode,
        st_uid: st.st_uid as u32,
        st_gid: st.st_gid as u32,
        st_mtim_sec: st.st_mtime as i64,
        st_mtim_nsec: st.st_mtime_nsec as u32,
        xattrs: Default::default(),
    };
    let regular = if size <= INLINE_CONTENT_MAX_V0 as u64 {
        let mut bytes = Vec::with_capacity(size as usize);
        File::from(fd)
            .read_to_end(&mut bytes)
            .with_context(|| format!("reading inline pack input {:?}", host_path))?;
        RegularFile::Inline(bytes.into())
    } else {
        let id = obj_store
            .ensure_object_from_fd(fd, size)
            .with_context(|| format!("storing pack object {:?}", host_path))?;
        RegularFile::External(id, size)
    };
    insert_pack_leaf(
        root,
        leaves,
        dest_parts,
        Leaf {
            stat,
            content: LeafContent::Regular(regular),
        },
    )
}

/// Assemble a flat non-Nix application bundle directly from individual binaries,
/// files, directories, and symlinks without creating an intermediate staging directory.
pub fn build_pack(opts: &PackOptions) -> Result<BuildReport> {
    ensure!(
        !opts.bins.is_empty()
            || !opts.files.is_empty()
            || !opts.dirs.is_empty()
            || !opts.symlinks.is_empty(),
        "pack requires at least one --bin, --file, --dir, or --symlink input"
    );
    ensure!(
        !matches!(opts.mode, BuildMode::InPlace | BuildMode::Auto),
        "pack supports Copy (`--copy`) or Direct (`--no-copy`) object modes"
    );

    let started = Instant::now();
    let (cas_fd, cas) =
        prepare_cas(&opts.cas, &opts.image, opts.threads, opts.verify_existing)?;
    let objects_fd = openat(
        &cas_fd,
        "objects",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening {:?}/objects", opts.cas))?;

    let use_direct = matches!(opts.mode, BuildMode::Direct);
    let (obj_store, reflink_store, direct_store): (
        Arc<dyn ObjectStore<Sha256HashValue>>,
        Option<Arc<ReflinkObjectStore>>,
        Option<Arc<DirectIndexStore>>,
    ) = if use_direct {
        let ds = Arc::new(DirectIndexStore::new(&opts.cas, opts.threads));
        (
            Arc::clone(&ds) as Arc<dyn ObjectStore<Sha256HashValue>>,
            None,
            Some(ds),
        )
    } else {
        let rs = Arc::new(ReflinkObjectStore::open(
            objects_fd,
            opts.threads,
            opts.verify_existing,
            true,
            opts.skip_verity,
        ));
        (
            Arc::clone(&rs) as Arc<dyn ObjectStore<Sha256HashValue>>,
            Some(rs),
            None,
        )
    };

    let mut root = Directory::new(zero_stat(0o755));
    let mut leaves = Vec::new();

    for (host_dir, dest_rel) in &opts.dirs {
        let dest_parts = validate_rel_parts(dest_rel, true)?;
        let dir_fd = open(
            host_dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| format!("opening pack input directory {:?}", host_dir))?;
        let mut scanned = read_filesystem_with_opts(
            dir_fd,
            PathBuf::from("."),
            ReadFilesystemOpts {
                store: Some(Arc::clone(&obj_store)),
                concurrency: None,
                hardlinks: HardlinkBehavior::Tracked,
                ..Default::default()
            },
        )
        .with_context(|| format!("scanning pack input directory {:?}", host_dir))?;
        let base = leaves.len();
        let mut scanned_inode = Inode::Directory(Box::new(scanned.root));
        remap_leaf_ids(&mut scanned_inode, base);
        let Inode::Directory(remapped_root) = scanned_inode else {
            unreachable!();
        };
        scanned.root = *remapped_root;
        leaves.extend(scanned.leaves);
        if dest_parts.is_empty() {
            merge_scanned_directory(&mut root, scanned.root)?;
        } else {
            let target_dir = ensure_pack_dir(&mut root, &dest_parts)?;
            merge_scanned_directory(target_dir, scanned.root)?;
        }
    }

    for (host_src, bin_name) in &opts.bins {
        ensure!(
            !bin_name.is_empty() && !bin_name.contains('/') && bin_name != "." && bin_name != "..",
            "invalid binary name {:?} in --bin",
            bin_name
        );
        let parts = vec!["bin".to_owned(), bin_name.clone()];
        pack_regular_file(
            host_src,
            &parts,
            Some(0o755),
            &obj_store,
            &mut root,
            &mut leaves,
        )?;
    }

    for (host_src, dest_rel) in &opts.files {
        let parts = validate_rel_parts(dest_rel, false)?;
        pack_regular_file(
            host_src,
            &parts,
            None,
            &obj_store,
            &mut root,
            &mut leaves,
        )?;
    }

    for (dest_rel, target) in &opts.symlinks {
        ensure!(!target.is_empty(), "empty symlink target for {:?}", dest_rel);
        let parts = validate_rel_parts(dest_rel, false)?;
        insert_pack_leaf(
            &mut root,
            &mut leaves,
            &parts,
            Leaf {
                stat: zero_stat(0o777),
                content: LeafContent::Symlink(OsString::from(target).into()),
            },
        )?;
    }

    if let Some(opt_name) = &opts.opt_name {
        validate_opt_entry_name(opt_name)?;
        let opt_dir = ensure_pack_dir(&mut root, &["opt".to_owned()])?;
        ensure!(
            !dir_has_entry(opt_dir, OsStr::new(opt_name)),
            "destination opt/{} already exists in pack inputs",
            opt_name
        );
        add_symlink_if_absent(opt_dir, &mut leaves, OsStr::new(opt_name), "..");
    }

    let mut tree = FileSystem { root, leaves };
    if opts.normalize {
        normalize_tree(&mut tree, resolve_normalized_mtime(opts.mtime));
    }

    let mut in_place_stats = InPlaceStats::default();
    let mut reflinked = 0usize;
    if let Some(rs) = reflink_store {
        in_place_stats.objects_added = rs.objects_added.load(Ordering::Relaxed);
        in_place_stats.objects_reused = rs.objects_reused.load(Ordering::Relaxed);
        in_place_stats.verity_enabled = rs.verity_enabled.load(Ordering::Relaxed);
        in_place_stats.verity_already_enabled = rs.verity_already_enabled.load(Ordering::Relaxed);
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
        false,
        reflinked,
        direct_indexed,
        direct_cache_hits,
        opts.native_redirects,
        opts.skip_verity,
        &opts.cas,
        &cas_fd,
        &cas,
        &opts.image,
    )?;
    report.elapsed_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
    Ok(report)
}

fn prepare_cas(
    cas_path: &Path,
    image_name: &str,
    threads: usize,
    verify_existing: bool,
) -> Result<(OwnedFd, Arc<FlatDigestStore>)> {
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

    // Builders compute fs-verity digests in userspace. Receivers validate
    // digests and enable kernel fs-verity on import/checkout.
    let cas = Arc::new(
        FlatDigestStore::open(&objects_dir, threads.max(1))
            .with_context(|| format!("opening digest store {:?}", objects_dir))?
            .with_verify_existing(verify_existing),
    );

    Ok((cas_fd, cas))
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
    native_redirects: bool,
    skip_verity: bool,
    cas_path: &Path,
    cas_fd: &OwnedFd,
    cas: &FlatDigestStore,
    image_name: &str,
) -> Result<BuildReport> {
    let validated = ValidatedFileSystem::new(tree).context("validating merged tree")?;
    let redirect = if native_redirects {
        RedirectMode::Native
    } else {
        RedirectMode::Cas
    };
    let image = mkfs_erofs_with_redirect(&validated, redirect);
    if native_redirects {
        write_image_direct(cas_path, cas_fd, image_name, &image, skip_verity)
            .context("recording native image in composefs repository")?;
    } else {
        write_image_to_cas(cas_path, cas_fd, cas, image_name, &image, skip_verity)
            .context("recording image in composefs repository")?;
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

fn enable_erofs_verity_best_effort(
    ro_fd: &OwnedFd,
    expected: &Sha256HashValue,
) -> Result<()> {
    match enable_verity_with_temp_write::<Sha256HashValue>(ro_fd, Some(0o444)) {
        Ok(()) | Err(EnableVerityError::AlreadyEnabled) => {
            let measured = measure_verity::<Sha256HashValue>(ro_fd)
                .context("measuring fs-verity on built EROFS image")?;
            ensure!(
                measured == *expected,
                "kernel fs-verity mismatch on EROFS image: expected {}, got {}",
                expected.to_hex(),
                measured.to_hex()
            );
            Ok(())
        }
        Err(ref e) if is_verity_unsupported_enable(e) => Ok(()),
        Err(EnableVerityError::Io(ref io_e))
            if matches!(
                io_e.kind(),
                std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
            ) =>
        {
            Ok(())
        }
        Err(e) => Err(anyhow::Error::new(e)).context("enabling fs-verity on EROFS image"),
    }
}

fn write_image_direct(
    cas_path: &Path,
    cas_fd: &OwnedFd,
    ref_name: &str,
    image: &[u8],
    skip_verity: bool,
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
    if !skip_verity {
        file.sync_all()
            .context("syncing native EROFS image tempfile")?;
    }
    let ro_fd = openat(
        &images_fd,
        &tmp_name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .context("re-opening native EROFS image tempfile read-only")?;
    drop(file);
    if !skip_verity {
        enable_erofs_verity_best_effort(&ro_fd, &image_id)?;
    }
    fchmod(&ro_fd, Mode::from_raw_mode(0o444))
        .context("chmod 0444 on native EROFS image tempfile")?;
    drop(ro_fd);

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
    skip_verity: bool,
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
        Mode::from_raw_mode(0o600),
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
                Mode::from_raw_mode(0o600),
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
    if !skip_verity {
        let obj_rel = image_id.to_object_pathname();
        if let Ok(img_ro_fd) = openat(
            &objects_fd,
            &obj_rel,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            enable_erofs_verity_best_effort(&img_ro_fd, &image_id)?;
        }
    }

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

/// Scan every completion entry and merge the trees under a single root.
fn scan_completion(
    completion: &[StorePath],
    store: &Path,
    store_fd: &OwnedFd,
    cas: &Arc<dyn ObjectStore<Sha256HashValue>>,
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

        let fs: FileSystem<Sha256HashValue> = read_filesystem_with_opts(
            store_fd.try_clone().context("cloning store fd")?,
            PathBuf::from(entry.clone()),
            ReadFilesystemOpts {
                store: Some(Arc::clone(cas)),
                concurrency: None,
                hardlinks: HardlinkBehavior::Tracked,
                ..Default::default()
            },
        )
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

fn zero_stat(mode: u32) -> Stat {
    Stat {
        st_mode: mode,
        st_uid: 0,
        st_gid: 0,
        st_mtim_sec: 0,
        st_mtim_nsec: 0,
        xattrs: Default::default(),
    }
}

fn dir_has_entry(dir: &Directory<RegularFile<Sha256HashValue>>, name: &OsStr) -> bool {
    dir.entries().any(|(n, _)| n == name)
}

fn dir_get<'a>(
    dir: &'a Directory<RegularFile<Sha256HashValue>>,
    name: &OsStr,
) -> Option<&'a Inode<RegularFile<Sha256HashValue>>> {
    dir.entries().find(|(n, _)| *n == name).map(|(_, i)| i)
}

fn add_symlink_if_absent(
    dir: &mut Directory<RegularFile<Sha256HashValue>>,
    leaves: &mut Vec<Leaf<RegularFile<Sha256HashValue>>>,
    name: &OsStr,
    target: &str,
) {
    if dir_has_entry(dir, name) {
        return;
    }
    let id = leaves.len();
    leaves.push(Leaf {
        stat: zero_stat(0o777),
        content: LeafContent::Symlink(OsString::from(target).into()),
    });
    dir.insert(name, Inode::leaf(LeafId(id)));
}

fn add_inline_if_absent(
    dir: &mut Directory<RegularFile<Sha256HashValue>>,
    leaves: &mut Vec<Leaf<RegularFile<Sha256HashValue>>>,
    name: &OsStr,
    data: &[u8],
    mode: u32,
) {
    if dir_has_entry(dir, name) {
        return;
    }
    let id = leaves.len();
    leaves.push(Leaf {
        stat: zero_stat(mode),
        content: LeafContent::Regular(RegularFile::Inline(data.into())),
    });
    dir.insert(name, Inode::leaf(LeafId(id)));
}

fn ensure_dir_chain<'a>(
    mut dir: &'a mut Directory<RegularFile<Sha256HashValue>>,
    parts: &[&str],
    leaf_mode: u32,
) -> Option<&'a mut Directory<RegularFile<Sha256HashValue>>> {
    for (idx, part) in parts.iter().enumerate() {
        let mode = if idx + 1 == parts.len() {
            leaf_mode
        } else {
            0o755
        };
        let key = OsStr::new(part);
        if !dir_has_entry(dir, key) {
            dir.insert(key, Inode::Directory(Box::new(Directory::new(zero_stat(mode)))));
        }
        dir = dir.get_directory_mut(key).ok()?;
    }
    Some(dir)
}

fn entry_has_rel(
    store_dir: &Directory<RegularFile<Sha256HashValue>>,
    entry: &str,
    rel: &[&str],
) -> bool {
    let Some(Inode::Directory(cur_box)) = dir_get(store_dir, OsStr::new(entry)) else {
        return false;
    };
    let mut cur: &Directory<RegularFile<Sha256HashValue>> = cur_box;
    for (idx, part) in rel.iter().enumerate() {
        let Some(inode) = dir_get(cur, OsStr::new(part)) else {
            return false;
        };
        if idx + 1 == rel.len() {
            return true;
        }
        let Inode::Directory(sub) = inode else {
            return false;
        };
        cur = sub;
    }
    false
}

fn pick_store_shim(
    store_dir: &Directory<RegularFile<Sha256HashValue>>,
    top_entry: Option<&str>,
    rel: &[&str],
    preferred_prefixes: &[&str],
) -> Option<String> {
    if let Some(top) = top_entry {
        if entry_has_rel(store_dir, top, rel) {
            return Some(top.to_owned());
        }
    }
    let mut first_any: Option<String> = None;
    let mut best: Option<(usize, String)> = None;
    for (name_os, _) in store_dir.entries() {
        let Some(entry) = name_os.to_str() else {
            continue;
        };
        if !entry_has_rel(store_dir, entry, rel) {
            continue;
        }
        if first_any.is_none() {
            first_any = Some(entry.to_owned());
        }
        let pkg = entry.get(33..).unwrap_or(entry);
        if let Some(rank) = preferred_prefixes
            .iter()
            .position(|prefix| pkg.starts_with(prefix) || pkg.contains(prefix))
        {
            if best.as_ref().is_none_or(|(best_rank, _)| rank < *best_rank) {
                best = Some((rank, entry.to_owned()));
            }
        }
    }
    best.map(|(_, e)| e).or(first_any)
}

fn derive_opt_stem(image_name: &str) -> Option<&str> {
    let leaf = Path::new(image_name).file_name()?.to_str()?;
    let without_ext = leaf
        .strip_suffix(".cfs")
        .or_else(|| leaf.strip_suffix(".erofs"))
        .unwrap_or(leaf);
    let stem = match without_ext.rsplit_once('-') {
        Some((base, ver)) if !base.is_empty() && !ver.is_empty() && ver.bytes().all(|b| b.is_ascii_digit()) => {
            base
        }
        _ => without_ext,
    };
    if stem.is_empty()
        || stem == "."
        || stem == ".."
        || !stem
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return None;
    }
    Some(stem)
}

/// Wrap scanned `/nix/store` entries in the single default container-rootfs
/// layout matching Nix `dockerTools.buildLayeredImage` + InitOS extensions.
fn wrap_nix_container_rootfs(
    store_tree: FileSystem<Sha256HashValue>,
    image_name: &str,
    profile_target: Option<&StorePath>,
) -> FileSystem<Sha256HashValue> {
    let mut leaves = store_tree.leaves;
    let mut store_dir = store_tree.root;
    store_dir.stat = zero_stat(0o755);

    let top_entry = profile_target.map(StorePath::entry);
    let sh_entry = pick_store_shim(
        &store_dir,
        top_entry.as_deref(),
        &["bin", "sh"],
        &["bash", "busybox"],
    );
    let env_entry = pick_store_shim(
        &store_dir,
        top_entry.as_deref(),
        &["bin", "env"],
        &["coreutils", "busybox"],
    );
    let ca_entry = pick_store_shim(
        &store_dir,
        top_entry.as_deref(),
        &["etc", "ssl", "certs", "ca-bundle.crt"],
        &["cacert"],
    );

    let mut top_bin_links: Vec<OsString> = Vec::new();
    let mut top_etc_links: Vec<OsString> = Vec::new();
    if let Some(ref top) = top_entry {
        if let Some(Inode::Directory(top_dir)) = dir_get(&store_dir, OsStr::new(top.as_str())) {
            if let Some(Inode::Directory(bin_dir)) = dir_get(top_dir, OsStr::new("bin")) {
                top_bin_links = bin_dir.entries().map(|(n, _)| n.to_os_string()).collect();
            }
            if let Some(Inode::Directory(etc_dir)) = dir_get(top_dir, OsStr::new("etc")) {
                top_etc_links = etc_dir.entries().map(|(n, _)| n.to_os_string()).collect();
            }
        }
    }

    let mut root = Directory::new(zero_stat(0o755));
    for (dir_parts, mode) in [
        (&["nix"][..], 0o755),
        (&["opt"][..], 0o755),
        (&["bin"][..], 0o755),
        (&["usr", "bin"][..], 0o755),
        (&["etc"][..], 0o755),
        (&["home"][..], 0o755),
        (&["tmp"][..], 0o1777),
        (&["var", "tmp"][..], 0o1777),
        (&["run"][..], 0o755),
        (&["dev"][..], 0o755),
        (&["proc"][..], 0o555),
        (&["sys"][..], 0o555),
        (&["mnt"][..], 0o755),
    ] {
        let _ = ensure_dir_chain(&mut root, dir_parts, mode);
    }
    if let Some(stem) = derive_opt_stem(image_name) {
        let _ = ensure_dir_chain(&mut root, &["home", stem], 0o755);
    }

    if let Some(nix_dir) = ensure_dir_chain(&mut root, &["nix"], 0o755) {
        nix_dir.insert(OsStr::new("store"), Inode::Directory(Box::new(store_dir)));
    }

    if let Some(ref top) = top_entry {
        let target = format!("/nix/store/{top}");
        if let Some(profiles) = ensure_dir_chain(&mut root, &["nix", "var", "nix", "profiles"], 0o755)
        {
            add_symlink_if_absent(profiles, &mut leaves, OsStr::new("default"), &target);
        }
        if let Some(stem) = derive_opt_stem(image_name) {
            if let Some(opt_dir) = ensure_dir_chain(&mut root, &["opt"], 0o755) {
                add_symlink_if_absent(opt_dir, &mut leaves, OsStr::new(stem), &target);
            }
        }
        if let Some(bin_dir) = ensure_dir_chain(&mut root, &["bin"], 0o755) {
            for name in top_bin_links {
                if let Some(name_str) = name.to_str() {
                    let link_target = format!("/nix/store/{top}/bin/{name_str}");
                    add_symlink_if_absent(bin_dir, &mut leaves, &name, &link_target);
                }
            }
        }
        if let Some(etc_dir) = ensure_dir_chain(&mut root, &["etc"], 0o755) {
            for name in top_etc_links {
                if let Some(name_str) = name.to_str() {
                    let link_target = format!("/nix/store/{top}/etc/{name_str}");
                    add_symlink_if_absent(etc_dir, &mut leaves, &name, &link_target);
                }
            }
        }
    }

    if let Some(entry) = sh_entry {
        if let Some(bin_dir) = ensure_dir_chain(&mut root, &["bin"], 0o755) {
            add_symlink_if_absent(
                bin_dir,
                &mut leaves,
                OsStr::new("sh"),
                &format!("/nix/store/{entry}/bin/sh"),
            );
        }
    }
    if let Some(entry) = env_entry {
        if let Some(usr_bin) = ensure_dir_chain(&mut root, &["usr", "bin"], 0o755) {
            add_symlink_if_absent(
                usr_bin,
                &mut leaves,
                OsStr::new("env"),
                &format!("/nix/store/{entry}/bin/env"),
            );
        }
    }
    if let Some(entry) = ca_entry {
        let ca_target = format!("/nix/store/{entry}/etc/ssl/certs/ca-bundle.crt");
        if let Some(ssl_certs) = ensure_dir_chain(&mut root, &["etc", "ssl", "certs"], 0o755) {
            add_symlink_if_absent(ssl_certs, &mut leaves, OsStr::new("ca-bundle.crt"), &ca_target);
            add_symlink_if_absent(
                ssl_certs,
                &mut leaves,
                OsStr::new("ca-certificates.crt"),
                &ca_target,
            );
        }
        if let Some(pki_certs) = ensure_dir_chain(&mut root, &["etc", "pki", "tls", "certs"], 0o755)
        {
            add_symlink_if_absent(pki_certs, &mut leaves, OsStr::new("ca-bundle.crt"), &ca_target);
        }
    }

    if let Some(etc_dir) = ensure_dir_chain(&mut root, &["etc"], 0o755) {
        add_inline_if_absent(
            etc_dir,
            &mut leaves,
            OsStr::new("passwd"),
            b"root:x:0:0::/root:/bin/sh\nnobody:x:65534:65534::/:/bin/sh\n",
            0o644,
        );
        add_inline_if_absent(
            etc_dir,
            &mut leaves,
            OsStr::new("group"),
            b"root:x:0:\nnogroup:x:65534:\n",
            0o644,
        );
        add_inline_if_absent(
            etc_dir,
            &mut leaves,
            OsStr::new("nsswitch.conf"),
            b"hosts: files dns\n",
            0o644,
        );
        add_inline_if_absent(
            etc_dir,
            &mut leaves,
            OsStr::new("hosts"),
            b"127.0.0.1 localhost\n::1 localhost\n",
            0o644,
        );
        add_inline_if_absent(etc_dir, &mut leaves, OsStr::new("resolv.conf"), b"", 0o644);
        add_inline_if_absent(etc_dir, &mut leaves, OsStr::new("machine-id"), b"", 0o644);
    }

    FileSystem { root, leaves }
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
