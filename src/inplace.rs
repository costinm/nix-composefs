//! In-place CAS population and hardlink deduplication on the same filesystem.
//!
//! When `--in-place` is enabled and the source/store shares `st_dev` with
//! `<cas>/objects`, files larger than 64 bytes (`INLINE_CONTENT_MAX_V0`) are
//! verified/enabled with kernel `fs-verity` in-place, write bits are stripped,
//! unique objects are hardlinked directly into `objects/xx/<62-hex>` without
//! copying bytes, and duplicate files with matching mode, ownership, and xattrs
//! are atomically replaced with hardlinks to the canonical CAS object.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{BufRead, BufReader, ErrorKind, Read};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Mutex};

use anyhow::{bail, ensure, Context, Result};
use composefs::fsverity::{
    enable_verity_with_retry, measure_verity, measure_verity_opt, EnableVerityError,
    FsVerityHashValue, FsVerityHasher, Sha256HashValue,
};
use composefs::generic_tree::{Directory, FileSystem, Inode, Leaf, LeafContent, LeafId, Stat};
use composefs::tree::{FileSystem as ComposefsFileSystem, RegularFile};
use composefs::INLINE_CONTENT_MAX_V0;
use rustix::fs::{
    fchmod, fstat, futimens, linkat, mkdirat, open, openat, readlinkat, renameat, statat, unlinkat,
    AtFlags, Dir, FileType, Mode, OFlags, Timespec, Timestamps,
};
use rustix::io::Errno;
use rustix::process::geteuid;

use crate::build::read_xattrs;
use crate::store::StorePath;

const IO_BUF_SIZE: usize = 64 * 1024;
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Statistics collected during an `--in-place` scan and deduplication pass.
#[derive(Debug, Clone, Default)]
pub(crate) struct InPlaceStats {
    pub objects_added: usize,
    pub objects_reused: usize,
    pub in_place_linked: usize,
    pub duplicates_deduped: usize,
    pub bytes_deduped: u64,
    pub verity_enabled: usize,
    pub verity_already_enabled: usize,
    pub mode_mismatch_kept: usize,
}

#[derive(Debug)]
enum PendingFile {
    Inline(Box<[u8]>),
    External { slot: usize, size: u64 },
}

struct DirHandle {
    fd: OwnedFd,
    orig_mode: u32,
    orig_uid: u32,
    orig_times: Timestamps,
    mu: Mutex<()>,
}

struct ExternalJob {
    slot: usize,
    fd: OwnedFd,
    st: rustix::fs::Stat,
    dir: Arc<DirHandle>,
    name: OsString,
    xattrs: BTreeMap<Box<OsStr>, Box<[u8]>>,
}

struct SecondaryHardlink {
    orig_key: (u64, u64),
    dir: Arc<DirHandle>,
    name: OsString,
    orig_mode: u32,
    uid: u32,
    gid: u32,
    xattrs: BTreeMap<Box<OsStr>, Box<[u8]>>,
}

#[derive(Clone)]
struct ProcessedInode {
    digest: Sha256HashValue,
    canonical_ino: u64,
}

enum InPlaceVerity {
    InPlace,
    CopiedTmp(OwnedFd),
}

struct ScanState {
    objects_dev: u64,
    leaves: Vec<Leaf<PendingFile>>,
    local_inodes: HashMap<(u64, u64), (LeafId, Option<usize>)>,
    next_slot: usize,
    secondary_hardlinks: Vec<SecondaryHardlink>,
    tx: SyncSender<ExternalJob>,
    abort: Arc<AtomicBool>,
}

struct WorkerShared {
    objects_fd: OwnedFd,
    objects_dev: u64,
    euid: u32,
    shard_locks: Vec<Mutex<()>>,
    processed_inodes: Mutex<HashMap<(u64, u64), ProcessedInode>>,
    deduped_source_inodes: Mutex<HashSet<(u64, u64)>>,
    results: Mutex<Vec<Option<Sha256HashValue>>>,
    stats: Mutex<InPlaceStats>,
    first_err: Mutex<Option<anyhow::Error>>,
    abort: Arc<AtomicBool>,
}

impl WorkerShared {
    fn record_error(&self, err: anyhow::Error) {
        self.abort.store(true, Ordering::Release);
        let mut guard = self.first_err.lock().unwrap();
        if guard.is_none() {
            *guard = Some(err);
        }
    }

    fn record_slot(&self, slot: usize, digest: Sha256HashValue) {
        let mut guard = self.results.lock().unwrap();
        if guard.len() <= slot {
            guard.resize(slot + 1, None);
        }
        guard[slot] = Some(digest);
    }
}

/// Scan a Nix closure in-place against `<cas>/objects`, enabling fs-verity and
/// hardlinking/deduplicating files larger than 64 bytes without copying unique objects.
pub(crate) fn scan_completion_in_place(
    completion: &[StorePath],
    store: &Path,
    store_fd: &OwnedFd,
    objects_fd: &OwnedFd,
    threads: usize,
) -> Result<(ComposefsFileSystem<Sha256HashValue>, usize, InPlaceStats)> {
    let objects_dev = ensure_same_filesystem(store, store_fd, objects_fd)?;
    let store_st = fstat(store_fd).with_context(|| format!("statting store root {:?}", store))?;
    let store_dir_handle = Arc::new(DirHandle {
        fd: store_fd.try_clone().context("cloning store fd")?,
        orig_mode: (store_st.st_mode as u32) & 0o7777,
        orig_uid: store_st.st_uid as u32,
        orig_times: timestamps_from_stat(&store_st),
        mu: Mutex::new(()),
    });

    let root_stat = Stat {
        st_mode: 0o755,
        st_uid: store_st.st_uid as u32,
        st_gid: store_st.st_gid as u32,
        st_mtim_sec: 0,
        st_mtim_nsec: 0,
        xattrs: Default::default(),
    };
    let mut root = Directory::new(root_stat);
    let mut n_symlink_entries = 0usize;

    let worker_count = threads.max(1);
    let (tx, rx) = mpsc::sync_channel::<ExternalJob>(worker_count * 4);
    let rx = Arc::new(Mutex::new(rx));
    let abort = Arc::new(AtomicBool::new(false));
    let shared = Arc::new(new_worker_shared(objects_fd, objects_dev, &abort)?);

    let (leaves, secondary_hardlinks) = std::thread::scope(|scope| -> Result<_> {
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let rx = Arc::clone(&rx);
            let shared = Arc::clone(&shared);
            handles.push(scope.spawn(move || worker_loop(&rx, &shared)));
        }

        let mut state = ScanState {
            objects_dev,
            leaves: Vec::new(),
            local_inodes: HashMap::new(),
            next_slot: 0,
            secondary_hardlinks: Vec::new(),
            tx,
            abort: Arc::clone(&abort),
        };

        let mut seen_entries = HashSet::new();
        let scan_res: Result<()> = (|| {
            for sp in completion {
                if state.abort.load(Ordering::Acquire) {
                    break;
                }
                let entry = sp.entry();
                if !seen_entries.insert(entry.clone()) {
                    continue;
                }
                let entry_path = sp.path(store);
                let st = std::fs::symlink_metadata(&entry_path)
                    .with_context(|| format!("store entry not found: {entry_path:?}"))?;

                if st.file_type().is_symlink() {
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
                    let id = LeafId(state.leaves.len());
                    state.leaves.push(leaf);
                    root.insert(OsStr::new(entry.as_str()), Inode::leaf(id));
                    n_symlink_entries += 1;
                    continue;
                }

                if st.is_file() {
                    let leaf_id = scan_leaf_in_place(
                        &mut state,
                        &store_dir_handle,
                        OsStr::new(entry.as_str()),
                        FileType::RegularFile,
                        false,
                    )?;
                    root.insert(OsStr::new(entry.as_str()), Inode::leaf(leaf_id));
                    continue;
                }

                if !st.is_dir() {
                    bail!("unsupported store entry type: {entry_path:?}");
                }

                state.local_inodes.clear();
                let dir = scan_directory_in_place(
                    &mut state,
                    store_fd,
                    OsStr::new(entry.as_str()),
                )
                .with_context(|| format!("scanning store entry {entry}"))?;
                root.insert(OsStr::new(entry.as_str()), Inode::Directory(Box::new(dir)));
            }
            Ok(())
        })();

        drop(state.tx);
        for handle in handles {
            let _ = handle.join();
        }
        scan_res?;
        if let Some(err) = shared.first_err.lock().unwrap().take() {
            return Err(err);
        }
        Ok((state.leaves, state.secondary_hardlinks))
    })?;

    apply_secondary_hardlinks(&shared, &secondary_hardlinks)?;
    let fs = resolve_filesystem(root, leaves, &shared)?;
    let stats = shared.stats.lock().unwrap().clone();
    Ok((fs, n_symlink_entries, stats))
}

/// Scan an arbitrary source directory in-place against `<cas>/objects`, enabling
/// fs-verity and hardlinking/deduplicating files larger than 64 bytes without copying.
pub(crate) fn scan_source_dir_in_place(
    source: &Path,
    source_fd: &OwnedFd,
    objects_fd: &OwnedFd,
    threads: usize,
) -> Result<(ComposefsFileSystem<Sha256HashValue>, InPlaceStats)> {
    let objects_dev = ensure_same_filesystem(source, source_fd, objects_fd)?;
    let worker_count = threads.max(1);
    let (tx, rx) = mpsc::sync_channel::<ExternalJob>(worker_count * 4);
    let rx = Arc::new(Mutex::new(rx));
    let abort = Arc::new(AtomicBool::new(false));
    let shared = Arc::new(new_worker_shared(objects_fd, objects_dev, &abort)?);

    let (root, leaves, secondary_hardlinks) = std::thread::scope(|scope| -> Result<_> {
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let rx = Arc::clone(&rx);
            let shared = Arc::clone(&shared);
            handles.push(scope.spawn(move || worker_loop(&rx, &shared)));
        }

        let mut state = ScanState {
            objects_dev,
            leaves: Vec::new(),
            local_inodes: HashMap::new(),
            next_slot: 0,
            secondary_hardlinks: Vec::new(),
            tx,
            abort: Arc::clone(&abort),
        };

        let root_res = scan_directory_in_place(&mut state, source_fd, OsStr::new("."))
            .with_context(|| format!("scanning source directory {:?}", source));

        drop(state.tx);
        for handle in handles {
            let _ = handle.join();
        }
        let root = root_res?;
        if let Some(err) = shared.first_err.lock().unwrap().take() {
            return Err(err);
        }
        Ok((root, state.leaves, state.secondary_hardlinks))
    })?;

    apply_secondary_hardlinks(&shared, &secondary_hardlinks)?;
    let fs = resolve_filesystem(root, leaves, &shared)?;
    let stats = shared.stats.lock().unwrap().clone();
    Ok((fs, stats))
}

fn ensure_same_filesystem(source: &Path, source_fd: &OwnedFd, objects_fd: &OwnedFd) -> Result<u64> {
    let objects_dev = fstat(objects_fd)
        .context("statting CAS objects directory")?
        .st_dev as u64;
    let source_dev = fstat(source_fd)
        .with_context(|| format!("statting source/store {:?}", source))?
        .st_dev as u64;
    ensure!(
        source_dev == objects_dev,
        "--in-place requires source/store {:?} (st_dev={}) and CAS objects directory (st_dev={}) to be on the same filesystem",
        source,
        source_dev,
        objects_dev
    );
    Ok(objects_dev)
}

fn new_worker_shared(
    objects_fd: &OwnedFd,
    objects_dev: u64,
    abort: &Arc<AtomicBool>,
) -> Result<WorkerShared> {
    let mut shard_locks = Vec::with_capacity(256);
    for _ in 0..256 {
        shard_locks.push(Mutex::new(()));
    }
    Ok(WorkerShared {
        objects_fd: objects_fd.try_clone().context("cloning objects fd")?,
        objects_dev,
        euid: geteuid().as_raw(),
        shard_locks,
        processed_inodes: Mutex::new(HashMap::new()),
        deduped_source_inodes: Mutex::new(HashSet::new()),
        results: Mutex::new(Vec::new()),
        stats: Mutex::new(InPlaceStats::default()),
        first_err: Mutex::new(None),
        abort: Arc::clone(abort),
    })
}

fn resolve_filesystem(
    root: Directory<PendingFile>,
    leaves: Vec<Leaf<PendingFile>>,
    shared: &WorkerShared,
) -> Result<ComposefsFileSystem<Sha256HashValue>> {
    let results = shared.results.lock().unwrap();
    let pending_fs = FileSystem { root, leaves };
    pending_fs.try_map_regular(|pf| match pf {
        PendingFile::Inline(data) => Ok(RegularFile::Inline(data.clone())),
        PendingFile::External { slot, size } => {
            let id = results
                .get(*slot)
                .and_then(|v| v.as_ref())
                .cloned()
                .with_context(|| format!("missing digest result for external file slot {slot}"))?;
            Ok(RegularFile::External(id, *size))
        }
    })
}

fn timestamps_from_stat(st: &rustix::fs::Stat) -> Timestamps {
    Timestamps {
        last_access: Timespec {
            tv_sec: st.st_atime as _,
            tv_nsec: st.st_atime_nsec as _,
        },
        last_modification: Timespec {
            tv_sec: st.st_mtime as _,
            tv_nsec: st.st_mtime_nsec as _,
        },
    }
}

fn stat_from_rustix(st: &rustix::fs::Stat, xattrs: BTreeMap<Box<OsStr>, Box<[u8]>>) -> Stat {
    Stat {
        st_mode: (st.st_mode as u32) & 0o7777,
        st_uid: st.st_uid as u32,
        st_gid: st.st_gid as u32,
        st_mtim_sec: st.st_mtime as i64,
        st_mtim_nsec: st.st_mtime_nsec as u32,
        xattrs,
    }
}

fn scan_directory_in_place(
    state: &mut ScanState,
    parent_fd: &OwnedFd,
    name: &OsStr,
) -> Result<Directory<PendingFile>> {
    let dir_fd = openat(
        parent_fd,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening directory {:?}", name))?;

    let st = fstat(&dir_fd)?;
    ensure!(
        FileType::from_raw_mode(st.st_mode) == FileType::Directory,
        "entry type changed to non-directory during scan: {:?}",
        name
    );

    let dir_xattrs = read_xattrs(&dir_fd)?;
    let dir_stat = stat_from_rustix(&st, dir_xattrs);
    let dir_handle = Arc::new(DirHandle {
        fd: dir_fd,
        orig_mode: (st.st_mode as u32) & 0o7777,
        orig_uid: st.st_uid as u32,
        orig_times: timestamps_from_stat(&st),
        mu: Mutex::new(()),
    });

    // Finish reading directory entries before dispatching jobs to workers so
    // atomic tempfiles created during replacement are never observed by readdir().
    let mut raw_entries: Vec<(OsString, FileType)> = Vec::new();
    for item in Dir::read_from(&dir_handle.fd)? {
        let entry = item?;
        let child_bytes = entry.file_name().to_bytes();
        if child_bytes == b"." || child_bytes == b".." {
            continue;
        }
        raw_entries.push((
            OsStr::from_bytes(child_bytes).to_os_string(),
            entry.file_type(),
        ));
    }

    let mut dir = Directory::new(dir_stat);
    for (child_name, ftype) in raw_entries {
        if state.abort.load(Ordering::Acquire) {
            break;
        }
        let child_type = if ftype == FileType::Unknown {
            let lst = statat(&dir_handle.fd, &child_name, AtFlags::SYMLINK_NOFOLLOW)?;
            FileType::from_raw_mode(lst.st_mode)
        } else {
            ftype
        };

        let inode = if child_type == FileType::Directory {
            let sub = scan_directory_in_place(state, &dir_handle.fd, &child_name)?;
            Inode::Directory(Box::new(sub))
        } else {
            let id = scan_leaf_in_place(state, &dir_handle, &child_name, child_type, true)?;
            Inode::leaf(id)
        };
        dir.insert(&child_name, inode);
    }

    Ok(dir)
}

fn scan_leaf_in_place(
    state: &mut ScanState,
    dir: &Arc<DirHandle>,
    name: &OsStr,
    ifmt: FileType,
    track_hardlinks: bool,
) -> Result<LeafId> {
    let oflags = match ifmt {
        FileType::RegularFile => OFlags::RDONLY,
        _ => OFlags::PATH,
    };

    let fd = openat(
        &dir.fd,
        name,
        oflags | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening {:?}", name))?;

    let st = fstat(&fd)?;
    ensure!(
        FileType::from_raw_mode(st.st_mode) == ifmt,
        "file type changed between readdir() and fstat() for {:?}",
        name
    );

    let xattrs = read_xattrs(&fd)?;
    let stat = stat_from_rustix(&st, xattrs.clone());

    if ifmt == FileType::RegularFile {
        let size = u64::try_from(st.st_size)
            .with_context(|| format!("negative file size on {:?}", name))?;
        let key = (st.st_dev as u64, st.st_ino as u64);

        if track_hardlinks {
            if let Some(&(leaf_id, slot_opt)) = state.local_inodes.get(&key) {
                if slot_opt.is_some() {
                    state.secondary_hardlinks.push(SecondaryHardlink {
                        orig_key: key,
                        dir: Arc::clone(dir),
                        name: name.to_os_string(),
                        orig_mode: (st.st_mode as u32) & 0o7777,
                        uid: st.st_uid as u32,
                        gid: st.st_gid as u32,
                        xattrs,
                    });
                }
                return Ok(leaf_id);
            }
        }

        if size <= INLINE_CONTENT_MAX_V0 as u64 {
            let mut data = Vec::with_capacity(size as usize);
            if size > 0 {
                File::from(fd)
                    .read_to_end(&mut data)
                    .with_context(|| format!("reading inline file {:?}", name))?;
            }
            let id = LeafId(state.leaves.len());
            state.leaves.push(Leaf {
                stat,
                content: LeafContent::Regular(PendingFile::Inline(data.into_boxed_slice())),
            });
            if track_hardlinks {
                state.local_inodes.insert(key, (id, None));
            }
            return Ok(id);
        }

        ensure!(
            key.0 == state.objects_dev,
            "--in-place requires {:?} (st_dev={}) and CAS objects directory (st_dev={}) to be on the same filesystem",
            name,
            key.0,
            state.objects_dev
        );

        let slot = state.next_slot;
        state.next_slot += 1;
        let id = LeafId(state.leaves.len());
        state.leaves.push(Leaf {
            stat,
            content: LeafContent::Regular(PendingFile::External { slot, size }),
        });
        if track_hardlinks {
            state.local_inodes.insert(key, (id, Some(slot)));
        }

        if !state.abort.load(Ordering::Acquire) {
            let _ = state.tx.send(ExternalJob {
                slot,
                fd,
                st,
                dir: Arc::clone(dir),
                name: name.to_os_string(),
                xattrs,
            });
        }
        return Ok(id);
    }

    let content = match ifmt {
        FileType::Symlink => {
            let target = readlinkat(&fd, "", [])?;
            LeafContent::Symlink(OsStr::from_bytes(target.as_bytes()).into())
        }
        FileType::CharacterDevice => LeafContent::CharacterDevice(st.st_rdev as u64),
        FileType::BlockDevice => LeafContent::BlockDevice(st.st_rdev as u64),
        FileType::Fifo => LeafContent::Fifo,
        FileType::Socket => LeafContent::Socket,
        FileType::Directory | FileType::Unknown | FileType::RegularFile => unreachable!(),
    };
    let id = LeafId(state.leaves.len());
    state.leaves.push(Leaf { stat, content });
    Ok(id)
}

fn worker_loop(rx: &Mutex<mpsc::Receiver<ExternalJob>>, shared: &WorkerShared) {
    loop {
        let job = {
            let guard = rx.lock().unwrap();
            guard.recv()
        };
        let Ok(job) = job else {
            break;
        };
        if shared.abort.load(Ordering::Acquire) {
            continue;
        }
        if let Err(err) = process_job(shared, job) {
            shared.record_error(err);
        }
    }
}

fn process_job(shared: &WorkerShared, job: ExternalJob) -> Result<()> {
    let orig_mode = (job.st.st_mode as u32) & 0o7777;
    let readonly_mode = orig_mode & !0o222;
    let uid = job.st.st_uid as u32;
    let gid = job.st.st_gid as u32;
    let size = u64::try_from(job.st.st_size).context("negative file size")?;
    let key = (job.st.st_dev as u64, job.st.st_ino as u64);

    if let Some(info) = shared.processed_inodes.lock().unwrap().get(&key).cloned() {
        shared.stats.lock().unwrap().objects_reused += 1;
        if info.canonical_ino != key.1 {
            replace_existing_duplicate(
                shared,
                &info.digest,
                size,
                readonly_mode,
                uid,
                gid,
                &job.xattrs,
                &job.dir,
                &job.name,
                key,
                &job.fd,
                &job.st,
                orig_mode,
            )?;
        }
        shared.record_slot(job.slot, info.digest);
        return Ok(());
    }

    let (digest, mut already_verity) = match measure_verity_opt::<Sha256HashValue>(&job.fd)
        .with_context(|| format!("measuring fs-verity on {:?}", job.name))?
    {
        Some(d) => {
            shared.stats.lock().unwrap().verity_already_enabled += 1;
            (d, true)
        }
        None => {
            let d = hash_verity_from_fd(&job.fd, size)
                .with_context(|| format!("hashing {:?} for fs-verity", job.name))?;
            (d, false)
        }
    };

    let obj_rel = digest.to_object_pathname();
    let (dir_name, file_name) = obj_rel
        .split_once('/')
        .expect("to_object_pathname contains '/'");
    let shard_idx = u8::from_str_radix(dir_name, 16)? as usize;

    let canonical_ino = {
        let _shard_guard = shared.shard_locks[shard_idx].lock().unwrap();

        match statat(&shared.objects_fd, &obj_rel, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(cas_st) => {
                shared.stats.lock().unwrap().objects_reused += 1;

                if cas_st.st_dev as u64 == key.0 && cas_st.st_ino as u64 == key.1 {
                    // Already hardlinked to the canonical CAS inode; ensure verity & readonly.
                    if !already_verity {
                        if let Some(m) = measure_verity_opt::<Sha256HashValue>(&job.fd)? {
                            ensure!(
                                m == digest,
                                "kernel fs-verity mismatch on {:?}: expected {}, got {}",
                                job.name,
                                digest.to_hex(),
                                m.to_hex()
                            );
                            already_verity = true;
                        }
                    }
                    if !already_verity {
                        let res = enable_verity_in_place_best_effort(
                            &job.fd,
                            shared.euid,
                            &job.st,
                            orig_mode,
                            readonly_mode,
                            &digest,
                        )?;
                        if res {
                            shared.stats.lock().unwrap().verity_enabled += 1;
                        }
                    } else {
                        strip_write_bits_if_needed(&job.fd, &job.st, readonly_mode)?;
                    }
                    cas_st.st_ino as u64
                } else {
                    ensure!(
                        u64::try_from(cas_st.st_size).unwrap_or(0) == size,
                        "CAS object {} size mismatch: expected {}, found {}",
                        obj_rel,
                        size,
                        cas_st.st_size
                    );

                    let cas_fd = openat(
                        &shared.objects_fd,
                        &obj_rel,
                        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    )
                    .with_context(|| format!("opening CAS object {}", obj_rel))?;

                    verify_cas_object(&cas_fd, &cas_st, &obj_rel, size, &digest, shared.euid)?;

                    let cas_mode = (cas_st.st_mode as u32) & 0o7777;
                    let compatible = cas_mode == readonly_mode
                        && cas_st.st_uid as u32 == uid
                        && cas_st.st_gid as u32 == gid
                        && read_xattrs(&cas_fd)? == job.xattrs;

                    if compatible {
                        replace_with_cas_hardlink(&shared.objects_fd, &obj_rel, &job.dir, &job.name)?;
                        let mut stats = shared.stats.lock().unwrap();
                        stats.duplicates_deduped += 1;
                        if shared.deduped_source_inodes.lock().unwrap().insert(key) {
                            stats.bytes_deduped += size;
                        }
                        cas_st.st_ino as u64
                    } else {
                        // Never overwrite or chmod a CAS object when mode/owner/xattrs differ.
                        if !already_verity {
                            if enable_verity_in_place_best_effort(
                                &job.fd,
                                shared.euid,
                                &job.st,
                                orig_mode,
                                readonly_mode,
                                &digest,
                            )? {
                                shared.stats.lock().unwrap().verity_enabled += 1;
                            }
                        } else {
                            strip_write_bits_if_needed(&job.fd, &job.st, readonly_mode)?;
                        }
                        shared.stats.lock().unwrap().mode_mismatch_kept += 1;
                        key.1
                    }
                }
            }
            Err(Errno::NOENT) => {
                match mkdirat(&shared.objects_fd, dir_name, Mode::from_raw_mode(0o755)) {
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(e) => {
                        return Err(e)
                            .with_context(|| format!("creating digest store subdir {dir_name:?}"));
                    }
                }
                let subdir_fd = openat(
                    &shared.objects_fd,
                    dir_name,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .with_context(|| format!("opening digest store subdir {dir_name:?}"))?;

                let outcome = if already_verity {
                    strip_write_bits_if_needed(&job.fd, &job.st, readonly_mode)?;
                    InPlaceVerity::InPlace
                } else {
                    let (outcome, enabled_now) = try_enable_verity_in_place(
                        &job.fd,
                        &shared.objects_fd,
                        shared.euid,
                        &job.st,
                        orig_mode,
                        readonly_mode,
                        &digest,
                    )?;
                    if enabled_now {
                        shared.stats.lock().unwrap().verity_enabled += 1;
                    }
                    outcome
                };

                match outcome {
                    InPlaceVerity::InPlace => {
                        match linkat(
                            &job.dir.fd,
                            &job.name,
                            &subdir_fd,
                            file_name,
                            AtFlags::empty(),
                        ) {
                            Ok(()) => {
                                let mut stats = shared.stats.lock().unwrap();
                                stats.objects_added += 1;
                                stats.in_place_linked += 1;
                            }
                            Err(Errno::EXIST) => {
                                shared.stats.lock().unwrap().objects_reused += 1;
                            }
                            Err(e) => {
                                return Err(e).with_context(|| {
                                    format!("hardlinking {:?} into CAS {}", job.name, obj_rel)
                                });
                            }
                        }
                        key.1
                    }
                    InPlaceVerity::CopiedTmp(ro_fd) => {
                        let proc_path = format!("/proc/self/fd/{}", ro_fd.as_raw_fd());
                        match linkat(
                            rustix::fs::CWD,
                            &proc_path,
                            &subdir_fd,
                            file_name,
                            AtFlags::SYMLINK_FOLLOW,
                        ) {
                            Ok(()) => {
                                shared.stats.lock().unwrap().objects_added += 1;
                            }
                            Err(Errno::EXIST) => {
                                shared.stats.lock().unwrap().objects_reused += 1;
                            }
                            Err(e) => {
                                return Err(e).with_context(|| {
                                    format!("linking copied object into CAS {}", obj_rel)
                                });
                            }
                        }
                        key.1
                    }
                }
            }
            Err(e) => {
                return Err(e).with_context(|| format!("statting CAS object {}", obj_rel));
            }
        }
    };

    shared
        .processed_inodes
        .lock()
        .unwrap()
        .insert(key, ProcessedInode { digest: digest.clone(), canonical_ino });
    shared.record_slot(job.slot, digest);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn replace_existing_duplicate(
    shared: &WorkerShared,
    digest: &Sha256HashValue,
    size: u64,
    readonly_mode: u32,
    uid: u32,
    gid: u32,
    xattrs: &BTreeMap<Box<OsStr>, Box<[u8]>>,
    dir: &Arc<DirHandle>,
    name: &OsStr,
    key: (u64, u64),
    fd: &OwnedFd,
    st: &rustix::fs::Stat,
    orig_mode: u32,
) -> Result<()> {
    let obj_rel = digest.to_object_pathname();
    let dir_name = &obj_rel[..2];
    let shard_idx = u8::from_str_radix(dir_name, 16)? as usize;
    let _shard_guard = shared.shard_locks[shard_idx].lock().unwrap();

    let cas_fd = openat(
        &shared.objects_fd,
        &obj_rel,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening CAS object {}", obj_rel))?;
    let cas_st = fstat(&cas_fd)?;
    ensure!(
        cas_st.st_dev as u64 == shared.objects_dev,
        "CAS object {} is on unexpected filesystem",
        obj_rel
    );
    let compatible = ((cas_st.st_mode as u32) & 0o7777) == readonly_mode
        && cas_st.st_uid as u32 == uid
        && cas_st.st_gid as u32 == gid
        && &read_xattrs(&cas_fd)? == xattrs;

    if compatible {
        replace_with_cas_hardlink(&shared.objects_fd, &obj_rel, dir, name)?;
        let mut stats = shared.stats.lock().unwrap();
        stats.duplicates_deduped += 1;
        if shared.deduped_source_inodes.lock().unwrap().insert(key) {
            stats.bytes_deduped += size;
        }
    } else {
        if measure_verity_opt::<Sha256HashValue>(fd)?.is_none() {
            if enable_verity_in_place_best_effort(fd, shared.euid, st, orig_mode, readonly_mode, digest)? {
                shared.stats.lock().unwrap().verity_enabled += 1;
            }
        } else {
            strip_write_bits_if_needed(fd, st, readonly_mode)?;
        }
        shared.stats.lock().unwrap().mode_mismatch_kept += 1;
    }
    Ok(())
}

fn apply_secondary_hardlinks(
    shared: &WorkerShared,
    secondaries: &[SecondaryHardlink],
) -> Result<()> {
    let processed = shared.processed_inodes.lock().unwrap();
    for sec in secondaries {
        let Some(info) = processed.get(&sec.orig_key) else {
            continue;
        };
        if info.canonical_ino == sec.orig_key.1 {
            continue;
        }
        let obj_rel = info.digest.to_object_pathname();
        let cas_fd = openat(
            &shared.objects_fd,
            &obj_rel,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| format!("opening CAS object {}", obj_rel))?;
        let cas_st = fstat(&cas_fd)?;
        let readonly_mode = sec.orig_mode & !0o222;
        let compatible = ((cas_st.st_mode as u32) & 0o7777) == readonly_mode
            && cas_st.st_uid as u32 == sec.uid
            && cas_st.st_gid as u32 == sec.gid
            && read_xattrs(&cas_fd)? == sec.xattrs;

        if compatible {
            replace_with_cas_hardlink(&shared.objects_fd, &obj_rel, &sec.dir, &sec.name)?;
            shared.stats.lock().unwrap().duplicates_deduped += 1;
        } else {
            shared.stats.lock().unwrap().mode_mismatch_kept += 1;
        }
    }
    Ok(())
}

fn hash_verity_from_fd(fd: &OwnedFd, expected_size: u64) -> Result<Sha256HashValue> {
    let cloned = fd.try_clone().context("cloning fd for fs-verity hashing")?;
    let mut reader = BufReader::with_capacity(IO_BUF_SIZE, File::from(cloned));
    let mut hasher = FsVerityHasher::<Sha256HashValue>::new();
    let mut total = 0u64;
    loop {
        let buf = reader.fill_buf().context("reading file for fs-verity hash")?;
        if buf.is_empty() {
            break;
        }
        let chunk_len = buf.len().min(FsVerityHasher::<Sha256HashValue>::BLOCK_SIZE);
        hasher.add_block(&buf[..chunk_len]);
        total += chunk_len as u64;
        reader.consume(chunk_len);
    }
    ensure!(
        total == expected_size,
        "file size changed while hashing: expected {expected_size}, read {total}"
    );
    Ok(hasher.digest())
}

fn verify_cas_object(
    cas_fd: &OwnedFd,
    cas_st: &rustix::fs::Stat,
    obj_rel: &str,
    expected_size: u64,
    expected_digest: &Sha256HashValue,
    euid: u32,
) -> Result<()> {
    match measure_verity_opt::<Sha256HashValue>(cas_fd)? {
        Some(measured) => {
            ensure!(
                measured == *expected_digest,
                "kernel fs-verity mismatch on CAS object {}: expected {}, got {}",
                obj_rel,
                expected_digest.to_hex(),
                measured.to_hex()
            );
            Ok(())
        }
        None => {
            let orig_mode = (cas_st.st_mode as u32) & 0o7777;
            let readonly_mode = orig_mode & !0o222;
            match enable_verity_raw_with_temp_write(cas_fd, euid, cas_st, orig_mode, readonly_mode) {
                Ok(()) | Err(EnableVerityError::AlreadyEnabled) => {
                    let measured = measure_verity::<Sha256HashValue>(cas_fd).with_context(|| {
                        format!("measuring fs-verity on CAS object {}", obj_rel)
                    })?;
                    ensure!(
                        measured == *expected_digest,
                        "kernel fs-verity mismatch on CAS object {}: expected {}, got {}",
                        obj_rel,
                        expected_digest.to_hex(),
                        measured.to_hex()
                    );
                    Ok(())
                }
                Err(EnableVerityError::FilesystemNotSupported)
                | Err(EnableVerityError::FileOpenedForWrite) => {
                    let actual = hash_verity_from_fd(cas_fd, expected_size)?;
                    ensure!(
                        actual == *expected_digest,
                        "CAS object {} digest mismatch: expected {}, got {}",
                        obj_rel,
                        expected_digest.to_hex(),
                        actual.to_hex()
                    );
                    Ok(())
                }
                Err(e) => {
                    Err(anyhow::anyhow!(e)).with_context(|| {
                        format!("enabling fs-verity on existing CAS object {}", obj_rel)
                    })
                }
            }
        }
    }
}

fn enable_verity_raw_with_temp_write(
    fd: &OwnedFd,
    euid: u32,
    st: &rustix::fs::Stat,
    orig_mode: u32,
    final_mode: u32,
) -> std::result::Result<(), EnableVerityError> {
    let is_owner = st.st_uid as u32 == euid;
    let res = enable_verity_with_retry::<Sha256HashValue>(fd);
    match res {
        Err(EnableVerityError::Io(ref io_err))
            if io_err.kind() == ErrorKind::PermissionDenied
                && is_owner
                && (orig_mode & 0o200) == 0 =>
        {
            if fchmod(fd, Mode::from_raw_mode(orig_mode | 0o200)).is_ok() {
                let retry_res = enable_verity_with_retry::<Sha256HashValue>(fd);
                let _ = fchmod(fd, Mode::from_raw_mode(final_mode));
                return retry_res;
            }
            res
        }
        other => {
            if (orig_mode & 0o222) != 0 {
                let _ = fchmod(fd, Mode::from_raw_mode(final_mode));
            }
            other
        }
    }
}

fn enable_verity_in_place_best_effort(
    fd: &OwnedFd,
    euid: u32,
    st: &rustix::fs::Stat,
    orig_mode: u32,
    readonly_mode: u32,
    expected_digest: &Sha256HashValue,
) -> Result<bool> {
    match enable_verity_raw_with_temp_write(fd, euid, st, orig_mode, readonly_mode) {
        Ok(()) | Err(EnableVerityError::AlreadyEnabled) => {
            let measured = measure_verity::<Sha256HashValue>(fd)
                .context("measuring fs-verity after in-place enable")?;
            ensure!(
                measured == *expected_digest,
                "kernel fs-verity mismatch after in-place enable: expected {}, got {}",
                expected_digest.to_hex(),
                measured.to_hex()
            );
            strip_write_bits_if_needed(fd, st, readonly_mode)?;
            Ok(true)
        }
        Err(EnableVerityError::FilesystemNotSupported)
        | Err(EnableVerityError::FileOpenedForWrite) => {
            strip_write_bits_if_needed(fd, st, readonly_mode)?;
            Ok(false)
        }
        Err(e) => Err(anyhow::anyhow!(e)).context("enabling fs-verity in-place"),
    }
}

fn try_enable_verity_in_place(
    fd: &OwnedFd,
    objects_fd: &OwnedFd,
    euid: u32,
    st: &rustix::fs::Stat,
    orig_mode: u32,
    readonly_mode: u32,
    expected_digest: &Sha256HashValue,
) -> Result<(InPlaceVerity, bool)> {
    match enable_verity_raw_with_temp_write(fd, euid, st, orig_mode, readonly_mode) {
        Ok(()) | Err(EnableVerityError::AlreadyEnabled) => {
            let measured = measure_verity::<Sha256HashValue>(fd)
                .context("measuring fs-verity after in-place enable")?;
            ensure!(
                measured == *expected_digest,
                "kernel fs-verity mismatch after in-place enable: expected {}, got {}",
                expected_digest.to_hex(),
                measured.to_hex()
            );
            strip_write_bits_if_needed(fd, st, readonly_mode)?;
            Ok((InPlaceVerity::InPlace, true))
        }
        Err(EnableVerityError::FilesystemNotSupported) => {
            strip_write_bits_if_needed(fd, st, readonly_mode)?;
            Ok((InPlaceVerity::InPlace, false))
        }
        Err(EnableVerityError::FileOpenedForWrite) => {
            let (ro_fd, enabled) =
                copy_to_tmp_with_verity(fd, objects_fd, readonly_mode, expected_digest)?;
            Ok((InPlaceVerity::CopiedTmp(ro_fd), enabled))
        }
        Err(e) => Err(anyhow::anyhow!(e)).context("enabling fs-verity in-place"),
    }
}

fn copy_to_tmp_with_verity(
    src_fd: &OwnedFd,
    objects_fd: &OwnedFd,
    readonly_mode: u32,
    expected_digest: &Sha256HashValue,
) -> Result<(OwnedFd, bool)> {
    let tmp = openat(
        objects_fd,
        ".",
        OFlags::RDWR | OFlags::TMPFILE | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .context("creating O_TMPFILE fallback in CAS objects")?;

    let src_clone = src_fd.try_clone().context("cloning source fd for ETXTBSY copy")?;
    let mut reader = BufReader::with_capacity(IO_BUF_SIZE, File::from(src_clone));
    let mut dst = File::from(tmp);
    std::io::copy(&mut reader, &mut dst).context("copying ETXTBSY source to O_TMPFILE")?;

    let proc_path = format!("/proc/self/fd/{}", dst.as_raw_fd());
    let ro_fd = open(
        &proc_path,
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .context("re-opening O_TMPFILE read-only")?;
    drop(dst);

    let enabled = match enable_verity_with_retry::<Sha256HashValue>(&ro_fd) {
        Ok(()) | Err(EnableVerityError::AlreadyEnabled) => {
            let measured = measure_verity::<Sha256HashValue>(&ro_fd)
                .context("measuring fs-verity on copied fallback object")?;
            ensure!(
                measured == *expected_digest,
                "kernel fs-verity mismatch on copied fallback object: expected {}, got {}",
                expected_digest.to_hex(),
                measured.to_hex()
            );
            true
        }
        Err(EnableVerityError::FilesystemNotSupported) => false,
        Err(e) => return Err(anyhow::anyhow!(e)).context("enabling fs-verity on fallback object"),
    };

    fchmod(&ro_fd, Mode::from_raw_mode(readonly_mode))
        .context("setting read-only mode on fallback object")?;
    Ok((ro_fd, enabled))
}

fn strip_write_bits_if_needed(
    fd: &OwnedFd,
    st: &rustix::fs::Stat,
    readonly_mode: u32,
) -> Result<()> {
    if ((st.st_mode as u32) & 0o222) != 0 {
        if let Err(e) = fchmod(fd, Mode::from_raw_mode(readonly_mode)) {
            if !matches!(e, Errno::PERM | Errno::ACCESS | Errno::ROFS) {
                return Err(e).context("stripping write bits on in-place file");
            }
        }
    }
    Ok(())
}

fn replace_with_cas_hardlink(
    objects_fd: &OwnedFd,
    obj_rel: &str,
    dir: &Arc<DirHandle>,
    name: &OsStr,
) -> Result<()> {
    let _dir_guard = dir.mu.lock().unwrap();
    let euid = geteuid().as_raw();
    let mut chmodded = false;
    if dir.orig_uid == euid && (dir.orig_mode & 0o200) == 0 {
        fchmod(&dir.fd, Mode::from_raw_mode(dir.orig_mode | 0o200))
            .context("temporarily adding owner write permission on directory")?;
        chmodded = true;
    }

    let op_res = (|| -> Result<()> {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".cfs-dedup-{}-{}", std::process::id(), seq);
        let _ = unlinkat(&dir.fd, &tmp_name, AtFlags::empty());

        linkat(objects_fd, obj_rel, &dir.fd, &tmp_name, AtFlags::empty())
            .with_context(|| format!("hardlinking CAS object {} into {:?}", obj_rel, name))?;
        if let Err(e) = renameat(&dir.fd, &tmp_name, &dir.fd, name) {
            let _ = unlinkat(&dir.fd, &tmp_name, AtFlags::empty());
            return Err(e).with_context(|| format!("atomically replacing {:?}", name));
        }

        if let Err(e) = futimens(&dir.fd, &dir.orig_times) {
            if !(dir.orig_uid != euid && matches!(e, Errno::PERM | Errno::ACCESS)) {
                return Err(e).context("restoring directory timestamps after dedup");
            }
        }
        Ok(())
    })();

    if chmodded {
        let chmod_res = fchmod(&dir.fd, Mode::from_raw_mode(dir.orig_mode));
        if op_res.is_ok() {
            chmod_res.context("restoring directory mode after dedup")?;
        }
    }

    op_res
}
