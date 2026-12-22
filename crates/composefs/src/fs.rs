//! Reading filesystem trees from disk into composefs representations.
//!
//! This module provides functionality to scan filesystem structures from
//! disk into composefs tree representations, including hardlink tracking,
//! extended attributes, and content-addressed storage via [`FlatDigestStore`].

use std::{
    collections::{BTreeMap, HashMap},
    ffi::{CStr, OsStr},
    fs::File,
    io::{ErrorKind, Read as _, Write as _},
    mem::MaybeUninit,
    os::unix::ffi::OsStrExt,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc::{SyncSender, sync_channel},
    },
    thread::available_parallelism,
};

use anyhow::{Context as _, Result, ensure};
use rustix::{
    fd::{AsFd, AsRawFd, OwnedFd},
    fs::{
        AtFlags, CWD, Dir, FileType, Mode, OFlags, fchmod, fstat, getxattr, linkat, listxattr,
        mkdirat, open, openat, readlinkat,
    },
};
use zerocopy::IntoBytes;

use crate::{
    INLINE_CONTENT_MAX_V0,
    fsverity::{FsVerityDigest, FsVerityHashValue, FsVerityHasher},
    generic_tree,
    shared_internals::IO_BUF_CAPACITY,
    tree::{FileSystem, RegularFile},
};

fn proc_self_fd(fd: impl AsFd) -> String {
    format!("/proc/self/fd/{}", fd.as_fd().as_raw_fd())
}

fn reopen_tmpfile_ro(file: File) -> std::io::Result<OwnedFd> {
    let path = proc_self_fd(&file);
    let ro = open(&*path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty())?;
    drop(file);
    Ok(ro)
}

fn create_tmpfile_in(dirfd: impl AsFd) -> rustix::io::Result<OwnedFd> {
    openat(
        dirfd,
        ".",
        OFlags::RDWR | OFlags::TMPFILE | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
}

fn verify_existing_object<ObjectID: FsVerityDigest>(
    subdir: &OwnedFd,
    file_name: &str,
    expected_id: &ObjectID,
    expected_size: u64,
    obj_path: &str,
    verify_existing: bool,
) -> Result<()> {
    let existing_fd = openat(
        subdir,
        file_name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("Opening existing object in flat digest store: {obj_path:?}"))?;
    let st = fstat(&existing_fd)
        .with_context(|| format!("Statting existing object in flat digest store: {obj_path:?}"))?;
    ensure!(
        FileType::from_raw_mode(st.st_mode) == FileType::RegularFile,
        "Existing flat digest store entry is not a regular file: {obj_path:?}"
    );
    let actual_size = u64::try_from(st.st_size)
        .with_context(|| format!("Negative size on existing object: {obj_path:?}"))?;
    ensure!(
        actual_size == expected_size,
        "Existing object size mismatch for {obj_path:?}: expected {expected_size}, got {actual_size}"
    );
    let mode = (st.st_mode as u32) & 0o7777;
    if !verify_existing && matches!(mode, 0o444 | 0o555) {
        return Ok(());
    }

    let mut existing = File::from(existing_fd);
    let mut hasher = FsVerityHasher::<ObjectID>::new();
    let mut buf = [0u8; IO_BUF_CAPACITY];
    let mut verified = 0u64;
    loop {
        let n = match existing.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(e).with_context(|| format!("Reading existing object {obj_path:?}"));
            }
        };
        hasher.write_all(&buf[..n]).expect("infallible write");
        verified += n as u64;
    }
    ensure!(
        verified == expected_size,
        "Existing object length changed while reading {obj_path:?}: expected {expected_size}, read {verified}"
    );
    let actual_id: ObjectID = hasher.digest();
    ensure!(
        &actual_id == expected_id,
        "Existing object digest mismatch for {obj_path:?}: expected {}, got {}",
        expected_id.to_hex(),
        actual_id.to_hex()
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// ObjectStore trait
// ---------------------------------------------------------------------------

/// An abstraction over content-addressed storage for file objects.
///
/// [`FlatDigestStore`] implements this trait so that [`read_filesystem_with_opts`]
/// can compute fs-verity digests and optionally write file content to a store.
pub trait ObjectStore<ObjectID: FsVerityHashValue>: Send + Sync {
    /// Store `fd` as an object, returning its verity digest.
    ///
    /// If an object with the same digest already exists, this is a no-op
    /// and the existing digest is returned.
    fn ensure_object_from_fd(&self, fd: OwnedFd, size: u64) -> Result<ObjectID>;

    /// Return the maximum number of concurrent object writes permitted.
    fn concurrency(&self) -> usize;
}

/// C-compatible flat digest store (`<store>/XX/DIGEST`).
///
/// This mirrors the layout written by `mkcomposefs --digest-store` from the C
/// implementation, where file objects live at `<store>/<first-byte-hex>/<full-hex-digest>`
/// (e.g. `<store>/ab/abcdef01234...`).
///
/// The flat layout makes the digest store interchangeable with the C tooling.
#[derive(Debug)]
pub struct FlatDigestStore {
    /// Open directory fd for the store root.
    root: Arc<OwnedFd>,
    concurrency: usize,
    verify_existing: bool,
}

impl FlatDigestStore {
    /// Open or create a flat digest store at `path`.
    ///
    /// `concurrency` controls how many concurrent object writes are permitted.
    /// Objects are hashed in userspace and linked atomically without kernel
    /// fs-verity ioctls.
    pub fn open(path: &std::path::Path, concurrency: usize) -> Result<Self> {
        use rustix::fs::{Mode, mkdirat};

        match mkdirat(CWD, path, Mode::from_raw_mode(0o755)) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("Failed to create flat digest store: {path:?}"));
            }
        }

        let root = openat(
            CWD,
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| format!("Failed to open flat digest store: {path:?}"))?;

        Ok(Self {
            root: Arc::new(root),
            concurrency: concurrency.max(1),
            verify_existing: false,
        })
    }

    /// Enable or disable full userspace fs-verity re-hashing of existing
    /// read-only (`0444`/`0555`) regular files on `EEXIST`.
    ///
    /// When `false` (the default), an existing regular file with mode `0444`
    /// or `0555` and matching byte length is trusted without re-reading its
    /// contents; writable or unusual modes, symlinks, non-regular files, and
    /// size mismatches are always verified or rejected.
    pub fn with_verify_existing(mut self, verify_existing: bool) -> Self {
        self.verify_existing = verify_existing;
        self
    }
}

impl<ObjectID: FsVerityDigest> ObjectStore<ObjectID> for FlatDigestStore {
    fn ensure_object_from_fd(&self, fd: OwnedFd, size: u64) -> Result<ObjectID> {
        // 1. Create an anonymous O_TMPFILE in the store root.
        //    No name collision possible; invisible until linked.
        let tmpfile_fd = create_tmpfile_in(self.root.as_fd())
            .context("Creating O_TMPFILE in flat digest store")?;

        // 2. Stream from source fd into tmpfile while computing the fs-verity
        //    Merkle digest in userspace in a single pass.
        let mut src = File::from(fd);
        let mut dst = File::from(tmpfile_fd.try_clone().context("Cloning tmpfile fd")?);
        let mut hasher = FsVerityHasher::<ObjectID>::new();
        let mut buf = [0u8; IO_BUF_CAPACITY];
        let mut copied = 0u64;
        loop {
            let n = match src.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e).context("Reading object data"),
            };
            dst.write_all(&buf[..n])
                .context("Copying object data to tmpfile")?;
            hasher.write_all(&buf[..n]).expect("infallible write");
            copied += n as u64;
        }
        ensure!(
            copied == size,
            "object size mismatch: expected {size}, copied {copied}"
        );
        let id: ObjectID = hasher.digest();
        dst.sync_all().context("Syncing object data to tmpfile")?;
        fchmod(&dst, Mode::from_raw_mode(0o444))
            .context("Setting read-only permissions on object tmpfile")?;
        drop(dst);

        // 3. Reopen as read-only before linking.
        let ro_fd =
            reopen_tmpfile_ro(File::from(tmpfile_fd)).context("Reopening tmpfile as read-only")?;

        // 4. Derive flat path: XX/rest-of-hex (C-compatible layout).
        let obj_path = id.to_object_pathname();
        let slash = obj_path
            .find('/')
            .expect("to_object_pathname always has '/'");
        let dir_name = &obj_path[..slash];
        let file_name = &obj_path[slash + 1..];

        // 5. Create XX/ subdirectory if needed.
        match mkdirat(self.root.as_fd(), dir_name, Mode::from_raw_mode(0o755)) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("Creating digest store subdirectory {dir_name:?}"));
            }
        }

        // 6. Open the XX/ subdirectory for use as linkat target.
        let subdir = openat(
            self.root.as_fd(),
            dir_name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| format!("Opening digest store subdirectory {dir_name:?}"))?;

        // 7. Atomically link the tmpfile into its final content-addressed path.
        //    On EEXIST, verify the pre-existing file is a regular file matching size and digest.
        match linkat(
            CWD,
            proc_self_fd(&ro_fd),
            &subdir,
            file_name,
            AtFlags::SYMLINK_FOLLOW,
        ) {
            Ok(()) => {}
            Err(rustix::io::Errno::EXIST) => {
                verify_existing_object(
                    &subdir,
                    file_name,
                    &id,
                    size,
                    &obj_path,
                    self.verify_existing,
                )?;
            }
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("Linking object into flat digest store: {obj_path:?}")
                });
            }
        }

        Ok(id)
    }

    fn concurrency(&self) -> usize {
        self.concurrency
    }
}

/// Attempt to use O_TMPFILE + rename to atomically set file contents.
/// Will fall back to a non-atomic write if the target doesn't support O_TMPFILE.
#[cfg(test)]
fn set_file_contents(
    dirfd: &OwnedFd,
    name: &OsStr,
    stat: &crate::tree::Stat,
    data: &[u8],
) -> Result<()> {
    use std::io::Write as _;

    match openat(
        dirfd,
        ".",
        OFlags::WRONLY | OFlags::TMPFILE | OFlags::CLOEXEC,
        stat.st_mode.into(),
    ) {
        Ok(tmp) => {
            let mut tmp = File::from(tmp);
            tmp.write_all(data)
                .context("Failed to write data to tmpfile")?;
            tmp.sync_data().context("Failed to sync tmpfile data")?;
            linkat(
                CWD,
                proc_self_fd(&tmp),
                dirfd,
                name,
                AtFlags::SYMLINK_FOLLOW,
            )
            .with_context(|| format!("Failed to link tmpfile to {}", name.to_string_lossy()))?;
        }
        Err(rustix::io::Errno::OPNOTSUPP) => {
            // vfat? yolo...
            let fd = openat(
                dirfd,
                name,
                OFlags::CREATE | OFlags::WRONLY | OFlags::CLOEXEC,
                stat.st_mode.into(),
            )
            .with_context(|| format!("Failed to create file {}", name.to_string_lossy()))?;
            let mut f = File::from(fd);
            f.write_all(data).context("Failed to write file data")?;
            f.sync_data().context("Failed to sync file data")?;
        }
        Err(e) => Err(e).with_context(|| {
            format!("Setting file contents for {}", name.to_string_lossy())
        })?,
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Shared helpers for filesystem scanning
// ---------------------------------------------------------------------------

/// Read extended attributes from a file descriptor.
///
/// Uses `/proc/self/fd` to work around `O_PATH` fd limitations with
/// `flistxattr`/`fgetxattr`. The symlink-following version is used,
/// which correctly reads xattrs from symlinks themselves.
///
/// See <https://gist.github.com/allisonkarlitskaya/7a80f2ebb3314d80f45c653a1ba0e398>
pub fn read_xattrs(fd: &OwnedFd) -> Result<BTreeMap<Box<OsStr>, Box<[u8]>>> {
    let filename = proc_self_fd(fd);

    let mut xattrs = BTreeMap::new();

    let mut names = [MaybeUninit::new(0); 65536];
    let (names, _) = listxattr(&filename, &mut names).context("Reading extended attribute names")?;

    for name in names.split_inclusive(|c| *c == 0) {
        let mut buffer = [MaybeUninit::new(0); 65536];
        let name: &[u8] = name.as_bytes();
        let name = CStr::from_bytes_with_nul(name).context("Parsing extended attribute name")?;
        let (value, _) = getxattr(&filename, name, &mut buffer)
            .with_context(|| format!("Reading extended attribute {name:?}"))?;
        let key = Box::from(OsStr::from_bytes(name.to_bytes()));
        xattrs.insert(key, Box::from(value));
    }

    Ok(xattrs)
}

/// Read file metadata and verify the file type matches expectations.
fn stat_fd(fd: &OwnedFd, ifmt: FileType) -> Result<(rustix::fs::Stat, generic_tree::Stat)> {
    let buf = fstat(fd).context("Getting file stats")?;

    ensure!(
        FileType::from_raw_mode(buf.st_mode) == ifmt,
        "File type changed between readdir() and fstat()"
    );

    Ok((
        buf,
        generic_tree::Stat {
            st_mode: buf.st_mode & 0o7777,
            st_uid: buf.st_uid,
            st_gid: buf.st_gid,
            st_mtim_sec: buf.st_mtime as i64,
            st_mtim_nsec: buf.st_mtime_nsec as u32,
            xattrs: read_xattrs(fd)?,
        },
    ))
}

// ---------------------------------------------------------------------------
// Unified filesystem scanner (scan phase)
// ---------------------------------------------------------------------------

/// Device and inode number pair identifying a unique file on a filesystem.
///
/// Used for hardlink deduplication during scanning: files sharing the
/// same `(dev, ino)` are the same underlying inode and only need to
/// be processed once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FileDevIno {
    dev: u64,
    ino: u64,
}

/// Represents a regular file during the scan phase, before verity
/// computation and object storage.
#[derive(Debug)]
enum PendingFile {
    /// Small file with inline content (≤ INLINE_CONTENT_MAX_V0 bytes).
    Inline(Box<[u8]>),
    /// Large file pending async processing. Stores the (dev, ino) key
    /// for looking up the result after verity computation.
    External { inode_key: FileDevIno, size: u64 },
}

/// Sends large-file descriptors for concurrent worker processing.
///
/// During the synchronous scan phase, large files are sent over a bounded
/// channel as they're discovered, allowing verity computation to
/// begin while the scan is still running.
struct ChannelHandler {
    tx: SyncSender<(FileDevIno, OwnedFd, u64)>,
    cancelled: Arc<AtomicBool>,
}

/// Walks a directory tree synchronously, collecting metadata and recording
/// large files in a [`CollectHandler`] for deferred async processing.
///
/// This is the single scan implementation used by the async filesystem
/// reading path. Small files are read inline during the scan; large files
/// are pushed into the handler's pending list.
struct FilesystemScanner {
    inodes: HashMap<FileDevIno, generic_tree::LeafId>,
    leaves: Vec<generic_tree::Leaf<PendingFile>>,
    handler: ChannelHandler,
    hardlinks: HardlinkBehavior,
    inline_max: usize,
}

impl FilesystemScanner {
    fn new(handler: ChannelHandler, hardlinks: HardlinkBehavior, inline_max: usize) -> Self {
        Self {
            inodes: HashMap::new(),
            leaves: Vec::new(),
            handler,
            hardlinks,
            inline_max,
        }
    }

    fn push_leaf(
        &mut self,
        stat: generic_tree::Stat,
        content: generic_tree::LeafContent<PendingFile>,
    ) -> generic_tree::LeafId {
        let id = generic_tree::LeafId(self.leaves.len());
        self.leaves.push(generic_tree::Leaf { stat, content });
        id
    }

    /// Scan the directory tree rooted at `name` (relative to `dirfd`).
    fn scan(
        &mut self,
        dirfd: impl AsFd,
        name: &OsStr,
    ) -> Result<generic_tree::FileSystem<PendingFile>> {
        let root = self.scan_directory(dirfd, name)?;
        Ok(generic_tree::FileSystem {
            root,
            leaves: std::mem::take(&mut self.leaves),
        })
    }

    fn scan_directory(
        &mut self,
        dirfd: impl AsFd,
        name: &OsStr,
    ) -> Result<generic_tree::Directory<PendingFile>> {
        let fd = openat(
            dirfd,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| format!("Scanning directory {}", name.to_string_lossy()))?;

        let (_, stat) = stat_fd(&fd, FileType::Directory)
            .with_context(|| format!("Scanning directory {}", name.to_string_lossy()))?;
        let mut entries = BTreeMap::new();

        for item in Dir::read_from(&fd)
            .with_context(|| format!("Scanning directory {}", name.to_string_lossy()))?
        {
            let entry =
                item.with_context(|| format!("Scanning directory {}", name.to_string_lossy()))?;
            let child_name = OsStr::from_bytes(entry.file_name().to_bytes());

            if child_name == "." || child_name == ".." {
                continue;
            }

            let inode = self.scan_inode(&fd, child_name, entry.file_type())?;
            entries.insert(Box::from(child_name), inode);
        }

        Ok(generic_tree::Directory { stat, entries })
    }

    fn scan_inode(
        &mut self,
        dirfd: &OwnedFd,
        name: &OsStr,
        ifmt: FileType,
    ) -> Result<generic_tree::Inode<PendingFile>> {
        if ifmt == FileType::Directory {
            let dir = self.scan_directory(dirfd, name)?;
            Ok(generic_tree::Inode::Directory(Box::new(dir)))
        } else {
            let id = self
                .scan_leaf(dirfd, name, ifmt)
                .with_context(|| format!("Scanning inode {}", name.to_string_lossy()))?;
            Ok(generic_tree::Inode::leaf(id))
        }
    }

    fn scan_leaf(
        &mut self,
        dirfd: &OwnedFd,
        name: &OsStr,
        ifmt: FileType,
    ) -> Result<generic_tree::LeafId> {
        let oflags = match ifmt {
            FileType::RegularFile => OFlags::RDONLY,
            _ => OFlags::PATH,
        };

        let fd = openat(
            dirfd,
            name,
            oflags | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| format!("Scanning leaf {}", name.to_string_lossy()))?;

        let (buf, stat) = stat_fd(&fd, ifmt)
            .with_context(|| format!("Scanning leaf {}", name.to_string_lossy()))?;

        if self.hardlinks == HardlinkBehavior::Tracked {
            // NB: We could check `st_nlink > 1` to find out if we should track a file as a
            // potential hardlink or not, but some filesystems (like fuse-overlayfs) can report
            // this incorrectly.  Track all files.
            // https://github.com/containers/fuse-overlayfs/issues/435
            let key = FileDevIno {
                dev: buf.st_dev,
                ino: buf.st_ino,
            };
            if let Some(&id) = self.inodes.get(&key) {
                return Ok(id);
            }
            let content = self
                .scan_leaf_content(fd, &buf)
                .with_context(|| format!("Scanning leaf {}", name.to_string_lossy()))?;
            let id = self.push_leaf(stat, content);
            self.inodes.insert(key, id);
            Ok(id)
        } else {
            // No deduplication: every path gets its own inode (i_nlink == 1),
            // matching the behaviour of the C mkcomposefs tool.
            let content = self
                .scan_leaf_content(fd, &buf)
                .with_context(|| format!("Scanning leaf {}", name.to_string_lossy()))?;
            Ok(self.push_leaf(stat, content))
        }
    }

    fn scan_leaf_content(
        &mut self,
        fd: OwnedFd,
        buf: &rustix::fs::Stat,
    ) -> Result<generic_tree::LeafContent<PendingFile>> {
        let content = match FileType::from_raw_mode(buf.st_mode) {
            FileType::Directory | FileType::Unknown => unreachable!(),
            FileType::RegularFile => {
                let file_size = u64::try_from(buf.st_size).context("size overflow")?;
                if file_size > self.inline_max as u64 {
                    // Large file: record for deferred worker processing.
                    if self.handler.cancelled.load(Ordering::Relaxed) {
                        anyhow::bail!("verity worker aborted");
                    }
                    let key = FileDevIno {
                        dev: buf.st_dev,
                        ino: buf.st_ino,
                    };
                    // Ignore send errors — workers drain until channel close.
                    let _ = self.handler.tx.send((key, fd, file_size));
                    generic_tree::LeafContent::Regular(PendingFile::External {
                        inode_key: key,
                        size: file_size,
                    })
                } else {
                    // Small / embedded file: read inline completely
                    let size = usize::try_from(file_size).context("size overflow")?;
                    let mut buffer = vec![0u8; size];
                    if size > 0 {
                        File::from(fd)
                            .read_exact(&mut buffer)
                            .context("Reading inline leaf content")?;
                    }
                    generic_tree::LeafContent::Regular(PendingFile::Inline(
                        buffer.into_boxed_slice(),
                    ))
                }
            }
            FileType::Symlink => {
                let target = readlinkat(fd, "", []).context("Reading symlink leaf content")?;
                generic_tree::LeafContent::Symlink(OsStr::from_bytes(target.as_bytes()).into())
            }
            FileType::CharacterDevice => generic_tree::LeafContent::CharacterDevice(buf.st_rdev),
            FileType::BlockDevice => generic_tree::LeafContent::BlockDevice(buf.st_rdev),
            FileType::Fifo => generic_tree::LeafContent::Fifo,
            FileType::Socket => generic_tree::LeafContent::Socket,
        };
        Ok(content)
    }
}

// ---------------------------------------------------------------------------
// Resolution: PendingFile -> RegularFile<ObjectID>
// ---------------------------------------------------------------------------

/// Convert a `PendingFile` into a `RegularFile<ObjectID>` using pre-computed
/// verity results for external files.
fn resolve_pending_file<ObjectID: FsVerityHashValue>(
    pf: &PendingFile,
    results: &HashMap<FileDevIno, ObjectID>,
) -> Result<RegularFile<ObjectID>> {
    match pf {
        PendingFile::Inline(data) => Ok(RegularFile::Inline(data.clone())),
        PendingFile::External { inode_key, size } => {
            let id = results
                .get(inode_key)
                .cloned()
                .context("missing result for external file")?;
            Ok(RegularFile::External(id, *size))
        }
    }
}

// ---------------------------------------------------------------------------
// Async filesystem reading
// ---------------------------------------------------------------------------

/// Controls whether host hard links are deduplicated during a filesystem scan.
///
/// When scanning a live container rootfs the source hard links carry semantic
/// meaning (they represent the same file object) and must be preserved so that
/// the composefs image matches the one produced from the OCI tar layer stream.
///
/// When running as a drop-in replacement for the C `mkcomposefs` tool the
/// default is [`HardlinkBehavior::Break`] for byte-for-byte compatibility; pass
/// [`HardlinkBehavior::Tracked`] to opt in to deduplication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HardlinkBehavior {
    /// Deduplicate directory entries that share an inode into a single EROFS
    /// leaf (i_nlink > 1).  This is the correct behaviour when scanning a real
    /// container filesystem.
    Tracked,
    /// Treat every directory entry as an independent inode (i_nlink == 1),
    /// matching the default output of the C `mkcomposefs` tool.
    Break,
}

/// Options for [`read_filesystem_with_opts`].
pub struct ReadFilesystemOpts<ObjectID: FsVerityHashValue> {
    /// Object store to use for storing file content. When `None`, fsverity
    /// digests are computed without writing to disk.
    pub store: Option<Arc<dyn ObjectStore<ObjectID>>>,
    /// Override the default concurrency limit. When `None`, the worker count is
    /// derived from the store (if any) or from [`available_parallelism`].
    pub concurrency: Option<usize>,
    /// Controls how hard links are handled during the scan.
    pub hardlinks: HardlinkBehavior,
    /// Regular files up to this byte size are embedded inline in the EROFS tree
    /// instead of referencing external objects (defaults to [`INLINE_CONTENT_MAX_V0`]).
    pub inline_max: usize,
}

impl<ObjectID: FsVerityHashValue> std::fmt::Debug for ReadFilesystemOpts<ObjectID> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadFilesystemOpts")
            .field("store", &self.store.as_ref().map(|_| "<store>"))
            .field("concurrency", &self.concurrency)
            .field("hardlinks", &self.hardlinks)
            .field("inline_max", &self.inline_max)
            .finish()
    }
}

impl<ObjectID: FsVerityHashValue> Default for ReadFilesystemOpts<ObjectID> {
    fn default() -> Self {
        Self {
            store: None,
            concurrency: None,
            hardlinks: HardlinkBehavior::Tracked,
            inline_max: INLINE_CONTENT_MAX_V0,
        }
    }
}

/// Load a filesystem tree from the given path, parallelizing verity
/// computation and object storage across available cores.
///
/// Supply an [`ObjectStore`] (e.g. [`FlatDigestStore`]) in [`ReadFilesystemOpts`]
/// to store external objects while scanning, or leave `store` as `None` to
/// compute fs-verity digests without writing to disk.
pub fn read_filesystem_with_opts<ObjectID: FsVerityDigest>(
    dirfd: OwnedFd,
    path: PathBuf,
    opts: ReadFilesystemOpts<ObjectID>,
) -> Result<FileSystem<ObjectID>> {
    read_filesystem_impl(
        dirfd,
        path,
        opts.store,
        opts.concurrency,
        opts.hardlinks,
        opts.inline_max,
    )
}

fn read_filesystem_impl<ObjectID: FsVerityDigest>(
    dirfd: OwnedFd,
    path: PathBuf,
    store: Option<Arc<dyn ObjectStore<ObjectID>>>,
    concurrency_override: Option<usize>,
    hardlinks: HardlinkBehavior,
    inline_max: usize,
) -> Result<FileSystem<ObjectID>> {
    let workers = concurrency_override
        .or_else(|| store.as_ref().map(|s| s.concurrency()))
        .unwrap_or_else(|| available_parallelism().map(|n| n.get()).unwrap_or(4))
        .max(1);

    // Bounded channel provides natural backpressure between the directory scan
    // and worker threads hashing/storing large files.
    let (tx, rx) = sync_channel::<(FileDevIno, OwnedFd, u64)>(workers.saturating_mul(2).max(2));
    let rx = Mutex::new(rx);
    let cancelled = Arc::new(AtomicBool::new(false));

    let (scan_res, worker_res): (Result<generic_tree::FileSystem<PendingFile>>, Result<HashMap<FileDevIno, ObjectID>>) =
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                let rx_ref = &rx;
                let store_ref = store.as_ref();
                let cancelled_ref = &cancelled;
                handles.push(scope.spawn(move || {
                    let mut local: Vec<(FileDevIno, ObjectID)> = Vec::new();
                    let mut first_err: Option<anyhow::Error> = None;
                    loop {
                        let item = {
                            let guard = rx_ref.lock().expect("scanner receiver mutex poisoned");
                            guard.recv()
                        };
                        let Ok((key, fd, size)) = item else {
                            break;
                        };
                        if cancelled_ref.load(Ordering::Relaxed) {
                            continue;
                        }
                        let res = if let Some(store) = store_ref {
                            store.ensure_object_from_fd(fd, size)
                        } else {
                            crate::fsverity::compute_verity_from_fd::<ObjectID>(&fd, Some(size))
                                .context("Computing verity digest")
                        };
                        match res {
                            Ok(id) => local.push((key, id)),
                            Err(e) => {
                                cancelled_ref.store(true, Ordering::Relaxed);
                                if first_err.is_none() {
                                    first_err = Some(e);
                                }
                            }
                        }
                    }
                    match first_err {
                        Some(e) => Err(e),
                        None => Ok(local),
                    }
                }));
            }

            // Drop `scanner` (and `tx`) before joining workers even on error.
            let scan_res = {
                let handler = ChannelHandler {
                    tx,
                    cancelled: Arc::clone(&cancelled),
                };
                let mut scanner = FilesystemScanner::new(handler, hardlinks, inline_max);
                scanner
                    .scan(&dirfd, path.as_os_str())
                    .with_context(|| format!("Reading filesystem from {}", path.display()))
            };
            if scan_res.is_err() {
                cancelled.store(true, Ordering::Relaxed);
            }

            let mut results = HashMap::new();
            let mut first_worker_err: Option<anyhow::Error> = None;
            for handle in handles {
                let worker_out = handle.join().expect("verity worker thread panicked");
                match worker_out {
                    Ok(items) => {
                        if first_worker_err.is_none() {
                            results.extend(items);
                        }
                    }
                    Err(e) => {
                        if first_worker_err.is_none() {
                            first_worker_err = Some(e);
                        }
                    }
                }
            }

            let worker_res = match first_worker_err {
                Some(e) => Err(e),
                None => Ok(results),
            };
            (scan_res, worker_res)
        });

    let results = worker_res?;
    let pending_fs = scan_res?;

    // Resolve PendingFile -> RegularFile using the computed verity digests.
    let fs = pending_fs.try_map_regular(|pf| resolve_pending_file(pf, &results))?;
    debug_assert!(
        fs.fsck().is_ok(),
        "read_filesystem produced invalid filesystem"
    );
    Ok(fs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::Stat;
    use rustix::fs::{CWD, openat};

    #[test]
    fn test_write_contents() -> Result<()> {
        let td = tempfile::tempdir()?;
        let testpath = &td.path().join("testfile");
        let td = openat(
            CWD,
            td.path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::from_raw_mode(0),
        )?;
        let st = Stat {
            st_mode: 0o755,
            st_uid: 0,
            st_gid: 0,
            st_mtim_sec: Default::default(),
            st_mtim_nsec: Default::default(),
            xattrs: Default::default(),
        };
        set_file_contents(&td, OsStr::new("testfile"), &st, b"new contents").unwrap();
        drop(td);
        assert_eq!(std::fs::read(testpath)?, b"new contents");
        Ok(())
    }

    /// Verify that `FlatDigestStore` stores objects in the C-compatible `XX/DIGEST` layout.
    #[test]
    fn test_flat_digest_store_layout() -> Result<()> {
        use crate::fsverity::Sha256HashValue;

        let td = tempfile::tempdir()?;
        let store_path = td.path().join("store");
        let store = FlatDigestStore::open(&store_path, 1)?;

        // Store a small piece of content.
        let content = b"hello, flat digest store!";
        let src_dir = tempfile::tempdir()?;
        let src_path = src_dir.path().join("file");
        std::fs::write(&src_path, content)?;
        let src_fd = openat(
            CWD,
            &src_path,
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::from_raw_mode(0),
        )?;

        let id = <FlatDigestStore as ObjectStore<Sha256HashValue>>::ensure_object_from_fd(
            &store,
            src_fd,
            content.len() as u64,
        )?;

        // Verify layout and 0444 mode: store/XX/rest-of-digest
        use std::os::unix::fs::PermissionsExt as _;
        let expected_path = id.to_object_pathname(); // e.g. "ab/cdef0123..."
        let full_path = store_path.join(&expected_path);
        assert!(
            full_path.exists(),
            "Expected object at flat path {full_path:?}"
        );
        assert_eq!(
            std::fs::metadata(&full_path)?.permissions().mode() & 0o777,
            0o444
        );

        // Verify content is intact.
        let stored = std::fs::read(&full_path)?;
        assert_eq!(stored, content);

        // Idempotent: storing the same object again should succeed after verification.
        let src_fd2 = openat(
            CWD,
            &src_path,
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::from_raw_mode(0),
        )?;
        let id2 = <FlatDigestStore as ObjectStore<Sha256HashValue>>::ensure_object_from_fd(
            &store,
            src_fd2,
            content.len() as u64,
        )?;
        assert_eq!(id, id2);

        Ok(())
    }

    #[test]
    fn test_flat_digest_store_eexist_rejects_corrupt_or_symlink() -> Result<()> {
        use crate::fsverity::{FsVerityHasher, Sha256HashValue};
        use std::io::Write as _;
        use std::os::unix::fs::PermissionsExt as _;

        let td = tempfile::tempdir()?;
        let store_path = td.path().join("store");
        let store = FlatDigestStore::open(&store_path, 1)?;

        let content = b"expected canonical object payload";
        let mut hasher = FsVerityHasher::<Sha256HashValue>::new();
        hasher.write_all(content)?;
        let id = hasher.digest();
        let rel = id.to_object_pathname();
        let obj_path = store_path.join(&rel);
        std::fs::create_dir_all(obj_path.parent().unwrap())?;

        // 1. Same length, writable (0644) corrupt bytes -> rejected even with verify_existing=false.
        let mut corrupt = vec![b'X'; content.len()];
        corrupt[0] = b'Y';
        std::fs::write(&obj_path, &corrupt)?;
        std::fs::set_permissions(&obj_path, std::fs::Permissions::from_mode(0o644))?;
        let src_path = td.path().join("src.bin");
        std::fs::write(&src_path, content)?;
        let src_fd = openat(CWD, &src_path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty())?;
        assert!(
            <FlatDigestStore as ObjectStore<Sha256HashValue>>::ensure_object_from_fd(
                &store,
                src_fd,
                content.len() as u64,
            )
            .is_err()
        );

        // 2. Symlink at target path -> rejected.
        std::fs::remove_file(&obj_path)?;
        std::os::unix::fs::symlink(&src_path, &obj_path)?;
        let src_fd2 = openat(CWD, &src_path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty())?;
        assert!(
            <FlatDigestStore as ObjectStore<Sha256HashValue>>::ensure_object_from_fd(
                &store,
                src_fd2,
                content.len() as u64,
            )
            .is_err()
        );

        // 3. Read-only (0444) wrong size -> rejected.
        std::fs::remove_file(&obj_path)?;
        std::fs::write(&obj_path, &corrupt[..content.len() - 1])?;
        std::fs::set_permissions(&obj_path, std::fs::Permissions::from_mode(0o444))?;
        let src_fd3 = openat(CWD, &src_path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty())?;
        assert!(
            <FlatDigestStore as ObjectStore<Sha256HashValue>>::ensure_object_from_fd(
                &store,
                src_fd3,
                content.len() as u64,
            )
            .is_err()
        );

        // 4. Read-only (0444) same-size corrupt file -> trusted by default, rejected with verify_existing=true.
        std::fs::set_permissions(&obj_path, std::fs::Permissions::from_mode(0o644))?;
        std::fs::write(&obj_path, &corrupt)?;
        std::fs::set_permissions(&obj_path, std::fs::Permissions::from_mode(0o444))?;
        let src_fd4 = openat(CWD, &src_path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty())?;
        let fast_id = <FlatDigestStore as ObjectStore<Sha256HashValue>>::ensure_object_from_fd(
            &store,
            src_fd4,
            content.len() as u64,
        )?;
        assert_eq!(fast_id, id);

        let verifying_store = FlatDigestStore::open(&store_path, 1)?.with_verify_existing(true);
        let src_fd5 = openat(CWD, &src_path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty())?;
        assert!(
            <FlatDigestStore as ObjectStore<Sha256HashValue>>::ensure_object_from_fd(
                &verifying_store,
                src_fd5,
                content.len() as u64,
            )
            .is_err()
        );

        Ok(())
    }

    #[test]
    fn test_read_filesystem_custom_inline_max() -> Result<()> {
        use crate::{
            erofs::{
                reader::Image,
                writer::{ErofsOptions, ValidatedFileSystem, mkfs_erofs_with_options},
            },
            fsverity::Sha256HashValue,
            generic_tree::LeafContent,
            tree::RegularFile,
        };

        let td = tempfile::tempdir()?;
        let payload: Vec<u8> = (0..5120).map(|i| (i & 0xff) as u8).collect();
        std::fs::write(td.path().join("big.bin"), &payload)?;

        let dirfd = openat(
            CWD,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let fs = read_filesystem_with_opts::<Sha256HashValue>(
            dirfd,
            td.path().to_path_buf(),
            ReadFilesystemOpts {
                inline_max: usize::MAX,
                ..Default::default()
            },
        )?;

        let bid = fs.root.leaf_id(OsStr::new("big.bin"))?;
        match &fs.leaf(bid).content {
            LeafContent::Regular(RegularFile::Inline(data)) => assert_eq!(data.as_ref(), &payload),
            other => panic!("expected RegularFile::Inline, got {other:?}"),
        }

        let validated = ValidatedFileSystem::new(fs)?;
        let image = mkfs_erofs_with_options(&validated, &ErofsOptions::default());
        let img = Image::open(&image)?.validate_erofs()?;
        let nid = img.lookup_path(std::path::Path::new("/big.bin"))?.unwrap();
        let inode = img.inode(nid)?;
        assert_eq!(img.read_file_data(&inode)?, payload);

        Ok(())
    }
}
