//! Async Tokio FUSE dispatcher implementing read-only POSIX operations over
//! [`PagedErofs`] and any [`ObjectProvider`].

#![forbid(unsafe_code)]

use core::ffi::CStr;
use std::collections::{HashMap, HashSet};
use std::os::fd::{AsFd, OwnedFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use anyhow::{Context, Result};
use cfs_9p::BufPool;
use rustix::fs::{fcntl_setfl, OFlags};
use rustix::io::{read as fd_read, write as fd_write, Errno};
use tokio::io::unix::AsyncFd;
use tokio::io::Interest;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use zerocopy::{FromBytes, IntoBytes, little_endian::{U16, U32, U64}};

use crate::erofs::{InodeContent, PagedErofs, ParsedInode};
use crate::fuse_proto::*;
use crate::provider::{ObjectProvider, VerifiedObjectHandle};
use crate::trace::{AccessTracer, FuseStats};

const TTL_SECS: u64 = 86_400;
const MAX_READAHEAD: u32 = 128 * 1024;
const MAX_PAGES: u16 = 32; // 128 KiB
const MAX_IN_FLIGHT_OPS: usize = 64;

/// Runtime options for [`CfsFuseFs`].
#[derive(Debug, Clone)]
pub struct CfsFuseConfig {
    /// When `Some((uid, gid))`, squash reported inode ownership to this user/group.
    pub squash_uid_gid: Option<(u32, u32)>,
    /// Optional inherited pipe/socket fd signaled with `b"ready\n"` right after `FUSE_INIT`.
    pub ready_fd: Option<i32>,
}

enum OpenFile {
    External {
        handle: Arc<VerifiedObjectHandle>,
        digest: [u8; 32],
        size: u64,
        ino: u64,
    },
    Embedded {
        inode: ParsedInode,
        ino: u64,
    },
    Sparse {
        size: u64,
        ino: u64,
    },
}

/// Shared state for a mounted read-only composefs FUSE instance.
pub struct CfsFuseFs<P: ObjectProvider> {
    erofs: Arc<PagedErofs>,
    provider: Arc<P>,
    pool: Arc<BufPool>,
    stats: Arc<FuseStats>,
    tracer: Option<Arc<AccessTracer>>,
    squash_uid_gid: Option<(u32, u32)>,
    open_handles: Mutex<HashMap<u64, Arc<OpenFile>>>,
    seen_inodes: Mutex<HashSet<u64>>,
    next_fh: AtomicU64,
    // Shared `flock` held on the EROFS image fd for the mount lifetime so `cfs gc` pins it.
    _erofs_lock_fd: OwnedFd,
}

impl<P: ObjectProvider> core::fmt::Debug for CfsFuseFs<P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CfsFuseFs")
            .field("squash_uid_gid", &self.squash_uid_gid)
            .finish_non_exhaustive()
    }
}

impl<P: ObjectProvider + 'static> CfsFuseFs<P> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        erofs: Arc<PagedErofs>,
        provider: Arc<P>,
        pool: Arc<BufPool>,
        stats: Arc<FuseStats>,
        tracer: Option<Arc<AccessTracer>>,
        squash_uid_gid: Option<(u32, u32)>,
        erofs_lock_fd: OwnedFd,
    ) -> Arc<Self> {
        Arc::new(Self {
            erofs,
            provider,
            pool,
            stats,
            tracer,
            squash_uid_gid,
            open_handles: Mutex::new(HashMap::new()),
            seen_inodes: Mutex::new(HashSet::new()),
            next_fh: AtomicU64::new(1),
            _erofs_lock_fd: erofs_lock_fd,
        })
    }

    fn build_attr(&self, inode: &ParsedInode) -> FuseAttr {
        let ino = self.erofs.fuse_ino_from_nid(inode.nid);
        let (uid, gid) = self.squash_uid_gid.unwrap_or((inode.uid, inode.gid));
        let blocks = inode.size.div_ceil(512);
        FuseAttr {
            ino: U64::new(ino),
            size: U64::new(inode.size),
            blocks: U64::new(blocks),
            atime: U64::new(inode.mtime_sec),
            mtime: U64::new(inode.mtime_sec),
            ctime: U64::new(inode.mtime_sec),
            atimensec: U32::new(inode.mtime_nsec),
            mtimensec: U32::new(inode.mtime_nsec),
            ctimensec: U32::new(inode.mtime_nsec),
            mode: U32::new(inode.mode),
            nlink: U32::new(inode.nlink),
            uid: U32::new(uid),
            gid: U32::new(gid),
            rdev: U32::new(inode.rdev),
            blksize: U32::new(self.erofs.block_size() as u32),
            flags: U32::new(0),
        }
    }

    fn build_entry_out(&self, inode: &ParsedInode) -> FuseEntryOut {
        let ino = self.erofs.fuse_ino_from_nid(inode.nid);
        FuseEntryOut {
            nodeid: U64::new(ino),
            generation: U64::new(1),
            entry_valid: U64::new(TTL_SECS),
            attr_valid: U64::new(TTL_SECS),
            entry_valid_nsec: U32::new(0),
            attr_valid_nsec: U32::new(0),
            attr: self.build_attr(inode),
        }
    }

    fn err_for_anyhow(err: &anyhow::Error) -> Errno {
        if PagedErofs::is_verify_err(err) {
            Errno::IO
        } else {
            Errno::IO
        }
    }

    async fn handle_request(&self, fuse_fd: &OwnedFd, req: &[u8]) {
        let Ok((hdr, body)) = FuseInHeader::ref_from_prefix(req) else {
            return;
        };
        let unique = hdr.unique.get();
        let nodeid = hdr.nodeid.get();
        let opcode = hdr.opcode.get();
        let fd = fuse_fd.as_fd();

        match opcode {
            FUSE_FORGET | FUSE_BATCH_FORGET => {
                // MUST NOT reply to FORGET requests.
            }
            FUSE_LOOKUP => {
                self.stats.lookups.fetch_add(1, Ordering::Relaxed);
                let Ok(cstr) = CStr::from_bytes_until_nul(body) else {
                    write_reply(fd, unique, Some(Errno::INVAL), &[]);
                    return;
                };
                let name = cstr.to_bytes();
                let Some(parent_nid) = self.erofs.nid_from_fuse_ino(nodeid) else {
                    write_reply(fd, unique, Some(Errno::NOENT), &[]);
                    return;
                };
                match self.erofs.lookup_child(parent_nid, name).await {
                    Ok(Some((_nid, inode))) => {
                        let entry = self.build_entry_out(&inode);
                        if let Some(t) = &self.tracer {
                            t.record_lookup(nodeid, name, entry.nodeid.get());
                        }
                        write_reply(fd, unique, None, entry.as_bytes());
                    }
                    Ok(None) => write_reply(fd, unique, Some(Errno::NOENT), &[]),
                    Err(e) => write_reply(fd, unique, Some(Self::err_for_anyhow(&e)), &[]),
                }
            }
            FUSE_GETATTR => {
                self.stats.getattrs.fetch_add(1, Ordering::Relaxed);
                let Some(nid) = self.erofs.nid_from_fuse_ino(nodeid) else {
                    write_reply(fd, unique, Some(Errno::NOENT), &[]);
                    return;
                };
                match self.erofs.read_inode(nid).await {
                    Ok(inode) => {
                        let out = FuseAttrOut {
                            attr_valid: U64::new(TTL_SECS),
                            attr_valid_nsec: U32::new(0),
                            dummy: U32::new(0),
                            attr: self.build_attr(&inode),
                        };
                        write_reply(fd, unique, None, out.as_bytes());
                    }
                    Err(e) => write_reply(fd, unique, Some(Self::err_for_anyhow(&e)), &[]),
                }
            }
            FUSE_READLINK => {
                let Some(nid) = self.erofs.nid_from_fuse_ino(nodeid) else {
                    write_reply(fd, unique, Some(Errno::NOENT), &[]);
                    return;
                };
                match self.erofs.read_inode(nid).await {
                    Ok(inode) => match inode.content {
                        InodeContent::Symlink { target } => {
                            write_reply(fd, unique, None, &target);
                        }
                        _ => write_reply(fd, unique, Some(Errno::INVAL), &[]),
                    },
                    Err(e) => write_reply(fd, unique, Some(Self::err_for_anyhow(&e)), &[]),
                }
            }
            FUSE_OPEN => {
                let Ok((open_in, _)) = FuseOpenIn::ref_from_prefix(body) else {
                    write_reply(fd, unique, Some(Errno::INVAL), &[]);
                    return;
                };
                let flags = OFlags::from_bits_retain(open_in.flags.get());
                let acc = flags & OFlags::ACCMODE;
                if acc != OFlags::RDONLY || flags.contains(OFlags::TRUNC) {
                    write_reply(fd, unique, Some(Errno::ROFS), &[]);
                    return;
                }
                let Some(nid) = self.erofs.nid_from_fuse_ino(nodeid) else {
                    write_reply(fd, unique, Some(Errno::NOENT), &[]);
                    return;
                };
                let inode = match self.erofs.read_inode(nid).await {
                    Ok(i) => i,
                    Err(e) => {
                        write_reply(fd, unique, Some(Self::err_for_anyhow(&e)), &[]);
                        return;
                    }
                };
                if inode.is_dir() {
                    write_reply(fd, unique, Some(Errno::ISDIR), &[]);
                    return;
                }
                let (open_file, trace_digest, trace_kind, trace_size) = match &inode.content {
                    InodeContent::External {
                        digest,
                        redirect_rel,
                        size,
                    } => {
                        match self
                            .provider
                            .open_object(*digest, redirect_rel.as_deref(), *size)
                            .await
                        {
                            Ok(handle) => (
                                OpenFile::External {
                                    handle: Arc::new(handle),
                                    digest: *digest,
                                    size: *size,
                                    ino: nodeid,
                                },
                                Some(*digest),
                                "external",
                                *size,
                            ),
                            Err(_e) => {
                                self.stats
                                    .data_verify
                                    .verify_errors
                                    .fetch_add(1, Ordering::Relaxed);
                                write_reply(fd, unique, Some(Errno::IO), &[]);
                                return;
                            }
                        }
                    }
                    InodeContent::Embedded { size, .. } => (
                        OpenFile::Embedded {
                            inode: inode.clone(),
                            ino: nodeid,
                        },
                        None,
                        "embedded",
                        *size,
                    ),
                    InodeContent::Sparse { size } => (
                        OpenFile::Sparse {
                            size: *size,
                            ino: nodeid,
                        },
                        None,
                        "sparse",
                        *size,
                    ),
                    _ => {
                        write_reply(fd, unique, Some(Errno::INVAL), &[]);
                        return;
                    }
                };
                let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
                self.open_handles
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(fh, Arc::new(open_file));
                self.stats.opens.fetch_add(1, Ordering::Relaxed);
                if self
                    .seen_inodes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(nodeid)
                {
                    self.stats
                        .unique_files_opened
                        .fetch_add(1, Ordering::Relaxed);
                }
                if let Some(t) = &self.tracer {
                    t.record_open(nodeid, trace_digest, trace_size, trace_kind);
                }
                let out = FuseOpenOut {
                    fh: U64::new(fh),
                    open_flags: U32::new(FOPEN_KEEP_CACHE | FOPEN_NOFLUSH),
                    padding: U32::new(0),
                };
                write_reply(fd, unique, None, out.as_bytes());
            }
            FUSE_READ => {
                let Ok((read_in, _)) = FuseReadIn::ref_from_prefix(body) else {
                    write_reply(fd, unique, Some(Errno::INVAL), &[]);
                    return;
                };
                let fh = read_in.fh.get();
                let offset = read_in.offset.get();
                let req_size = read_in.size.get() as usize;
                let handle = self
                    .open_handles
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&fh)
                    .cloned();
                let Some(open_file) = handle else {
                    write_reply(fd, unique, Some(Errno::BADF), &[]);
                    return;
                };
                self.stats.reads.fetch_add(1, Ordering::Relaxed);
                let t0 = self.tracer.as_ref().map(|_| Instant::now());
                match open_file.as_ref() {
                    OpenFile::External {
                        handle,
                        digest,
                        size,
                        ino,
                    } => {
                        if offset >= *size || req_size == 0 {
                            write_reply(fd, unique, None, &[]);
                            return;
                        }
                        match handle
                            .read_at(offset, req_size, Some(&self.stats.data_verify))
                            .await
                        {
                            Ok(buf) => {
                                let len = buf.len();
                                self.stats
                                    .read_bytes
                                    .fetch_add(len as u64, Ordering::Relaxed);
                                if let (Some(t), Some(start)) = (&self.tracer, t0) {
                                    t.record_read(
                                        *ino,
                                        Some(*digest),
                                        offset,
                                        len,
                                        start.elapsed().as_micros() as u64,
                                        true,
                                    );
                                }
                                write_reply(fd, unique, None, buf.as_slice());
                            }
                            Err(_) => {
                                if let (Some(t), Some(start)) = (&self.tracer, t0) {
                                    t.record_read(
                                        *ino,
                                        Some(*digest),
                                        offset,
                                        req_size,
                                        start.elapsed().as_micros() as u64,
                                        false,
                                    );
                                }
                                write_reply(fd, unique, Some(Errno::IO), &[]);
                            }
                        }
                    }
                    OpenFile::Embedded { inode, ino } => {
                        match self.erofs.read_embedded_range(inode, offset, req_size).await {
                            Ok(buf) => {
                                let len = buf.len();
                                self.stats
                                    .read_bytes
                                    .fetch_add(len as u64, Ordering::Relaxed);
                                if let (Some(t), Some(start)) = (&self.tracer, t0) {
                                    t.record_read(
                                        *ino,
                                        None,
                                        offset,
                                        len,
                                        start.elapsed().as_micros() as u64,
                                        true,
                                    );
                                }
                                write_reply(fd, unique, None, buf.as_slice());
                            }
                            Err(_) => {
                                write_reply(fd, unique, Some(Errno::IO), &[]);
                            }
                        }
                    }
                    OpenFile::Sparse { size, ino } => {
                        if offset >= *size || req_size == 0 {
                            write_reply(fd, unique, None, &[]);
                            return;
                        }
                        let len = (req_size as u64).min(*size - offset) as usize;
                        let mut buf = self.pool.acquire(len);
                        buf.as_mut_slice().fill(0);
                        self.stats
                            .read_bytes
                            .fetch_add(len as u64, Ordering::Relaxed);
                        if let (Some(t), Some(start)) = (&self.tracer, t0) {
                            t.record_read(
                                *ino,
                                None,
                                offset,
                                len,
                                start.elapsed().as_micros() as u64,
                                true,
                            );
                        }
                        write_reply(fd, unique, None, buf.as_slice());
                    }
                }
            }
            FUSE_RELEASE => {
                if let Ok((rel_in, _)) = FuseReleaseIn::ref_from_prefix(body) {
                    self.open_handles
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&rel_in.fh.get());
                }
                write_reply(fd, unique, None, &[]);
            }
            FUSE_OPENDIR => {
                let Some(nid) = self.erofs.nid_from_fuse_ino(nodeid) else {
                    write_reply(fd, unique, Some(Errno::NOENT), &[]);
                    return;
                };
                match self.erofs.read_inode(nid).await {
                    Ok(inode) if inode.is_dir() => {
                        let out = FuseOpenOut {
                            fh: U64::new(0),
                            open_flags: U32::new(FOPEN_KEEP_CACHE | FOPEN_CACHE_DIR),
                            padding: U32::new(0),
                        };
                        write_reply(fd, unique, None, out.as_bytes());
                    }
                    Ok(_) => write_reply(fd, unique, Some(Errno::NOTDIR), &[]),
                    Err(e) => write_reply(fd, unique, Some(Self::err_for_anyhow(&e)), &[]),
                }
            }
            FUSE_READDIR | FUSE_READDIRPLUS => {
                self.stats.readdirs.fetch_add(1, Ordering::Relaxed);
                let Ok((read_in, _)) = FuseReadIn::ref_from_prefix(body) else {
                    write_reply(fd, unique, Some(Errno::INVAL), &[]);
                    return;
                };
                let offset = read_in.offset.get() as usize;
                let max_size = read_in.size.get() as usize;
                let Some(dir_nid) = self.erofs.nid_from_fuse_ino(nodeid) else {
                    write_reply(fd, unique, Some(Errno::NOENT), &[]);
                    return;
                };
                let entries = match self.erofs.read_dir_entries(dir_nid).await {
                    Ok(e) => e,
                    Err(e) => {
                        write_reply(fd, unique, Some(Self::err_for_anyhow(&e)), &[]);
                        return;
                    }
                };
                let mut out = Vec::with_capacity(max_size.min(65536));
                for (idx, ent) in entries.iter().enumerate().skip(offset) {
                    let next_off = (idx + 1) as u64;
                    let fuse_ino = self.erofs.fuse_ino_from_nid(ent.nid);
                    if opcode == FUSE_READDIR {
                        if !push_dirent(
                            &mut out,
                            max_size,
                            fuse_ino,
                            next_off,
                            ent.file_type,
                            &ent.name,
                        ) {
                            break;
                        }
                    } else {
                        let is_dot = ent.name == b"." || ent.name == b"..";
                        let entry_out = if is_dot {
                            FuseEntryOut::default()
                        } else {
                            match self.erofs.read_inode(ent.nid).await {
                                Ok(child) => {
                                    let eo = self.build_entry_out(&child);
                                    if let Some(t) = &self.tracer {
                                        t.record_lookup(nodeid, &ent.name, eo.nodeid.get());
                                    }
                                    eo
                                }
                                Err(e) => {
                                    write_reply(fd, unique, Some(Self::err_for_anyhow(&e)), &[]);
                                    return;
                                }
                            }
                        };
                        if !push_direntplus(
                            &mut out,
                            max_size,
                            entry_out,
                            fuse_ino,
                            next_off,
                            ent.file_type,
                            &ent.name,
                        ) {
                            break;
                        }
                    }
                }
                write_reply(fd, unique, None, &out);
            }
            FUSE_RELEASEDIR | FUSE_FLUSH => {
                write_reply(fd, unique, None, &[]);
            }
            FUSE_STATFS => {
                let st = FuseKstatfs {
                    blocks: U64::new(u64::from(self.erofs.blocks())),
                    bfree: U64::new(0),
                    bavail: U64::new(0),
                    files: U64::new(self.erofs.inos()),
                    ffree: U64::new(0),
                    bsize: U32::new(self.erofs.block_size() as u32),
                    namelen: U32::new(255),
                    frsize: U32::new(self.erofs.block_size() as u32),
                    padding: U32::new(0),
                    spare: [U32::new(0); 6],
                };
                write_reply(fd, unique, None, st.as_bytes());
            }
            FUSE_GETXATTR => {
                let Ok((gx_in, rest)) = FuseGetxattrIn::ref_from_prefix(body) else {
                    write_reply(fd, unique, Some(Errno::INVAL), &[]);
                    return;
                };
                let Ok(name_c) = CStr::from_bytes_until_nul(rest) else {
                    write_reply(fd, unique, Some(Errno::INVAL), &[]);
                    return;
                };
                let Some(nid) = self.erofs.nid_from_fuse_ino(nodeid) else {
                    write_reply(fd, unique, Some(Errno::NOENT), &[]);
                    return;
                };
                match self.erofs.read_inode(nid).await {
                    Ok(inode) => match inode.xattrs.get(name_c.to_bytes()) {
                        Some(val) => {
                            let max_len = gx_in.size.get() as usize;
                            if max_len == 0 {
                                let out = FuseGetxattrOut {
                                    size: U32::new(val.len() as u32),
                                    padding: U32::new(0),
                                };
                                write_reply(fd, unique, None, out.as_bytes());
                            } else if max_len < val.len() {
                                write_reply(fd, unique, Some(Errno::RANGE), &[]);
                            } else {
                                write_reply(fd, unique, None, val);
                            }
                        }
                        None => write_reply(fd, unique, Some(Errno::NODATA), &[]),
                    },
                    Err(e) => write_reply(fd, unique, Some(Self::err_for_anyhow(&e)), &[]),
                }
            }
            FUSE_LISTXATTR => {
                let Ok((gx_in, _)) = FuseGetxattrIn::ref_from_prefix(body) else {
                    write_reply(fd, unique, Some(Errno::INVAL), &[]);
                    return;
                };
                let Some(nid) = self.erofs.nid_from_fuse_ino(nodeid) else {
                    write_reply(fd, unique, Some(Errno::NOENT), &[]);
                    return;
                };
                match self.erofs.read_inode(nid).await {
                    Ok(inode) => {
                        let mut buf = Vec::new();
                        for name in inode.xattrs.keys() {
                            buf.extend_from_slice(name);
                            buf.push(0);
                        }
                        let max_len = gx_in.size.get() as usize;
                        if max_len == 0 {
                            let out = FuseGetxattrOut {
                                size: U32::new(buf.len() as u32),
                                padding: U32::new(0),
                            };
                            write_reply(fd, unique, None, out.as_bytes());
                        } else if max_len < buf.len() {
                            write_reply(fd, unique, Some(Errno::RANGE), &[]);
                        } else {
                            write_reply(fd, unique, None, &buf);
                        }
                    }
                    Err(e) => write_reply(fd, unique, Some(Self::err_for_anyhow(&e)), &[]),
                }
            }
            FUSE_WRITE | FUSE_SETATTR | FUSE_CREATE | FUSE_MKDIR | FUSE_UNLINK | FUSE_RMDIR
            | FUSE_RENAME | FUSE_RENAME2 | FUSE_LINK | FUSE_SYMLINK | FUSE_MKNOD
            | FUSE_SETXATTR | FUSE_REMOVEXATTR | FUSE_FALLOCATE | FUSE_COPY_FILE_RANGE => {
                write_reply(fd, unique, Some(Errno::ROFS), &[]);
            }
            FUSE_ACCESS | FUSE_LSEEK | FUSE_IOCTL | FUSE_POLL | FUSE_STATX | FUSE_FSYNC
            | FUSE_FSYNCDIR | FUSE_BMAP => {
                write_reply(fd, unique, Some(Errno::NOSYS), &[]);
            }
            _ => {
                write_reply(fd, unique, Some(Errno::NOSYS), &[]);
            }
        }
    }
}

/// Run the async Tokio `/dev/fuse` loop until `FUSE_DESTROY` or `ENODEV` unmount.
pub async fn serve_fuse_loop<P: ObjectProvider + 'static>(
    fs: Arc<CfsFuseFs<P>>,
    fuse_fd: OwnedFd,
    ready_fd: Option<OwnedFd>,
) -> Result<()> {
    fcntl_setfl(&fuse_fd, OFlags::NONBLOCK).context("setting O_NONBLOCK on /dev/fuse")?;
    let interest = Interest::READABLE | Interest::ERROR;
    let async_fd = Arc::new(
        AsyncFd::with_interest(fuse_fd, interest)
            .context("registering /dev/fuse with Tokio AsyncFd")?,
    );
    let sem = Arc::new(Semaphore::new(MAX_IN_FLIGHT_OPS));
    let mut join_set: JoinSet<()> = JoinSet::new();
    let mut ready_fd = ready_fd;

    loop {
        // Reap finished background tasks without blocking.
        while join_set.try_join_next().is_some() {}

        let mut req_buf = fs.pool.acquire(16 * 1024);
        let n = loop {
            let mut guard = async_fd
                .ready(interest)
                .await
                .context("waiting for /dev/fuse readiness")?;
            match guard.try_io(|inner| {
                fd_read(inner.get_ref(), req_buf.as_mut_slice()).map_err(std::io::Error::from)
            }) {
                Ok(Ok(n)) => break n,
                Ok(Err(e)) => {
                    let raw = e.raw_os_error().unwrap_or(0);
                    if raw == Errno::NODEV.raw_os_error() {
                        // Clean unmount completed.
                        while join_set.join_next().await.is_some() {}
                        if let Some(t) = &fs.tracer {
                            t.flush_and_close().await?;
                        }
                        return Ok(());
                    }
                    if raw == Errno::INTR.raw_os_error() {
                        continue;
                    }
                    return Err(e).context("reading from /dev/fuse");
                }
                Err(_would_block) => continue,
            }
        };
        if n < size_of::<FuseInHeader>() {
            continue;
        }
        req_buf.truncate(n);

        let Ok((hdr, body)) = FuseInHeader::ref_from_prefix(req_buf.as_slice()) else {
            continue;
        };
        let opcode = hdr.opcode.get();
        let unique = hdr.unique.get();

        if opcode == FUSE_INIT {
            let Ok((init_in, _)) = FuseInitIn::ref_from_prefix(body) else {
                write_reply(async_fd.get_ref().as_fd(), unique, Some(Errno::PROTO), &[]);
                continue;
            };
            let kernel_flags = init_in.flags.get();
            let want_flags = FUSE_ASYNC_READ
                | FUSE_DO_READDIRPLUS
                | FUSE_READDIRPLUS_AUTO
                | FUSE_PARALLEL_DIROPS
                | FUSE_MAX_PAGES
                | FUSE_CACHE_SYMLINKS;
            let reply = FuseInitOut {
                major: U32::new(FUSE_KERNEL_VERSION),
                minor: U32::new(init_in.minor.get().min(FUSE_KERNEL_MINOR_VERSION)),
                max_readahead: U32::new(init_in.max_readahead.get().min(MAX_READAHEAD)),
                flags: U32::new(kernel_flags & want_flags),
                max_background: U16::new(32),
                congestion_threshold: U16::new(24),
                max_write: U32::new(0),
                time_gran: U32::new(1),
                max_pages: U16::new(MAX_PAGES),
                map_alignment: U16::new(0),
                unused: [U32::new(0); 8],
            };
            write_reply(async_fd.get_ref().as_fd(), unique, None, reply.as_bytes());
            if let Some(rfd) = ready_fd.take() {
                let _ = fd_write(&rfd, b"ready\n");
            }
            continue;
        }

        if opcode == FUSE_DESTROY {
            write_reply(async_fd.get_ref().as_fd(), unique, None, &[]);
            while join_set.join_next().await.is_some() {}
            if let Some(t) = &fs.tracer {
                t.flush_and_close().await?;
            }
            return Ok(());
        }

        if opcode == FUSE_FORGET || opcode == FUSE_BATCH_FORGET {
            continue;
        }

        let permit = Arc::clone(&sem).acquire_owned().await?;
        let fs_c = Arc::clone(&fs);
        let fd_c = Arc::clone(&async_fd);
        join_set.spawn(async move {
            let _permit = permit;
            fs_c.handle_request(fd_c.get_ref(), req_buf.as_slice())
                .await;
        });
    }
}
