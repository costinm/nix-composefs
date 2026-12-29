//! Pure-Rust Linux FUSE v7.31+ wire protocol definitions, `fusermount3` spawner
//! (`socketpair` + `SCM_RIGHTS` via `rustix`, zero `unsafe`, zero `libc`), and
//! zero-copy `writev` reply helpers.

#![forbid(unsafe_code)]

use core::mem::{size_of, MaybeUninit};
use std::io::IoSlice;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::process::Command;

use anyhow::{bail, ensure, Context, Result};
use rustix::io::{fcntl_setfd, writev, Errno, FdFlags};
use rustix::net::{
    recvmsg, AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SocketFlags,
    SocketType,
};
use zerocopy::{
    little_endian::{I32, U16, U32, U64},
    FromBytes, Immutable, IntoBytes, KnownLayout,
};

pub const FUSE_KERNEL_VERSION: u32 = 7;
pub const FUSE_KERNEL_MINOR_VERSION: u32 = 31;
pub const FUSE_ROOT_ID: u64 = 1;

// Opcodes
pub const FUSE_LOOKUP: u32 = 1;
pub const FUSE_FORGET: u32 = 2;
pub const FUSE_GETATTR: u32 = 3;
pub const FUSE_SETATTR: u32 = 4;
pub const FUSE_READLINK: u32 = 5;
pub const FUSE_SYMLINK: u32 = 6;
pub const FUSE_MKNOD: u32 = 8;
pub const FUSE_MKDIR: u32 = 9;
pub const FUSE_UNLINK: u32 = 10;
pub const FUSE_RMDIR: u32 = 11;
pub const FUSE_RENAME: u32 = 12;
pub const FUSE_LINK: u32 = 13;
pub const FUSE_OPEN: u32 = 14;
pub const FUSE_READ: u32 = 15;
pub const FUSE_WRITE: u32 = 16;
pub const FUSE_STATFS: u32 = 17;
pub const FUSE_RELEASE: u32 = 18;
pub const FUSE_FSYNC: u32 = 20;
pub const FUSE_SETXATTR: u32 = 21;
pub const FUSE_GETXATTR: u32 = 22;
pub const FUSE_LISTXATTR: u32 = 23;
pub const FUSE_REMOVEXATTR: u32 = 24;
pub const FUSE_FLUSH: u32 = 25;
pub const FUSE_INIT: u32 = 26;
pub const FUSE_OPENDIR: u32 = 27;
pub const FUSE_READDIR: u32 = 28;
pub const FUSE_RELEASEDIR: u32 = 29;
pub const FUSE_FSYNCDIR: u32 = 30;
pub const FUSE_ACCESS: u32 = 34;
pub const FUSE_CREATE: u32 = 35;
pub const FUSE_BMAP: u32 = 37;
pub const FUSE_DESTROY: u32 = 38;
pub const FUSE_IOCTL: u32 = 39;
pub const FUSE_POLL: u32 = 40;
pub const FUSE_BATCH_FORGET: u32 = 42;
pub const FUSE_FALLOCATE: u32 = 43;
pub const FUSE_READDIRPLUS: u32 = 44;
pub const FUSE_RENAME2: u32 = 45;
pub const FUSE_LSEEK: u32 = 46;
pub const FUSE_COPY_FILE_RANGE: u32 = 47;
pub const FUSE_STATX: u32 = 52;

// FUSE_INIT capability flags
pub const FUSE_ASYNC_READ: u32 = 1 << 0;
pub const FUSE_DO_READDIRPLUS: u32 = 1 << 13;
pub const FUSE_READDIRPLUS_AUTO: u32 = 1 << 14;
pub const FUSE_PARALLEL_DIROPS: u32 = 1 << 18;
pub const FUSE_MAX_PAGES: u32 = 1 << 22;
pub const FUSE_CACHE_SYMLINKS: u32 = 1 << 23;

// FUSE_OPEN / FUSE_OPENDIR reply flags
pub const FOPEN_KEEP_CACHE: u32 = 1 << 1;
pub const FOPEN_CACHE_DIR: u32 = 1 << 3;
pub const FOPEN_NOFLUSH: u32 = 1 << 5;

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct FuseInHeader {
    pub len: U32,
    pub opcode: U32,
    pub unique: U64,
    pub nodeid: U64,
    pub uid: U32,
    pub gid: U32,
    pub pid: U32,
    pub padding: U32,
}
const _: () = assert!(size_of::<FuseInHeader>() == 40);

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct FuseOutHeader {
    pub len: U32,
    pub error: I32,
    pub unique: U64,
}
const _: () = assert!(size_of::<FuseOutHeader>() == 16);

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct FuseInitIn {
    pub major: U32,
    pub minor: U32,
    pub max_readahead: U32,
    pub flags: U32,
}
const _: () = assert!(size_of::<FuseInitIn>() == 16);

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct FuseInitOut {
    pub major: U32,
    pub minor: U32,
    pub max_readahead: U32,
    pub flags: U32,
    pub max_background: U16,
    pub congestion_threshold: U16,
    pub max_write: U32,
    pub time_gran: U32,
    pub max_pages: U16,
    pub map_alignment: U16,
    pub unused: [U32; 8],
}
const _: () = assert!(size_of::<FuseInitOut>() == 64);

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct FuseAttr {
    pub ino: U64,
    pub size: U64,
    pub blocks: U64,
    pub atime: U64,
    pub mtime: U64,
    pub ctime: U64,
    pub atimensec: U32,
    pub mtimensec: U32,
    pub ctimensec: U32,
    pub mode: U32,
    pub nlink: U32,
    pub uid: U32,
    pub gid: U32,
    pub rdev: U32,
    pub blksize: U32,
    pub flags: U32,
}
const _: () = assert!(size_of::<FuseAttr>() == 88);

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct FuseEntryOut {
    pub nodeid: U64,
    pub generation: U64,
    pub entry_valid: U64,
    pub attr_valid: U64,
    pub entry_valid_nsec: U32,
    pub attr_valid_nsec: U32,
    pub attr: FuseAttr,
}
const _: () = assert!(size_of::<FuseEntryOut>() == 128);

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct FuseAttrOut {
    pub attr_valid: U64,
    pub attr_valid_nsec: U32,
    pub dummy: U32,
    pub attr: FuseAttr,
}
const _: () = assert!(size_of::<FuseAttrOut>() == 104);

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct FuseOpenIn {
    pub flags: U32,
    pub open_flags: U32,
}
const _: () = assert!(size_of::<FuseOpenIn>() == 8);

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct FuseOpenOut {
    pub fh: U64,
    pub open_flags: U32,
    pub padding: U32,
}
const _: () = assert!(size_of::<FuseOpenOut>() == 16);

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct FuseReadIn {
    pub fh: U64,
    pub offset: U64,
    pub size: U32,
    pub read_flags: U32,
    pub lock_owner: U64,
    pub flags: U32,
    pub padding: U32,
}
const _: () = assert!(size_of::<FuseReadIn>() == 40);

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct FuseReleaseIn {
    pub fh: U64,
    pub flags: U32,
    pub release_flags: U32,
    pub lock_owner: U64,
}
const _: () = assert!(size_of::<FuseReleaseIn>() == 24);

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct FuseGetxattrIn {
    pub size: U32,
    pub padding: U32,
}
const _: () = assert!(size_of::<FuseGetxattrIn>() == 8);

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct FuseGetxattrOut {
    pub size: U32,
    pub padding: U32,
}
const _: () = assert!(size_of::<FuseGetxattrOut>() == 8);

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct FuseKstatfs {
    pub blocks: U64,
    pub bfree: U64,
    pub bavail: U64,
    pub files: U64,
    pub ffree: U64,
    pub bsize: U32,
    pub namelen: U32,
    pub frsize: U32,
    pub padding: U32,
    pub spare: [U32; 6],
}
const _: () = assert!(size_of::<FuseKstatfs>() == 80);

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct FuseDirent {
    pub ino: U64,
    pub off: U64,
    pub namelen: U32,
    pub typ: U32,
}
const _: () = assert!(size_of::<FuseDirent>() == 24);

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct FuseDirentplus {
    pub entry_out: FuseEntryOut,
    pub dirent: FuseDirent,
}
const _: () = assert!(size_of::<FuseDirentplus>() == 152);

/// Append a `FuseDirent` + name + 8-byte alignment padding into `out` if it fits in `max_size`.
pub fn push_dirent(
    out: &mut Vec<u8>,
    max_size: usize,
    ino: u64,
    off: u64,
    typ: u8,
    name: &[u8],
) -> bool {
    let raw_len = size_of::<FuseDirent>() + name.len();
    let padded_len = (raw_len + 7) & !7;
    if out.len() + padded_len > max_size {
        return false;
    }
    let d = FuseDirent {
        ino: U64::new(ino),
        off: U64::new(off),
        namelen: U32::new(name.len() as u32),
        typ: U32::new(u32::from(typ)),
    };
    out.extend_from_slice(d.as_bytes());
    out.extend_from_slice(name);
    let pad = padded_len - raw_len;
    if pad > 0 {
        out.resize(out.len() + pad, 0);
    }
    true
}

/// Append a `FuseDirentplus` + name + 8-byte alignment padding into `out` if it fits in `max_size`.
pub fn push_direntplus(
    out: &mut Vec<u8>,
    max_size: usize,
    entry_out: FuseEntryOut,
    ino: u64,
    off: u64,
    typ: u8,
    name: &[u8],
) -> bool {
    let raw_len = size_of::<FuseDirentplus>() + name.len();
    let padded_len = (raw_len + 7) & !7;
    if out.len() + padded_len > max_size {
        return false;
    }
    let dp = FuseDirentplus {
        entry_out,
        dirent: FuseDirent {
            ino: U64::new(ino),
            off: U64::new(off),
            namelen: U32::new(name.len() as u32),
            typ: U32::new(u32::from(typ)),
        },
    };
    out.extend_from_slice(dp.as_bytes());
    out.extend_from_slice(name);
    let pad = padded_len - raw_len;
    if pad > 0 {
        out.resize(out.len() + pad, 0);
    }
    true
}

/// Write a FUSE reply header + optional payload zero-copy via `writev`.
///
/// Silently ignores `ENOENT` (request interrupted/aborted by the kernel).
pub fn write_reply(fd: BorrowedFd<'_>, unique: u64, errno: Option<Errno>, payload: &[u8]) {
    let err_val = errno.map_or(0i32, |e| -e.raw_os_error());
    let total_len = (size_of::<FuseOutHeader>() + payload.len()) as u32;
    let hdr = FuseOutHeader {
        len: U32::new(total_len),
        error: I32::new(err_val),
        unique: U64::new(unique),
    };
    let res = if payload.is_empty() {
        writev(fd, &[IoSlice::new(hdr.as_bytes())])
    } else {
        writev(fd, &[IoSlice::new(hdr.as_bytes()), IoSlice::new(payload)])
    };
    if let Err(e) = res {
        if e != Errno::NOENT && e != Errno::NODEV {
            // Best-effort ignore on aborted/unmounted replies.
        }
    }
}

/// Mount an unprivileged read-only FUSE filesystem via `fusermount3` (fallback `fusermount`)
/// and receive the `/dev/fuse` `OwnedFd` over `SCM_RIGHTS`.
pub fn mount_fusermount3(mountpoint: &Path, fsname: &str) -> Result<OwnedFd> {
    ensure!(
        mountpoint.is_dir(),
        "mountpoint {:?} does not exist or is not a directory",
        mountpoint
    );
    let safe_name: String = fsname
        .chars()
        .filter(|c| !matches!(c, ',' | '\0' | '\n' | '\r'))
        .collect();
    let opts = format!("ro,fsname=cfs:{safe_name},subtype=cfs,default_permissions");

    let (parent_sock, child_sock) = rustix::net::socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .or_else(|_| {
        rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            None,
        )
    })
    .context("creating UNIX socketpair for fusermount3")?;

    // Clear CLOEXEC on child end so fusermount3 inherits `_FUSE_COMMFD`.
    fcntl_setfd(&child_sock, FdFlags::empty()).context("clearing CLOEXEC on _FUSE_COMMFD")?;

    let mut last_err = None;
    let mut child_opt = None;
    for bin in ["fusermount3", "fusermount"] {
        match Command::new(bin)
            .env("_FUSE_COMMFD", child_sock.as_raw_fd().to_string())
            .args(["-o", &opts, "--"])
            .arg(mountpoint)
            .spawn()
        {
            Ok(c) => {
                child_opt = Some((bin, c));
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    drop(child_sock);
    let Some((bin, mut child)) = child_opt else {
        return Err(anyhow::Error::new(last_err.expect("spawn error")))
            .context("spawning fusermount3 (or fusermount)");
    };

    let mut data_buf = [0u8; 16];
    let mut cmsg_space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut ancillary = RecvAncillaryBuffer::new(&mut cmsg_space);
    let mut iov = [std::io::IoSliceMut::new(&mut data_buf)];
    let recv_res = recvmsg(&parent_sock, &mut iov, &mut ancillary, RecvFlags::CMSG_CLOEXEC);

    let status = child
        .wait()
        .with_context(|| format!("waiting for {bin}"))?;
    if !status.success() {
        bail!("{bin} failed mounting {:?} (exit status: {status})", mountpoint);
    }
    recv_res.with_context(|| format!("receiving /dev/fuse fd from {bin}"))?;

    let mut fuse_fd: Option<OwnedFd> = None;
    for msg in ancillary.drain() {
        if let RecvAncillaryMessage::ScmRights(fds) = msg {
            for fd in fds {
                if fuse_fd.is_none() {
                    fuse_fd = Some(fd);
                }
            }
        }
    }
    fuse_fd.with_context(|| format!("{bin} succeeded but did not pass a /dev/fuse fd"))
}

/// Unmount a FUSE mountpoint via `fusermount3 -u` (fallback `fusermount -u`).
pub fn unmount_fusermount3(mountpoint: &Path, lazy: bool) -> Result<()> {
    let mut last_err = None;
    for bin in ["fusermount3", "fusermount"] {
        let mut cmd = Command::new(bin);
        cmd.arg("-u");
        if lazy {
            cmd.arg("-z");
        }
        cmd.arg("--").arg(mountpoint);
        match cmd.status() {
            Ok(status) => {
                if status.success() {
                    return Ok(());
                }
                bail!("{bin} -u failed for {:?} (exit status: {status})", mountpoint);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => last_err = Some(e),
            Err(e) => return Err(e).with_context(|| format!("running {bin} -u")),
        }
    }
    Err(anyhow::Error::new(
        last_err.unwrap_or_else(|| std::io::Error::from_raw_os_error(2)),
    ))
    .context("neither fusermount3 nor fusermount found in PATH")
}
