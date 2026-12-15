//! Minimal Linux >= 6.15 new-mount-API primitives for EROFS and composefs overlays.
//!
//! Uses direct file-backed EROFS mounting (`source=/proc/self/fd/<fd>`) and
//! detached overlay layers (`lowerdir+` / `datadir+`) via `fsopen` / `fsconfig` /
//! `fsmount` / `move_mount` with a single dependency (`rustix`).

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::print_stdout, clippy::print_stderr))]

use std::fs;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};

use rustix::fs::CWD;
use rustix::io::Errno;
use rustix::mount::{
    fsconfig_create, fsconfig_set_fd, fsconfig_set_flag, fsconfig_set_string, fsmount, fsopen,
    move_mount, unmount, FsMountFlags, FsOpenFlags, MountAttrFlags, MoveMountFlags, UnmountFlags,
};

fn proc_self_fd(fd: impl AsFd) -> String {
    format!("/proc/self/fd/{}", fd.as_fd().as_raw_fd())
}

/// Handle to an open kernel filesystem configuration context created via `fsopen`.
#[derive(Debug)]
pub struct FsHandle {
    /// Underlying file descriptor returned by `fsopen`.
    pub fd: OwnedFd,
}

impl FsHandle {
    /// Open a new kernel filesystem configuration context for `fstype`.
    pub fn open(fstype: &str) -> io::Result<Self> {
        let fd = fsopen(fstype, FsOpenFlags::FSOPEN_CLOEXEC).map_err(io::Error::from)?;
        Ok(Self { fd })
    }

    /// Borrow the underlying filesystem context file descriptor.
    pub fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    /// Drain kernel diagnostic messages buffered on this `fsopen` context.
    pub fn read_diagnostics(&self) -> String {
        let mut out = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            match rustix::io::read(&self.fd, &mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let msg = String::from_utf8_lossy(&buf[..n]);
                    let trimmed = msg.trim();
                    if !trimmed.is_empty() {
                        out.push(trimmed.to_owned());
                    }
                }
            }
        }
        out.join("; ")
    }

    /// Build an `io::Error` for `err` enriched with `ctx` and any kernel diagnostics.
    pub fn into_io_error(&self, ctx: &str, err: Errno) -> io::Error {
        if err == Errno::NOSYS {
            return io::Error::from(err);
        }
        let diag = self.read_diagnostics();
        let kind = io::Error::from(err).kind();
        if diag.is_empty() {
            io::Error::new(kind, format!("{ctx}: {err}"))
        } else {
            io::Error::new(kind, format!("{ctx}: {err}: {diag}"))
        }
    }

    /// Set a boolean flag option via `fsconfig(FSCONFIG_SET_FLAG)`.
    pub fn set_flag(&self, key: &str) -> io::Result<()> {
        fsconfig_set_flag(self.as_fd(), key)
            .map_err(|e| self.into_io_error(&format!("setting mount flag {key:?}"), e))
    }

    /// Set a string option via `fsconfig(FSCONFIG_SET_STRING)`.
    pub fn set_string(&self, key: &str, val: &str) -> io::Result<()> {
        fsconfig_set_string(self.as_fd(), key, val)
            .map_err(|e| self.into_io_error(&format!("setting mount option {key:?}={val:?}"), e))
    }

    /// Set a file-descriptor mount option via `fsconfig(FSCONFIG_SET_FD)`.
    pub fn set_fd(&self, key: &str, fd: BorrowedFd<'_>) -> io::Result<()> {
        fsconfig_set_fd(self.as_fd(), key, fd)
            .map_err(|e| self.into_io_error(&format!("setting mount fd {key:?}"), e))
    }
}

impl AsFd for FsHandle {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

/// Create a detached read-only EROFS mount directly from an open image file descriptor.
pub fn erofs_mount(image: OwnedFd) -> io::Result<OwnedFd> {
    let erofs = FsHandle::open("erofs")?;
    erofs.set_flag("ro")?;
    erofs.set_string("source", &proc_self_fd(&image))?;
    fsconfig_create(erofs.as_fd())
        .map_err(|e| erofs.into_io_error("creating erofs mount", e))?;
    fsmount(
        erofs.as_fd(),
        FsMountFlags::FSMOUNT_CLOEXEC,
        MountAttrFlags::empty(),
    )
    .map_err(|e| erofs.into_io_error("fsmount(erofs)", e))
}

/// Controls fs-verity enforcement on overlayfs backing objects.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum VerityRequirement {
    /// Do not require fs-verity on backing objects.
    #[default]
    Disabled,
    /// Require fs-verity (`verity=require`); fail if unsupported.
    Required,
    /// Enable `verity=require` when supported by the running kernel.
    Try,
}

/// Options controlling how [`composefs_fsmount`] and [`mount_composefs_at`]
/// configure the overlay mount.
#[derive(Debug, Default)]
#[non_exhaustive]
pub struct MountOptions {
    upperdirs: Option<(OwnedFd, OwnedFd)>,
    read_write: bool,
    xino_auto: bool,
}

impl MountOptions {
    /// Attach an overlayfs `(upperdir, workdir)` pair.
    pub fn set_overlay(&mut self, upperdir: OwnedFd, workdir: OwnedFd) -> &mut Self {
        self.upperdirs = Some((upperdir, workdir));
        self
    }

    /// Control whether the mounted composefs filesystem allows writes (when using an overlay).
    pub fn set_read_write(&mut self, read_write: bool) -> &mut Self {
        self.read_write = read_write;
        self
    }

    /// Enable or disable `xino=auto` on the overlay mount.
    pub fn set_xino_auto(&mut self, xino_auto: bool) -> &mut Self {
        self.xino_auto = xino_auto;
        self
    }

    /// Returns `true` if an overlay `(upperdir, workdir)` pair is configured.
    pub fn has_overlay(&self) -> bool {
        self.upperdirs.is_some()
    }

    /// Returns `true` if the mount will be created read-write.
    pub fn read_write(&self) -> bool {
        self.read_write
    }

    /// Returns `true` if `xino=auto` is enabled on the overlay mount.
    pub fn xino_auto(&self) -> bool {
        self.xino_auto
    }

    /// Consume options and return the configured `(upperdir, workdir)` fds if any.
    pub fn into_overlay(self) -> Option<(OwnedFd, OwnedFd)> {
        self.upperdirs
    }
}

fn configure_overlay_common(
    ovl: &FsHandle,
    name: &str,
    verity: VerityRequirement,
    xino_auto: bool,
) -> io::Result<()> {
    ovl.set_string("source", &format!("composefs:{name}"))?;
    ovl.set_string("metacopy", "on")?;
    ovl.set_string("redirect_dir", "on")?;
    if xino_auto {
        ovl.set_string("xino", "auto")?;
    }
    match verity {
        VerityRequirement::Disabled => {}
        VerityRequirement::Required => {
            ovl.set_string("verity", "require")?;
        }
        VerityRequirement::Try => match fsconfig_set_string(ovl.as_fd(), "verity", "require") {
            Ok(()) | Err(Errno::INVAL | Errno::NOSYS) => {}
            Err(e) => return Err(ovl.into_io_error("setting mount option \"verity\"=\"require\"", e)),
        },
    }
    Ok(())
}

/// Create a detached composefs mount (EROFS metadata image layered over `basedirs`).
///
/// Uses Linux >= 6.15 detached `lowerdir+` / `datadir+` overlayfs layers.
pub fn composefs_fsmount(
    image: OwnedFd,
    name: &str,
    basedirs: &[BorrowedFd<'_>],
    verity: VerityRequirement,
    options: &MountOptions,
) -> io::Result<OwnedFd> {
    let erofs_mnt = erofs_mount(image)?;
    let mount_attr = if options.read_write {
        MountAttrFlags::empty()
    } else {
        MountAttrFlags::MOUNT_ATTR_RDONLY
    };

    let ovl = FsHandle::open("overlay")?;
    configure_overlay_common(&ovl, name, verity, options.xino_auto)?;
    ovl.set_fd("lowerdir+", erofs_mnt.as_fd())?;
    for basedir in basedirs {
        ovl.set_fd("datadir+", *basedir)?;
    }
    if let Some((upper, work)) = &options.upperdirs {
        ovl.set_fd("upperdir", upper.as_fd())?;
        ovl.set_fd("workdir", work.as_fd())?;
    }

    fsconfig_create(ovl.as_fd())
        .map_err(|e| ovl.into_io_error("creating overlay mount", e))?;
    fsmount(ovl.as_fd(), FsMountFlags::FSMOUNT_CLOEXEC, mount_attr)
        .map_err(|e| ovl.into_io_error("fsmount(overlay)", e))
}

/// Attach a detached mount fd returned by [`erofs_mount`] or [`composefs_fsmount`]
/// onto `dirfd`/`path`.
pub fn mount_at(
    fs_fd: impl AsFd,
    dirfd: impl AsFd,
    path: impl rustix::path::Arg,
) -> rustix::io::Result<()> {
    move_mount(
        fs_fd.as_fd(),
        "",
        dirfd.as_fd(),
        path,
        MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH,
    )
}

fn ensure_and_move_mount(mnt_fd: OwnedFd, target: &Path) -> io::Result<PathBuf> {
    fs::create_dir_all(target)?;
    let canon = target.canonicalize()?;
    mount_at(mnt_fd, CWD, &canon).map_err(io::Error::from)?;
    Ok(canon)
}

/// Mount an EROFS image directly at `target`, creating `target` if needed, and
/// returning the canonical mountpoint path.
pub fn mount_erofs_at(image: OwnedFd, target: &Path) -> io::Result<PathBuf> {
    let mnt = erofs_mount(image)?;
    ensure_and_move_mount(mnt, target)
}

/// Mount a composefs overlay at `target`, creating `target` if needed, and
/// returning the canonical mountpoint path.
pub fn mount_composefs_at(
    image: OwnedFd,
    name: &str,
    basedirs: &[BorrowedFd<'_>],
    verity: VerityRequirement,
    options: &MountOptions,
    target: &Path,
) -> io::Result<PathBuf> {
    let mnt = composefs_fsmount(image, name, basedirs, verity, options)?;
    ensure_and_move_mount(mnt, target)
}

/// Unmount `path` (with optional `MNT_DETACH` lazy detach).
pub fn unmount_path(path: &Path, lazy: bool) -> rustix::io::Result<()> {
    let flags = if lazy {
        UnmountFlags::DETACH
    } else {
        UnmountFlags::empty()
    };
    unmount(path, flags)
}
