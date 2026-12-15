//! Low-level ioctl interfaces and kernel fs-verity helpers (`feature = "ioctl"`).

use std::fs::File;
use std::io::{self, ErrorKind, Seek};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};

pub use composefs_ioctls::fsverity::{EnableVerityError, MeasureVerityError};
use rustix::fs::{fchmod, fstat, open, openat, Mode, OFlags};
use rustix::io::Errno;
use rustix::process::geteuid;
use thiserror::Error;

use super::FsVerityHashValue;

fn proc_self_fd(fd: impl AsFd) -> String {
    format!("/proc/self/fd/{}", fd.as_fd().as_raw_fd())
}

/// Enable fs-verity on the target file without a signature.
pub(crate) fn fs_ioc_enable_verity<H: FsVerityHashValue>(
    fd: impl AsFd,
) -> Result<(), EnableVerityError> {
    composefs_ioctls::fsverity::fs_ioc_enable_verity(fd.as_fd(), H::ALGORITHM.kernel_id(), 4096)
}

/// Measure the fs-verity digest of the provided file descriptor.
pub(crate) fn fs_ioc_measure_verity<H: FsVerityHashValue>(
    fd: impl AsFd,
) -> Result<H, MeasureVerityError> {
    let kid = H::ALGORITHM.kernel_id();
    match kid {
        1 => {
            let digest: [u8; 32] =
                composefs_ioctls::fsverity::fs_ioc_measure_verity(fd.as_fd(), kid)?;
            Ok(H::read_from_bytes(&digest).expect("size mismatch"))
        }
        2 => {
            let digest: [u8; 64] =
                composefs_ioctls::fsverity::fs_ioc_measure_verity(fd.as_fd(), kid)?;
            Ok(H::read_from_bytes(&digest).expect("size mismatch"))
        }
        _ => unreachable!(),
    }
}

/// Error returned when checking or measuring kernel fs-verity against an expected digest.
#[derive(Error, Debug)]
pub enum CompareVerityError {
    /// Failed to measure the fs-verity digest.
    #[error("failed to read verity")]
    Measure(#[from] MeasureVerityError),
    /// The measured digest does not match the expected digest.
    #[error("Expected digest {expected} but found {found}")]
    DigestMismatch {
        /// The expected digest as a hex string.
        expected: String,
        /// The actual digest found as a hex string.
        found: String,
    },
}

/// Error returned by [`measure_or_enable_verity`].
#[derive(Error, Debug)]
pub enum EnableOrMeasureError {
    /// Failed measuring fs-verity on the file descriptor.
    #[error("{0}")]
    Measure(#[from] MeasureVerityError),
    /// Failed enabling fs-verity on the file descriptor.
    #[error("{0}")]
    Enable(#[from] EnableVerityError),
}

/// Returns `true` if `err` indicates the underlying filesystem or kernel lacks fs-verity enable support.
pub fn is_verity_unsupported_enable(err: &EnableVerityError) -> bool {
    match err {
        EnableVerityError::FilesystemNotSupported => true,
        EnableVerityError::Io(e) => matches!(
            e.raw_os_error(),
            Some(code)
                if code == Errno::INVAL.raw_os_error()
                    || code == Errno::NOSYS.raw_os_error()
                    || code == Errno::OPNOTSUPP.raw_os_error()
                    || code == Errno::NOTTY.raw_os_error()
                    || code == Errno::ROFS.raw_os_error()
        ),
        _ => false,
    }
}

/// Returns `true` if `err` indicates the underlying filesystem or kernel lacks fs-verity measurement support.
pub fn is_verity_unsupported_measure(err: &MeasureVerityError) -> bool {
    match err {
        MeasureVerityError::FilesystemNotSupported => true,
        MeasureVerityError::Io(e) => matches!(
            e.raw_os_error(),
            Some(code)
                if code == Errno::INVAL.raw_os_error()
                    || code == Errno::NOSYS.raw_os_error()
                    || code == Errno::OPNOTSUPP.raw_os_error()
                    || code == Errno::NOTTY.raw_os_error()
        ),
        _ => false,
    }
}

/// Enable fs-verity on the given read-only file descriptor (`FS_IOC_ENABLE_VERITY`).
pub fn enable_verity_raw<H: FsVerityHashValue>(fd: impl AsFd) -> Result<(), EnableVerityError> {
    fs_ioc_enable_verity::<H>(fd)
}

/// Enable fs-verity on the given file descriptor, retrying briefly on `ETXTBSY`.
pub fn enable_verity_with_retry<H: FsVerityHashValue>(
    fd: impl AsFd,
) -> Result<(), EnableVerityError> {
    let mut delay = Duration::from_millis(1);
    let deadline = Instant::now() + Duration::from_millis(200);
    loop {
        match enable_verity_raw::<H>(&fd) {
            Err(EnableVerityError::FileOpenedForWrite) if Instant::now() < deadline => {
                std::thread::sleep(delay);
                delay = (delay * 2).min(Duration::from_millis(20));
            }
            other => return other,
        }
    }
}

/// Enable fs-verity on `fd` (retrying on `ETXTBSY`). If the kernel returns
/// `PermissionDenied` on a read-only file owned by the current effective UID,
/// temporarily grants `0o200` to run `FS_IOC_ENABLE_VERITY` and restores/applies
/// `final_mode` (or the original mode when `final_mode` is `None`) afterwards.
/// If `final_mode` is `Some(m)` and the file differs from `m`, best-effort
/// `fchmod`s to `m` after sealing.
pub fn enable_verity_with_temp_write<H: FsVerityHashValue>(
    fd: impl AsFd,
    final_mode: Option<u32>,
) -> Result<(), EnableVerityError> {
    let st = fstat(&fd).map_err(|e| EnableVerityError::Io(io::Error::from(e)))?;
    let orig_mode = (st.st_mode as u32) & 0o7777;
    let target_mode = final_mode.unwrap_or(orig_mode);
    let is_owner = (st.st_uid as u32) == geteuid().as_raw();

    match enable_verity_with_retry::<H>(&fd) {
        Err(EnableVerityError::Io(ref io_err))
            if io_err.kind() == ErrorKind::PermissionDenied
                && is_owner
                && (orig_mode & 0o200) == 0 =>
        {
            if fchmod(&fd, Mode::from_raw_mode(orig_mode | 0o200)).is_ok() {
                let retry = enable_verity_with_retry::<H>(&fd);
                if matches!(retry, Ok(()) | Err(EnableVerityError::AlreadyEnabled)) {
                    if let Err(e) = fchmod(&fd, Mode::from_raw_mode(target_mode)) {
                        if !matches!(e, Errno::PERM | Errno::ACCESS | Errno::ROFS) {
                            return Err(EnableVerityError::Io(io::Error::from(e)));
                        }
                    }
                } else {
                    let _ = fchmod(&fd, Mode::from_raw_mode(orig_mode));
                }
                retry
            } else {
                enable_verity_with_retry::<H>(&fd)
            }
        }
        res @ (Ok(()) | Err(EnableVerityError::AlreadyEnabled)) => {
            if final_mode.is_some() && orig_mode != target_mode {
                let _ = fchmod(&fd, Mode::from_raw_mode(target_mode));
            }
            res
        }
        other => other,
    }
}

/// Enable fs-verity on `fd`, falling back to an `O_TMPFILE` copy under `dirfd`
/// if `fd` still has active writable file descriptors (`ETXTBSY`).
pub fn enable_verity_maybe_copy<H: FsVerityHashValue>(
    dirfd: impl AsFd,
    fd: BorrowedFd<'_>,
) -> Result<Option<OwnedFd>, EnableVerityError> {
    match enable_verity_with_retry::<H>(&fd) {
        Ok(()) => Ok(None),
        Err(EnableVerityError::FileOpenedForWrite) => {
            let fd = enable_verity_on_copy::<H>(dirfd, fd)?;
            Ok(Some(fd))
        }
        Err(other) => Err(other),
    }
}

fn enable_verity_on_copy<H: FsVerityHashValue>(
    dirfd: impl AsFd,
    fd: BorrowedFd<'_>,
) -> Result<OwnedFd, EnableVerityError> {
    let fd = fd.try_clone_to_owned().map_err(EnableVerityError::Io)?;
    let mut fd = File::from(fd);
    let mode = fd.metadata()?.permissions().mode();

    loop {
        fd.rewind().map_err(EnableVerityError::Io)?;

        let mut new_rw_fd = File::from(
            openat(
                &dirfd,
                ".",
                OFlags::CLOEXEC | OFlags::RDWR | OFlags::TMPFILE,
                mode.into(),
            )
            .map_err(|e| EnableVerityError::Io(e.into()))?,
        );

        io::copy(&mut fd, &mut new_rw_fd)?;
        let new_ro_fd = open(
            proc_self_fd(&new_rw_fd),
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| EnableVerityError::Io(e.into()))?;
        drop(new_rw_fd);
        if enable_verity_with_retry::<H>(&new_ro_fd).is_ok() {
            return Ok(new_ro_fd);
        }
    }
}

/// Measure kernel fs-verity digest on `fd` via `FS_IOC_MEASURE_VERITY`.
pub fn measure_verity<H: FsVerityHashValue>(fd: impl AsFd) -> Result<H, MeasureVerityError> {
    fs_ioc_measure_verity(fd)
}

/// Measure kernel fs-verity digest, returning `Ok(None)` when verity is missing or unsupported.
pub fn measure_verity_opt<H: FsVerityHashValue>(
    fd: impl AsFd,
) -> Result<Option<H>, MeasureVerityError> {
    match fs_ioc_measure_verity(fd) {
        Ok(result) => Ok(Some(result)),
        Err(MeasureVerityError::VerityMissing) => Ok(None),
        Err(e) if is_verity_unsupported_measure(&e) => Ok(None),
        Err(other) => Err(other),
    }
}

/// Measure kernel fs-verity if already enabled, otherwise enable it on the open
/// `O_RDONLY` fd (`enable_verity_with_retry`) and re-measure so the kernel guarantees
/// the file's integrity before use.
pub fn measure_or_enable_verity<H: FsVerityHashValue>(
    fd: impl AsFd,
) -> Result<H, EnableOrMeasureError> {
    match measure_verity::<H>(&fd) {
        Ok(digest) => Ok(digest),
        Err(MeasureVerityError::VerityMissing) => {
            match enable_verity_with_retry::<H>(&fd) {
                Ok(()) | Err(EnableVerityError::AlreadyEnabled) => {}
                Err(e) => return Err(EnableOrMeasureError::Enable(e)),
            }
            Ok(measure_verity::<H>(&fd)?)
        }
        Err(e) => Err(EnableOrMeasureError::Measure(e)),
    }
}

/// Measure kernel fs-verity digest and verify it matches `expected`.
pub fn ensure_verity_equal(
    fd: impl AsFd,
    expected: &impl FsVerityHashValue,
) -> Result<(), CompareVerityError> {
    let found = measure_verity(fd)?;
    if expected == &found {
        Ok(())
    } else {
        Err(CompareVerityError::DigestMismatch {
            expected: expected.to_hex(),
            found: found.to_hex(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;

    use tempfile::tempfile_in;

    use super::*;
    use crate::Sha256HashValue;

    #[test]
    fn test_measure_verity_opt() {
        let tf = tempfile::tempfile().unwrap();
        match fs_ioc_measure_verity::<Sha256HashValue>(&tf) {
            Err(MeasureVerityError::VerityMissing) => {}
            Err(MeasureVerityError::FilesystemNotSupported) => return,
            other => panic!("unexpected result: {other:?}"),
        }
    }

    #[test]
    fn test_measure_verity_not_supported() {
        if !std::path::Path::new("/dev/shm").exists() {
            return;
        }
        let tf = tempfile_in("/dev/shm").unwrap();
        assert!(matches!(
            fs_ioc_measure_verity::<Sha256HashValue>(&tf),
            Err(MeasureVerityError::FilesystemNotSupported)
        ));
    }

    #[test]
    fn test_fs_ioc_enable_verity_wrong_fs() {
        if !std::path::Path::new("/dev/shm").exists() {
            return;
        }
        let file = tempfile_in("/dev/shm").unwrap();
        let fd = OwnedFd::from(file);
        let err = fs_ioc_enable_verity::<Sha256HashValue>(&fd).unwrap_err();
        assert!(matches!(err, EnableVerityError::FilesystemNotSupported));
        assert_eq!(err.to_string(), "Filesystem does not support fs-verity");
    }
}
