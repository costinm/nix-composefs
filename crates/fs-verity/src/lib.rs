//! Linux fs-verity digest types, pure-Rust Merkle tree hashing, and optional
//! kernel `FS_IOC_*` ioctl helpers.
//!
//! Features:
//! - Default (`merkle`): [`digest`], [`FsVerityHasher`], [`FsVerityDigest`],
//!   [`compute_verity`], [`compute_verity_sha256`], [`compute_verity_from_fd`],
//!   [`compute_verity_from_reader`]. Zero kernel ioctls or `composefs-ioctls`.
//! - `ioctl` *(opt-in)*: `FS_IOC_ENABLE_VERITY` / `FS_IOC_MEASURE_VERITY`,
//!   temp-write-bit enable helper, and `.verity-ready` store provisioning/sync.
//!   Does not pull `sha2` unless `merkle` is also enabled.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::print_stdout, clippy::print_stderr))]

#[cfg(feature = "merkle")]
pub mod digest;
mod hashvalue;
#[cfg(feature = "ioctl")]
mod ioctl;
#[cfg(feature = "merkle")]
mod merkle;
#[cfg(feature = "ioctl")]
pub mod store;

pub use hashvalue::{
    digest_to_object_pathname, is_valid_sha256_hex, parse_object_pathname, parse_sha256_digest,
    parse_strict_object_pathname, Algorithm, AlgorithmParseError, FsVerityHashValue,
    Sha256HashValue, Sha512HashValue, DEFAULT_LG_BLOCKSIZE,
};
#[cfg(feature = "merkle")]
pub use hashvalue::FsVerityDigest;

#[cfg(feature = "ioctl")]
pub use ioctl::{
    enable_verity_maybe_copy, enable_verity_raw, enable_verity_with_retry,
    enable_verity_with_temp_write, ensure_verity_equal, is_verity_unsupported_enable,
    is_verity_unsupported_measure, measure_or_enable_verity, measure_verity, measure_verity_opt,
    CompareVerityError, EnableOrMeasureError, EnableVerityError, MeasureVerityError,
};
#[cfg(feature = "ioctl")]
pub use store::{
    enable_store_verity, enable_store_verity_full, provision_tree, StoreSyncStats,
};

#[cfg(feature = "merkle")]
pub use merkle::{
    compute_verity, compute_verity_from_fd, compute_verity_from_reader, compute_verity_sha256,
    FsVerityHasher,
};

/// Try `FS_IOC_MEASURE_VERITY`; fall back to in-process Merkle-tree computation
/// when the kernel reports that verity is absent or unsupported.
#[cfg(all(feature = "merkle", feature = "ioctl"))]
pub fn measure_verity_with_fallback<H: FsVerityDigest>(
    fd: impl std::os::fd::AsFd + std::io::Read,
) -> Result<H, MeasureVerityError> {
    match measure_verity_opt(&fd) {
        Ok(Some(digest)) => return Ok(digest),
        Ok(None) => {}
        Err(e) => return Err(e),
    }
    let (digest, _) = compute_verity_from_reader::<H>(fd).map_err(MeasureVerityError::Io)?;
    Ok(digest)
}

#[cfg(all(test, feature = "ioctl"))]
mod tests {
    use std::ffi::OsString;
    use std::fs::File;
    use std::io::Write;
    use std::os::fd::{AsFd, AsRawFd, OwnedFd};
    use std::path::PathBuf;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc, LazyLock,
    };
    use std::time::{Duration, Instant};

    use composefs_ioctls::test_utils_pub::CommandExt;
    use rustix::fs::{open, Mode, OFlags};
    use tempfile::{tempfile_in, TempDir};

    use super::*;

    fn proc_self_fd(fd: impl AsFd) -> String {
        format!("/proc/self/fd/{}", fd.as_fd().as_raw_fd())
    }

    static TMPDIR_ROOT: LazyLock<OsString> = LazyLock::new(|| {
        if let Some(path) = std::env::var_os("CFS_TEST_TMPDIR") {
            path
        } else if let Some(home) = std::env::var_os("HOME") {
            let tmp = PathBuf::from(home).join(".var/tmp");
            if std::fs::create_dir_all(&tmp).is_ok() {
                tmp.into()
            } else {
                std::env::temp_dir().into_os_string()
            }
        } else {
            std::env::temp_dir().into_os_string()
        }
    });

    fn tempdir() -> TempDir {
        TempDir::with_prefix_in("fs-verity-test-", TMPDIR_ROOT.as_os_str()).unwrap()
    }

    static TEMPDIR: LazyLock<TempDir> = LazyLock::new(tempdir);
    static TD_FD: LazyLock<File> = LazyLock::new(|| File::open(TEMPDIR.path()).unwrap());

    fn tempfile() -> File {
        tempfile_in(TEMPDIR.path()).unwrap()
    }

    fn rdonly_file_with(data: &[u8]) -> OwnedFd {
        let mut file = tempfile();
        file.write_all(data).unwrap();
        file.sync_data().unwrap();
        let fd = open(
            proc_self_fd(&file),
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        drop(file);
        fd
    }

    fn empty_file_in_tmpdir(flags: OFlags, mode: Mode) -> (TempDir, OwnedFd) {
        let tmpdir = tempdir();
        let path = tmpdir.path().join("empty");
        let fd = open(path, OFlags::CLOEXEC | OFlags::CREATE | flags, mode).unwrap();
        (tmpdir, fd)
    }

    fn tempdir_supports_verity() -> bool {
        let tf = rdonly_file_with(b"verity-probe");
        !matches!(
            enable_verity_with_retry::<Sha256HashValue>(&tf),
            Err(EnableVerityError::FilesystemNotSupported)
        )
    }

    #[test]
    fn test_verity_missing() {
        if !tempdir_supports_verity() {
            return;
        }
        let tf = rdonly_file_with(b"");

        assert!(matches!(
            measure_verity::<Sha256HashValue>(&tf).unwrap_err(),
            MeasureVerityError::VerityMissing
        ));
        assert!(measure_verity_opt::<Sha256HashValue>(&tf)
            .unwrap()
            .is_none());
        assert!(matches!(
            ensure_verity_equal(&tf, &Sha256HashValue::EMPTY).unwrap_err(),
            CompareVerityError::Measure(MeasureVerityError::VerityMissing)
        ));
    }

    #[test]
    fn test_verity_simple() {
        if !tempdir_supports_verity() {
            return;
        }
        let tf = rdonly_file_with(b"hello world");

        let tf = enable_verity_maybe_copy::<Sha256HashValue>(&*TD_FD, tf.as_fd())
            .unwrap()
            .unwrap_or(tf);

        assert!(matches!(
            enable_verity_maybe_copy::<Sha256HashValue>(&*TD_FD, tf.as_fd()).unwrap_err(),
            EnableVerityError::AlreadyEnabled
        ));

        assert_eq!(
            measure_verity::<Sha256HashValue>(&tf).unwrap().to_hex(),
            "1e2eaa4202d750a41174ee454970b92c1bc2f925b1e35076d8c7d5f56362ba64"
        );
        assert_eq!(
            measure_verity_opt::<Sha256HashValue>(&tf)
                .unwrap()
                .unwrap()
                .to_hex(),
            "1e2eaa4202d750a41174ee454970b92c1bc2f925b1e35076d8c7d5f56362ba64"
        );
    }

    #[test]
    fn test_verity_temp_write() {
        if !tempdir_supports_verity() {
            return;
        }
        use rustix::fs::{fchmod, fstat};
        let dir = tempdir();
        let path = dir.path().join("ro");
        std::fs::write(&path, b"hello world").unwrap();
        let rw = File::open(&path).unwrap();
        fchmod(&rw, Mode::from_raw_mode(0o444)).unwrap();
        drop(rw);
        let ro = File::open(&path).unwrap();
        enable_verity_with_temp_write::<Sha256HashValue>(&ro, Some(0o444)).unwrap();
        assert_eq!(fstat(&ro).unwrap().st_mode as u32 & 0o777, 0o444);
        assert_eq!(
            measure_verity::<Sha256HashValue>(&ro).unwrap().to_hex(),
            "1e2eaa4202d750a41174ee454970b92c1bc2f925b1e35076d8c7d5f56362ba64"
        );
    }

    #[test]
    fn test_verity_forking() {
        if !tempdir_supports_verity() {
            return;
        }
        const DELAY_MIN: u64 = 0;
        const DELAY_MAX: u64 = 10;
        const SUCCESS_LIMIT: u32 = 100;
        const TIMEOUT: Duration = Duration::from_secs(10);
        let start = Instant::now();

        let cpus = std::thread::available_parallelism().unwrap();
        let threads = (cpus.get() >> 1).max(1);
        let stop = Arc::new(AtomicBool::new(false));
        let mut jhs = Vec::new();

        for i in 0..threads {
            let stop_flag = Arc::clone(&stop);
            let jh = std::thread::spawn(move || {
                let mut state = (i as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
                while !stop_flag.load(Ordering::Relaxed) {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    let delay = DELAY_MIN + (state % (DELAY_MAX - DELAY_MIN + 1));
                    std::process::Command::new("true")
                        .pre_exec_sleep(Duration::from_millis(delay))
                        .status()
                        .unwrap();
                }
            });
            jhs.push(jh);
        }

        let w1 = std::thread::spawn(move || {
            let mut successes = 0;
            while start.elapsed() <= TIMEOUT && successes < SUCCESS_LIMIT {
                let ro_fd = rdonly_file_with(b"hello world");
                if enable_verity_raw::<Sha256HashValue>(&ro_fd).is_ok() {
                    successes += 1;
                }
            }
        });
        let w2 = std::thread::spawn(move || {
            let mut successes = 0;
            while start.elapsed() <= TIMEOUT && successes < SUCCESS_LIMIT {
                let ro_fd = rdonly_file_with(b"hello world");
                if enable_verity_with_retry::<Sha256HashValue>(&ro_fd).is_ok() {
                    successes += 1;
                }
            }
        });
        let w3 = std::thread::spawn(move || {
            let mut orig = 0;
            let mut copy = 0;
            while start.elapsed() <= TIMEOUT && (orig + copy) < SUCCESS_LIMIT {
                let ro_fd = rdonly_file_with(b"Hello world");
                if enable_verity_maybe_copy::<Sha256HashValue>(&*TD_FD, ro_fd.as_fd())
                    .unwrap()
                    .is_some()
                {
                    copy += 1;
                } else {
                    orig += 1;
                }
            }
            assert!(orig > 0 || copy > 0);
        });

        w1.join().unwrap();
        w2.join().unwrap();
        w3.join().unwrap();
        stop.store(true, Ordering::Relaxed);
        for jh in jhs {
            jh.join().unwrap();
        }
    }

    #[test]
    fn test_verity_error_noverity() {
        if !std::path::Path::new("/dev/shm").exists() {
            return;
        }
        let tf = tempfile_in("/dev/shm").unwrap();

        assert!(matches!(
            enable_verity_with_retry::<Sha256HashValue>(&tf).unwrap_err(),
            EnableVerityError::FilesystemNotSupported
        ));
        assert!(matches!(
            measure_verity::<Sha256HashValue>(&tf).unwrap_err(),
            MeasureVerityError::FilesystemNotSupported
        ));
        assert!(measure_verity_opt::<Sha256HashValue>(&tf)
            .unwrap()
            .is_none());
        assert!(matches!(
            ensure_verity_equal(&tf, &Sha256HashValue::EMPTY).unwrap_err(),
            CompareVerityError::Measure(MeasureVerityError::FilesystemNotSupported)
        ));
    }

    #[test]
    fn test_verity_wrongdigest_sha512_sha256() {
        if !tempdir_supports_verity() {
            return;
        }
        let tf = rdonly_file_with(b"hello world");
        let tf = enable_verity_maybe_copy::<Sha512HashValue>(&*TD_FD, tf.as_fd())
            .unwrap()
            .unwrap_or(tf);

        assert!(matches!(
            measure_verity::<Sha256HashValue>(&tf).unwrap_err(),
            MeasureVerityError::InvalidDigestSize { .. }
        ));
        assert!(matches!(
            measure_verity_opt::<Sha256HashValue>(&tf).unwrap_err(),
            MeasureVerityError::InvalidDigestSize { .. }
        ));
        assert!(matches!(
            ensure_verity_equal(&tf, &Sha256HashValue::EMPTY).unwrap_err(),
            CompareVerityError::Measure(MeasureVerityError::InvalidDigestSize { .. })
        ));
    }

    #[test]
    fn test_verity_wrongdigest_sha256_sha512() {
        if !tempdir_supports_verity() {
            return;
        }
        let tf = rdonly_file_with(b"hello world");
        let tf = enable_verity_maybe_copy::<Sha256HashValue>(&*TD_FD, tf.as_fd())
            .unwrap()
            .unwrap_or(tf);

        assert!(matches!(
            measure_verity::<Sha512HashValue>(&tf).unwrap_err(),
            MeasureVerityError::InvalidDigestAlgorithm { .. }
        ));
        assert!(matches!(
            measure_verity_opt::<Sha512HashValue>(&tf).unwrap_err(),
            MeasureVerityError::InvalidDigestAlgorithm { .. }
        ));
        assert!(matches!(
            ensure_verity_equal(&tf, &Sha512HashValue::EMPTY).unwrap_err(),
            CompareVerityError::Measure(MeasureVerityError::InvalidDigestAlgorithm { .. })
        ));
    }

    #[cfg(feature = "merkle")]
    #[test]
    fn crosscheck_interesting_cases() {
        use std::collections::BTreeSet;

        if !tempdir_supports_verity() {
            return;
        }
        let mut cases = BTreeSet::new();
        for arity in [32isize, 64] {
            for layer3 in [-1, 0, 1] {
                for layer2 in [-1, 0, 1] {
                    for layer1 in [-1, 0, 1] {
                        for layer0 in [-1, 0, 1] {
                            let candidate = layer3 * (arity * arity * arity)
                                + layer2 * (arity * arity)
                                + layer1 * arity
                                + layer0;
                            if let Ok(size) = usize::try_from(candidate) {
                                cases.insert(size);
                            }
                        }
                    }
                }
            }
        }

        fn assert_kernel_equal<H: FsVerityHashValue>(data: &[u8], expected: H) {
            let fd = rdonly_file_with(data);
            let fd = enable_verity_maybe_copy::<H>(&*TD_FD, fd.as_fd())
                .unwrap()
                .unwrap_or(fd);
            ensure_verity_equal(&fd, &expected).unwrap();
        }

        for size in cases {
            let data = vec![0x5a; size];
            assert_kernel_equal(&data, compute_verity::<Sha256HashValue>(&data));
            assert_kernel_equal(&data, compute_verity::<Sha512HashValue>(&data));
        }
    }

    #[test]
    fn test_enable_verity_maybe_copy_without_copy() {
        if !tempdir_supports_verity() {
            return;
        }
        let (tempdir, fd) = empty_file_in_tmpdir(OFlags::RDONLY, 0o644.into());
        let tempdir_fd = File::open(tempdir.path()).unwrap();
        let fd = enable_verity_maybe_copy::<Sha256HashValue>(&tempdir_fd, fd.as_fd()).unwrap();
        assert!(fd.is_none());
    }

    #[test]
    fn test_enable_verity_maybe_copy_with_copy() {
        if !tempdir_supports_verity() {
            return;
        }
        let (tempdir, fd) = empty_file_in_tmpdir(OFlags::RDWR, 0o644.into());
        let tempdir_fd = File::open(tempdir.path()).unwrap();
        let mut fd = File::from(fd);
        let _ = fd.write(b"hello world").unwrap();
        let fd = enable_verity_maybe_copy::<Sha256HashValue>(&tempdir_fd, fd.as_fd())
            .unwrap()
            .unwrap();

        assert!(ensure_verity_equal(
            fd,
            &Sha256HashValue::from_hex(
                "1e2eaa4202d750a41174ee454970b92c1bc2f925b1e35076d8c7d5f56362ba64",
            )
            .unwrap(),
        )
        .is_ok());
    }
}
