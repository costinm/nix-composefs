//! Isolated read-only `mmap` wrapper over `rustix::mm` (zero `libc`) plus a safe
//! `rustix::io::pread` source for backing data files and `--no-mmap` mode.
//!
//! This is the only module in `cfs-fuse` permitted to use `unsafe`.

#[allow(unsafe_code)]
mod imp {
    use core::ffi::c_void;
    use core::ptr::NonNull;
    use std::io;
    use std::os::fd::BorrowedFd;

    use rustix::mm::{madvise, mmap, munmap, Advice, MapFlags, ProtFlags};

    /// Immutable `PROT_READ | MAP_PRIVATE` file mapping backed directly by Linux syscalls.
    pub struct ReadOnlyMmap {
        ptr: NonNull<c_void>,
        len: usize,
    }

    // Safety: mapping is strictly read-only (`PROT_READ | MAP_PRIVATE`) and never mutated
    // through this handle.
    unsafe impl Send for ReadOnlyMmap {}
    unsafe impl Sync for ReadOnlyMmap {}

    impl core::fmt::Debug for ReadOnlyMmap {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("ReadOnlyMmap")
                .field("len", &self.len)
                .finish()
        }
    }

    impl ReadOnlyMmap {
        /// Map `len` bytes starting at offset 0 of `fd` read-only.
        ///
        /// Handles `len == 0` without issuing an `mmap` syscall.
        pub fn from_file(fd: BorrowedFd<'_>, len: usize, random: bool) -> io::Result<Self> {
            if len == 0 {
                return Ok(Self {
                    ptr: NonNull::dangling(),
                    len: 0,
                });
            }
            // Safety: null address lets kernel pick an aligned mapping; fd is valid and open
            // for reading; mapping is private and read-only.
            let raw = unsafe {
                mmap(
                    core::ptr::null_mut(),
                    len,
                    ProtFlags::READ,
                    MapFlags::PRIVATE,
                    fd,
                    0,
                )
            }
            .map_err(io::Error::from)?;
            let ptr = NonNull::new(raw)
                .ok_or_else(|| io::Error::other("mmap returned null pointer"))?;
            if random {
                // Best-effort hint for EROFS / `.sverity` random page access.
                let _ = unsafe { madvise(ptr.as_ptr(), len, Advice::Random) };
            }
            Ok(Self { ptr, len })
        }

        /// Borrow the mapped region as a byte slice.
        #[inline]
        pub fn as_slice(&self) -> &[u8] {
            if self.len == 0 {
                return &[];
            }
            // Safety: `ptr` is valid for `len` readable bytes until `Drop` calls `munmap`.
            // Note: external truncation of a mapped file can raise SIGBUS at the OS level;
            // callers copy bytes into a pooled buffer before hashing to avoid TOCTOU races.
            unsafe { core::slice::from_raw_parts(self.ptr.as_ptr().cast::<u8>(), self.len) }
        }

        /// Mapped length in bytes.
        #[inline]
        pub fn len(&self) -> usize {
            self.len
        }

        /// Returns `true` when the mapping is empty.
        #[inline]
        pub fn is_empty(&self) -> bool {
            self.len == 0
        }
    }

    impl Drop for ReadOnlyMmap {
        fn drop(&mut self) {
            if self.len > 0 {
                // Safety: `ptr` and `len` came directly from `rustix::mm::mmap` and are
                // unmapped exactly once on drop.
                let _ = unsafe { munmap(self.ptr.as_ptr(), self.len) };
            }
        }
    }
}

pub use imp::ReadOnlyMmap;

use std::os::fd::OwnedFd;
use std::sync::Arc;

use soft_verity::{AsyncByteSource, BufferPool, OwnedBuf, VerifyError};

/// Safe `pread`-backed byte source used for all backing data files and `--no-mmap` mode.
#[derive(Debug, Clone)]
pub struct PreAdSource {
    fd: Arc<OwnedFd>,
    len: u64,
}

impl PreAdSource {
    /// Wrap an already-open read-only file descriptor with its verified byte length.
    pub fn new(fd: OwnedFd, len: u64) -> Self {
        Self {
            fd: Arc::new(fd),
            len,
        }
    }

    /// Borrow the underlying file descriptor.
    #[inline]
    pub fn fd(&self) -> &OwnedFd {
        &self.fd
    }
}

fn read_mmap_into_pool<P: BufferPool>(
    map: &ReadOnlyMmap,
    offset: u64,
    len: usize,
    pool: &P,
) -> Result<P::Buf, VerifyError> {
    if len == 0 {
        return Ok(pool.acquire(0));
    }
    let slice = map.as_slice();
    let start = usize::try_from(offset).map_err(|_| VerifyError::Truncated {
        offset,
        expected: len,
        actual: 0,
    })?;
    let end = start.checked_add(len).ok_or(VerifyError::Truncated {
        offset,
        expected: len,
        actual: 0,
    })?;
    let data = slice.get(start..end).ok_or_else(|| VerifyError::Truncated {
        offset,
        expected: len,
        actual: slice.len().saturating_sub(start),
    })?;
    // Always copy into a pooled buffer before hashing so an external writer mutating the
    // mapped page cannot race between hash check and caller consumption (TOCTOU protection).
    let mut buf = pool.acquire(len);
    buf.as_mut_slice().copy_from_slice(data);
    Ok(buf)
}

impl<P: BufferPool> AsyncByteSource<P> for PreAdSource {
    #[inline]
    fn len(&self) -> u64 {
        self.len
    }

    async fn read_at<'a>(
        &'a self,
        offset: u64,
        len: usize,
        pool: &'a P,
    ) -> Result<P::Buf, VerifyError> {
        if len == 0 {
            return Ok(pool.acquire(0));
        }
        let end = offset.checked_add(len as u64).ok_or(VerifyError::Truncated {
            offset,
            expected: len,
            actual: 0,
        })?;
        if end > self.len {
            return Err(VerifyError::Truncated {
                offset,
                expected: len,
                actual: self.len.saturating_sub(offset) as usize,
            });
        }
        let mut buf = pool.acquire(len);
        let dst = buf.as_mut_slice();
        let mut done = 0usize;
        while done < len {
            let n = rustix::io::pread(&*self.fd, &mut dst[done..], offset + done as u64)
                .map_err(|e| VerifyError::Source(format!("pread failed at offset {}: {e}", offset + done as u64)))?;
            if n == 0 {
                return Err(VerifyError::Truncated {
                    offset: offset + done as u64,
                    expected: len - done,
                    actual: 0,
                });
            }
            done += n;
        }
        Ok(buf)
    }
}

/// Unified local byte source backed by either [`ReadOnlyMmap`] (`.cfs`/`.sverity`) or
/// [`PreAdSource`] (backing data files and `--no-mmap`).
#[derive(Debug, Clone)]
pub enum LocalByteSource {
    /// Read-only private `mmap`.
    Mmap(Arc<ReadOnlyMmap>),
    /// Positional `pread` against an open file descriptor.
    PreAd(PreAdSource),
}

impl<P: BufferPool> AsyncByteSource<P> for LocalByteSource {
    #[inline]
    fn len(&self) -> u64 {
        match self {
            Self::Mmap(m) => m.len() as u64,
            Self::PreAd(p) => AsyncByteSource::<P>::len(p),
        }
    }

    async fn read_at<'a>(
        &'a self,
        offset: u64,
        len: usize,
        pool: &'a P,
    ) -> Result<P::Buf, VerifyError> {
        match self {
            Self::Mmap(m) => read_mmap_into_pool(m, offset, len, pool),
            Self::PreAd(p) => AsyncByteSource::<P>::read_at(p, offset, len, pool).await,
        }
    }
}
