//! # composefs: Kernel EROFS metadata images and fs-verity object stores
//!
//! Pure userspace library for building and reading Linux kernel [EROFS]
//! filesystem metadata images with optional [fs-verity] object indexing
//! (without kernel ioctls or mount syscalls; use `fs-verity` `ioctl` or `mnt-rt`
//! where kernel operations are needed).
//!
//! ## Key technologies
//!
//! - **[EROFS]** — an in-kernel read-only filesystem capable of storing full
//!   trees (directories, inline/block regular files, symlinks, devices, xattrs)
//!   or metadata-only overlay indices
//! - **[fs-verity]** (optional) — pure-Rust userspace `fsverity-sha256-12` /
//!   `sha512-12` Merkle hashing and digest representation
//!
//! [EROFS]: https://erofs.docs.kernel.org
//! [fs-verity]: https://www.kernel.org/doc/html/next/filesystems/fsverity.html

#![forbid(unsafe_code)]
// This is a library: return diagnostics rather than writing directly to
// stdout/stderr. Genuinely-intentional exceptions carry a local `#[allow]`
// with justification. Test code is exempt.
#![cfg_attr(not(test), deny(clippy::print_stdout, clippy::print_stderr))]

pub use fs_verity as fsverity;
pub use fs_verity::digest;

pub mod erofs;
#[cfg(feature = "scanner")]
pub mod fs;
#[cfg(feature = "repository")]
pub mod repository;
pub mod tree;
pub mod util;

pub mod generic_tree;
#[cfg(any(test, feature = "test"))]
pub mod test;

/// Default composefs inline threshold: regular files up to this many bytes are
/// stored inline in the EROFS image by default when scanning with
/// `fs::ReadFilesystemOpts::default`, while larger files go to external
/// object storage with overlay metacopy xattrs.
///
/// Both `fs::ReadFilesystemOpts::inline_max` and
/// [`erofs::writer::ErofsOptions`] support arbitrary embedded file sizes
/// (`FlatPlain` / `FlatInline`) beyond this default.
pub const INLINE_CONTENT_MAX_V0: usize = 64;

/// Internal constants shared across workspace crates.
///
/// Not part of the public API — may change without notice.
#[doc(hidden)]
pub mod shared_internals {
    /// Default I/O buffer capacity for BufWriter/BufReader in streaming paths.
    ///
    /// The stdlib default of 8 KiB is suboptimal for large file I/O.
    /// 64 KiB provides significantly better throughput.
    /// See <https://github.com/bootc-dev/ocidir-rs/pull/63>.
    pub const IO_BUF_CAPACITY: usize = 64 * 1024;
}
