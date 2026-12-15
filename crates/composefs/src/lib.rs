//! # composefs: Kernel EROFS metadata images and fs-verity object stores
//!
//! This crate builds and reads Linux kernel [EROFS] filesystem images and
//! pairs them with optional overlayfs / [fs-verity] external object storage.
//!
//! ## Key technologies
//!
//! - **[EROFS]** — an in-kernel read-only filesystem capable of storing full
//!   trees (directories, inline/block regular files, symlinks, devices, xattrs)
//!   or metadata-only overlay indices
//! - **[overlayfs]** — optional kernel mount interface stacking EROFS metadata
//!   on top of a content-addressed backing store
//! - **[fs-verity]** (optional) — per-file integrity verification on the
//!   backing store, validated by overlayfs at access time
//!
//! [overlayfs]: https://www.kernel.org/doc/Documentation/filesystems/overlayfs.txt
//! [EROFS]: https://erofs.docs.kernel.org
//! [fs-verity]: https://www.kernel.org/doc/html/next/filesystems/fsverity.html

#![forbid(unsafe_code)]
// This is a library: return diagnostics rather than writing directly to
// stdout/stderr. Genuinely-intentional exceptions carry a local `#[allow]`
// with justification. Test code is exempt.
#![cfg_attr(not(test), deny(clippy::print_stdout, clippy::print_stderr))]

pub mod digest;
pub mod erofs;
pub mod fs;
pub mod fsverity;
pub mod mount;
pub mod mountcompat;
pub mod repository;
pub mod tree;
pub mod util;

pub mod generic_tree;
#[cfg(any(test, feature = "test"))]
pub mod test;

/// Default composefs inline threshold: regular files up to this many bytes are
/// stored inline in the EROFS image by default when scanning with
/// [`fs::ReadFilesystemOpts::default`], while larger files go to external
/// object storage with overlay metacopy xattrs.
///
/// Both [`fs::ReadFilesystemOpts::inline_max`] and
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
