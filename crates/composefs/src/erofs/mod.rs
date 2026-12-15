//! EROFS (Enhanced Read-Only File System) format support.
//!
//! Provides pure-Rust zero-copy reading ([`reader`]), two-pass kernel EROFS
//! image generation ([`writer`]), structural byte-level inspection ([`debug`]),
//! on-disk format primitives ([`format`]), and optional overlayfs/fs-verity
//! composefs metadata helpers ([`composefs`]).
// TODO: Add `mtree` text inspect/export (paths, POSIX attrs, inode/nlink, kernel xattrs, fs-verity digest).

pub mod composefs;
pub mod debug;
pub mod format;
pub mod reader;
pub mod writer;
