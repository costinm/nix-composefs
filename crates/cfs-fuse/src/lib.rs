//! Unprivileged async Tokio FUSE filesystem for composefs EROFS images with
//! `soft-verity` block-level integrity verification, `mmap` for `.cfs`/`.sverity`,
//! `cfs-9p::BufPool` buffer reuse, and access-order tracing.
//!
//! Only [`mmap`] uses `unsafe` (strictly isolated wrapper over `rustix::mm::mmap`/`munmap`,
//! zero `libc`). Every other module enforces `#![forbid(unsafe_code)]`.

#![deny(unsafe_code)]

pub mod erofs;
pub mod fs;
pub mod fuse_proto;
pub mod mmap;
pub mod provider;
pub mod trace;

pub use erofs::{DirEntryInfo, InodeContent, PagedErofs, ParsedInode};
pub use fs::{serve_fuse_loop, CfsFuseConfig, CfsFuseFs};
pub use fuse_proto::{mount_fusermount3, unmount_fusermount3};
pub use mmap::{LocalByteSource, PreAdSource, ReadOnlyMmap};
pub use provider::{
    build_verity_pack, open_pack_source, LocalObjectProvider, ObjectProvider, PackSource,
    VerityPackReport, VerifiedObjectHandle,
};
pub use trace::{AccessTracer, FuseStats, TraceConfig};
