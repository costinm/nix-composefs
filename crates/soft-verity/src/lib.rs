//! Pure `#![no_std]` + `alloc` + `async` userspace fs-verity block verifier and
//! deterministic trimmed-tail Merkle pack format (`.sverity`).
//!
//! Zero `unsafe` code, zero `libc`, zero OS syscalls in core mode (`--no-default-features`).
//! Optional features:
//! - `std` *(default)*: `std::error::Error`, `fs-verity` digest conversions, and streaming
//!   `std::io` builders (`build_from_reader`, `PackWriter`, `build_pack_sorted`).
//! - `cfs-9p` *(default)*: zero-cost [`BufferPool`] / [`OwnedBuf`] implementations for
//!   `cfs_9p::BufPool` and `cfs_9p::PooledBuf`.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod alg;
pub mod builder;
pub mod geometry;
pub mod pack;
pub mod pool;
pub mod source;
pub mod verify;

pub use alg::{Digest32, DigestBytes, HashAlgorithm, DESCRIPTOR_SIZE};
pub use builder::{build_vec, BuiltMerkle, MerkleBuilder};
#[cfg(feature = "std")]
pub use builder::build_from_reader;
pub use geometry::{LevelDesc, MerkleGeometry, DEFAULT_LG_BLOCKSIZE, DEFAULT_BLOCK_SIZE};
pub use pack::{
    AsyncPackReader, PackEntryInfo, PackEntryRef, PackHeader, PackTocEntry, PackView,
    FANOUT_BYTES, FANOUT_ENTRIES, PACK_HEADER_SIZE, PACK_MAGIC, PACK_TOC_ENTRY_SIZE, PACK_VERSION,
};
#[cfg(feature = "std")]
pub use pack::{build_pack_sorted, PackInput, PackWriter};
pub use pool::{AllocPool, BufferPool, OwnedBuf, VecBuf};
pub use source::{AsyncByteSource, SubSliceSource, VerifyError};
pub use verify::{MerkleBlockCache, VerifiedReader, VerifyStats};
