//! nix-composefs (`nix-cfs`) — composefs metadata images and digest stores for Nix closures.
//!
//! Walks Nix closures or source directories, inserts regular file content into
//! composefs-rs's flat fs-verity digest store (copy/reflink, in-place, or direct
//! `--no-copy` source indexing), and emits a V1 EROFS composefs image.

#![forbid(unsafe_code)]

pub mod build;
pub mod checkout;
pub mod gc;
mod inplace;
pub mod inspect;
pub mod store;

pub use composefs::fsverity::{FsVerityHashValue, Sha256HashValue};
