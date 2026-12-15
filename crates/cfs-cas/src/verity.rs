//! CAS fs-verity hashing, kernel ioctl wrappers, and store sync adapters
//! backed by [`fs_verity`].

use std::fs::File;
use std::io::Seek;

use anyhow::{Context, Result};

pub use fs_verity::{
    compute_verity_from_fd, compute_verity_from_reader,
    compute_verity_sha256 as compute_verity, digest_to_object_pathname, enable_store_verity,
    enable_store_verity_full, enable_verity_raw, enable_verity_with_retry,
    enable_verity_with_temp_write, ensure_verity_equal, is_verity_unsupported_enable,
    is_verity_unsupported_measure, measure_or_enable_verity, measure_verity, measure_verity_opt,
    parse_object_pathname, provision_tree, Algorithm, CompareVerityError, EnableOrMeasureError,
    EnableVerityError, FsVerityDigest, FsVerityHashValue, FsVerityHasher, MeasureVerityError,
    Sha256HashValue, StoreSyncStats,
};

pub const BLOCK_SIZE: usize = 4096;
pub const LG_BLOCKSIZE: u8 = 12;
pub const FS_VERITY_HASH_ALG_SHA256: u16 = 1;

/// Incremental userspace `fsverity-sha256-12` Merkle tree digest computer.
pub type Sha256VerityHasher = FsVerityHasher<Sha256HashValue>;

/// Measure fs-verity digest using kernel ioctl, rewinding `file` and falling back
/// to userspace hashing when fs-verity is unsupported or not yet enabled.
pub fn measure_verity_with_fallback(file: &mut File) -> Result<[u8; 32]> {
    file.rewind()
        .context("rewinding file for userspace fs-verity")?;
    let digest = fs_verity::measure_verity_with_fallback::<Sha256HashValue>(&*file)
        .context("measuring/hashing fs-verity digest")?;
    Ok(digest.into())
}
