//! EROFS metadata inspection adapters backed by [`composefs::erofs::reader`].

use std::collections::BTreeSet;

use anyhow::Result;
use composefs::fsverity::Sha256HashValue;

pub use composefs::erofs::reader::ErofsExternalFile;

/// Collect all 32-byte `fsverity-sha256-12` CAS object digests referenced by a
/// composefs EROFS image.
pub fn collect_objects(image: &[u8]) -> Result<BTreeSet<[u8; 32]>> {
    let set = composefs::erofs::reader::collect_objects::<Sha256HashValue>(image)?;
    Ok(set.into_iter().map(Into::into).collect())
}

/// Walk the directory tree of a composefs EROFS image and return every external
/// regular-file entry with its path, redirect xattr, digest, size, and mode bits.
pub fn collect_external_files(image: &[u8]) -> Result<Vec<ErofsExternalFile>> {
    Ok(composefs::erofs::reader::collect_external_files(image)?)
}
