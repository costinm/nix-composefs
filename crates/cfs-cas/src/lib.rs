//! Pure-Rust composefs CAS repository, fs-verity, optional `redb` object indexing,
//! EROFS inspection, native-redirect materialization, signing, verification,
//! and optional kernel mounting.

#![forbid(unsafe_code)]

use std::path::PathBuf;

pub mod config;
pub mod erofs;
pub mod index;
#[cfg(feature = "mount")]
pub mod mount;
pub mod native;
pub mod sign;
pub mod slots;
pub mod store;
pub mod sync;
pub mod verify;

use self::verify::VerifyConfig;

/// Options for pulling a composefs image ref and missing CAS objects.
#[derive(Debug, Clone)]
pub struct PullOptions {
    pub cas: PathBuf,
    pub image: String,
    pub dest_image: Option<String>,
    pub native_dir: Option<PathBuf>,
    pub require_verity: bool,
    pub verify_existing: bool,
    pub unverified: bool,
    /// Skip userspace `fsverity-sha256-12` hashing on incoming objects and EROFS images
    /// (authenticated regular-user transport mode without `--verify`).
    pub skip_hash: bool,
    pub verify: VerifyConfig,
}

impl PullOptions {
    /// Resolve the object write/verification mode for this pull.
    pub fn write_mode(&self) -> store::ObjectWriteMode {
        if self.skip_hash {
            store::ObjectWriteMode::Unchecked
        } else if self.unverified {
            store::ObjectWriteMode::VerifyDigestOnly
        } else {
            store::ObjectWriteMode::SealVerity {
                require_verity: self.require_verity,
            }
        }
    }
}

/// Transfer summary returned by `pull` and `push`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncReport {
    pub ref_name: String,
    pub erofs_digest: String,
    pub objects_required: usize,
    pub objects_transferred: usize,
    pub bytes_transferred: u64,
    pub sidecars_transferred: usize,
}
