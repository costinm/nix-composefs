//! Test utilities for composefs.
//!
//! This module provides helpers for writing tests, including temporary
//! directory allocation and repository initialization.
//!
//! These are test helpers (exposed for downstream crates' tests), so the
//! diagnostics here intentionally go to stderr.
#![allow(clippy::print_stderr)]

use std::{ffi::OsString, fs::create_dir_all, path::PathBuf, sync::Arc};

use once_cell::sync::Lazy;
use rustix::fs::CWD;
use tempfile::TempDir;

use crate::{
    fsverity::FsVerityHashValue,
    repository::{Repository, RepositoryConfig},
};

static TMPDIR: Lazy<OsString> = Lazy::new(|| {
    if let Some(path) = std::env::var_os("CFS_TEST_TMPDIR") {
        eprintln!("temporary directory from $CFS_TEST_TMPDIR: {path:?}");
        path
    } else if let Some(home) = std::env::var_os("HOME") {
        let tmp = PathBuf::from(home).join(".var/tmp");
        if create_dir_all(&tmp).is_ok() {
            eprintln!("temporary directory from ~/.var/tmp: {tmp:?}");
            tmp.into()
        } else {
            let tmp = std::env::temp_dir();
            eprintln!("temporary directory from std::env::temp_dir(): {tmp:?}");
            tmp.into_os_string()
        }
    } else {
        let tmp = std::env::temp_dir();
        eprintln!("temporary directory from std::env::temp_dir(): {tmp:?}");
        tmp.into_os_string()
    }
});

/// Allocate a temporary directory.
///
/// This creates a temporary directory in a location that supports fs-verity
/// when possible (avoiding tmpfs and overlayfs).
pub fn tempdir() -> TempDir {
    TempDir::with_prefix_in("composefs-test-", TMPDIR.as_os_str()).unwrap()
}

#[cfg(test)]
pub(crate) fn tempfile() -> std::fs::File {
    tempfile::tempfile_in(TMPDIR.as_os_str()).unwrap()
}

/// A test repository with its backing temporary directory.
///
/// The repository is configured in insecure mode so tests can run on
/// filesystems that don't support fs-verity. The temporary directory
/// is cleaned up when this struct is dropped.
#[derive(Debug)]
pub struct TestRepo<ObjectID: FsVerityHashValue> {
    /// The repository, wrapped in Arc for sharing.
    pub repo: Arc<Repository<ObjectID>>,
    /// Path to the repository directory within the tempdir.
    repo_path: PathBuf,
    /// The backing temporary directory (kept alive for the repo's lifetime).
    _tempdir: TempDir,
}

impl<ObjectID: FsVerityHashValue> TestRepo<ObjectID> {
    /// Create a new test repository in insecure mode.
    ///
    /// The repository is created in a temporary directory and configured
    /// to work without fs-verity support.
    pub fn new() -> Self {
        let dir = tempdir();
        let repo_path = dir.path().join("repo");
        let (repo, _) = Repository::init_path(
            CWD,
            &repo_path,
            RepositoryConfig::new(ObjectID::ALGORITHM).set_insecure(),
        )
        .expect("initializing test repo");
        Self {
            repo: Arc::new(repo),
            repo_path,
            _tempdir: dir,
        }
    }

    /// Returns the filesystem path of the repository root.
    ///
    /// Useful in tests that need to manipulate the on-disk layout directly
    /// (e.g. corruption tests for fsck).
    pub fn path(&self) -> &std::path::Path {
        &self.repo_path
    }
}

impl<ObjectID: FsVerityHashValue> Default for TestRepo<ObjectID> {
    fn default() -> Self {
        Self::new()
    }
}
