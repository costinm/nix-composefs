//! Test utilities for composefs.
//!
//! This module provides helpers for writing tests, including temporary
//! directory allocation.
//!
//! These are test helpers, so the diagnostics here intentionally go to stderr.
#![allow(clippy::print_stderr)]

use std::{ffi::OsString, fs::create_dir_all, path::PathBuf, sync::LazyLock};

use tempfile::TempDir;

static TMPDIR: LazyLock<OsString> = LazyLock::new(|| {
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
