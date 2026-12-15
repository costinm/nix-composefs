//! Minimal repository metadata helpers (`meta.json`).

use std::{fs::File, io::BufReader, os::fd::AsFd};

use anyhow::{ensure, Context, Result};
use rustix::{
    fs::{Mode, OFlags, openat},
    io::Errno,
};

use crate::fsverity::Algorithm;

/// Filename of the optional repository metadata file.
pub const REPO_METADATA_FILENAME: &str = "meta.json";

#[derive(serde::Deserialize)]
struct RepoAlgorithmMeta {
    #[serde(default)]
    version: Option<u64>,
    algorithm: Algorithm,
}

/// Read the fs-verity algorithm from a repository's `meta.json`.
///
/// Returns `Ok(None)` when `meta.json` is absent. Unknown fields (such as
/// `features` and `erofs_formats`) are ignored for compatibility
/// with upstream `composefs-rs` repositories.
pub fn read_repo_algorithm(repo_fd: &impl AsFd) -> Result<Option<Algorithm>> {
    match openat(
        repo_fd,
        REPO_METADATA_FILENAME,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => {
            let meta: RepoAlgorithmMeta = serde_json::from_reader(BufReader::new(File::from(fd)))
                .context("parsing meta.json")?;
            if let Some(version) = meta.version {
                ensure!(
                    version <= 1,
                    "unsupported composefs repository metadata version {version}"
                );
            }
            Ok(Some(meta.algorithm))
        }
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(e).context("opening meta.json"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::fs::CWD;

    fn open_dir(path: &std::path::Path) -> rustix::fd::OwnedFd {
        openat(
            CWD,
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap()
    }

    #[test]
    fn absent_meta_json_returns_none() {
        let dir = tempfile::tempdir().unwrap();
        let fd = open_dir(dir.path());
        assert_eq!(read_repo_algorithm(&fd).unwrap(), None);
    }

    #[test]
    fn parses_sha256_and_ignores_extra_fields() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(REPO_METADATA_FILENAME),
            r#"{"version":1,"algorithm":"fsverity-sha256-12","features":{"ro_compat":["v1_erofs"]},"erofs_formats":{"default":"v1","extra":[]}}"#,
        )
        .unwrap();
        let fd = open_dir(dir.path());
        assert_eq!(read_repo_algorithm(&fd).unwrap(), Some(Algorithm::SHA256));
    }

    #[test]
    fn parses_sha512() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(REPO_METADATA_FILENAME),
            r#"{"algorithm":"fsverity-sha512-12"}"#,
        )
        .unwrap();
        let fd = open_dir(dir.path());
        assert_eq!(read_repo_algorithm(&fd).unwrap(), Some(Algorithm::SHA512));
    }

    #[test]
    fn malformed_json_errors() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(REPO_METADATA_FILENAME), b"not json {{").unwrap();
        let fd = open_dir(dir.path());
        assert!(read_repo_algorithm(&fd).is_err());
    }
}
