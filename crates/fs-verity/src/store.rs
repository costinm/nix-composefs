//! CAS object-store fs-verity provisioning and incremental verification.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{bail, ensure, Context, Result};
use rustix::fs::OFlags;

use crate::{
    enable_verity_with_retry, enable_verity_with_temp_write, measure_verity,
    EnableVerityError, FsVerityHashValue, MeasureVerityError, Sha256HashValue,
};

/// Statistics returned by [`enable_store_verity`] and [`enable_store_verity_full`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreSyncStats {
    /// Number of object files inspected and enabled/measured.
    pub checked_objects: usize,
    /// Number of `HH/` bucket directories scanned.
    pub checked_buckets: usize,
    /// Number of unchanged `HH/` buckets skipped via `.verity-ready`.
    pub skipped_buckets: usize,
}

/// Enable SHA-256 fs-verity on every regular file under `path` recursively,
/// without verifying file names or measuring digests.
///
/// Linux `EEXIST` (`AlreadyEnabled`) is treated as success; all other errors
/// (including non-regular/non-dir entries) fail immediately.
pub fn provision_tree(path: &Path) -> io::Result<()> {
    provision_tree_with(path, &mut |file| match enable_verity_with_retry::<Sha256HashValue>(file) {
        Ok(()) | Err(EnableVerityError::AlreadyEnabled) => Ok(()),
        Err(EnableVerityError::Io(e)) => Err(e),
        Err(EnableVerityError::FilesystemNotSupported) => Err(io::Error::from_raw_os_error(
            rustix::io::Errno::OPNOTSUPP.raw_os_error(),
        )),
        Err(EnableVerityError::FileOpenedForWrite) => Err(io::Error::from_raw_os_error(
            rustix::io::Errno::TXTBSY.raw_os_error(),
        )),
        Err(EnableVerityError::SignatureVerificationFailed) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "fs-verity signature verification failed",
        )),
    })
}

fn provision_tree_with(
    path: &Path,
    enable: &mut impl FnMut(&File) -> io::Result<()>,
) -> io::Result<()> {
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() {
            provision_tree_with(&entry.path(), enable)?;
        } else if kind.is_file() {
            enable(&File::open(entry.path())?)?;
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("not a regular object: {}", entry.path().display()),
            ));
        }
    }
    Ok(())
}

fn is_lower_hex(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'a'..=b'f')
}

fn is_lower_hex_str(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(is_lower_hex)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BucketStat {
    dev: u64,
    ino: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
}

impl BucketStat {
    fn from_path(path: &Path) -> io::Result<Self> {
        let meta = fs::symlink_metadata(path)?;
        Ok(Self {
            dev: meta.dev(),
            ino: meta.ino(),
            mtime_sec: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime_sec: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
        })
    }
}

fn store_state_path(objects: &Path) -> Option<PathBuf> {
    (objects.file_name().and_then(|n| n.to_str()) == Some("objects"))
        .then(|| objects.parent().map(|p| p.join(".verity-ready")))
        .flatten()
}

fn load_bucket_state(marker: &Path) -> (BTreeMap<String, BucketStat>, bool) {
    let Ok(meta) = fs::symlink_metadata(marker) else {
        return (BTreeMap::new(), false);
    };
    if !meta.file_type().is_file() {
        return (BTreeMap::new(), false);
    }
    let Ok(text) = fs::read_to_string(marker) else {
        return (BTreeMap::new(), false);
    };
    let mut lines = text.lines();
    if lines.next() != Some("v2") {
        return (BTreeMap::new(), false);
    }
    let mut state = BTreeMap::new();
    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let (
            Some(bucket),
            Some(dev),
            Some(ino),
            Some(mtime_sec),
            Some(mtime_nsec),
            Some(ctime_sec),
            Some(ctime_nsec),
            None,
        ) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        )
        else {
            return (BTreeMap::new(), false);
        };
        if !is_lower_hex_str(bucket, 2) {
            return (BTreeMap::new(), false);
        }
        let (
            Ok(dev),
            Ok(ino),
            Ok(mtime_sec),
            Ok(mtime_nsec),
            Ok(ctime_sec),
            Ok(ctime_nsec),
        ) = (
            dev.parse(),
            ino.parse(),
            mtime_sec.parse(),
            mtime_nsec.parse(),
            ctime_sec.parse(),
            ctime_nsec.parse(),
        )
        else {
            return (BTreeMap::new(), false);
        };
        let stat = BucketStat {
            dev,
            ino,
            mtime_sec,
            mtime_nsec,
            ctime_sec,
            ctime_nsec,
        };
        if state.insert(bucket.to_string(), stat).is_some() {
            return (BTreeMap::new(), false);
        }
    }
    (state, true)
}

fn write_bucket_state(marker: &Path, state: &BTreeMap<String, BucketStat>) -> io::Result<()> {
    let parent = marker
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut content = String::from("v2\n");
    for (bucket, st) in state {
        content.push_str(&format!(
            "{bucket} {} {} {} {} {} {}\n",
            st.dev, st.ino, st.mtime_sec, st.mtime_nsec, st.ctime_sec, st.ctime_nsec
        ));
    }
    let tmp = parent.join(format!(".verity-ready.tmp.{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let write_res = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&tmp)?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, marker) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

fn verify_and_enable_object(path: &Path, expected: &str) -> Result<()> {
    let nofollow = i32::try_from(OFlags::NOFOLLOW.bits()).unwrap_or(0);
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nofollow)
        .open(path)
        .with_context(|| format!("opening CAS object {}", path.display()))?;
    let mode = file.metadata()?.permissions().mode();
    let ro_mode = (mode & 0o7777) & !0o222;
    let digest = match measure_verity::<Sha256HashValue>(&file) {
        Ok(d) => {
            if (mode & 0o222) != 0 {
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(ro_mode));
            }
            d
        }
        Err(MeasureVerityError::VerityMissing) => {
            match enable_verity_with_temp_write::<Sha256HashValue>(&file, Some(ro_mode)) {
                Ok(()) | Err(EnableVerityError::AlreadyEnabled) => {}
                Err(e) => {
                    return Err(anyhow::Error::new(e))
                        .with_context(|| format!("enabling fs-verity on {}", path.display()));
                }
            }
            measure_verity::<Sha256HashValue>(&file)
                .with_context(|| format!("measuring fs-verity after enable on {}", path.display()))?
        }
        Err(e) => {
            return Err(anyhow::Error::new(e))
                .with_context(|| format!("measuring fs-verity on {}", path.display()));
        }
    };
    let measured = digest.to_hex();
    ensure!(
        measured == expected,
        "verity store digest mismatch: {} ({} != {})",
        path.display(),
        measured,
        expected
    );
    Ok(())
}

fn sync_store_verity_with<F>(
    objects: &Path,
    full: bool,
    mut verify_object: F,
) -> Result<StoreSyncStats>
where
    F: FnMut(&Path, &str) -> Result<()>,
{
    let mut buckets: Vec<(String, PathBuf)> = Vec::new();
    for entry in fs::read_dir(objects)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        let Some(name) = name.to_str().filter(|name| is_lower_hex_str(name, 2)) else {
            continue;
        };
        if !entry.file_type()?.is_dir() {
            bail!("verity store: invalid bucket entry: {}", path.display());
        }
        buckets.push((name.to_string(), path));
    }
    buckets.sort_by(|a, b| a.0.cmp(&b.0));

    let state_path = store_state_path(objects);
    let (saved, marker_is_v2) = state_path
        .as_deref()
        .map(load_bucket_state)
        .unwrap_or_default();

    let mut new_state = BTreeMap::new();
    let mut stats = StoreSyncStats {
        checked_objects: 0,
        checked_buckets: 0,
        skipped_buckets: 0,
    };

    for (bucket_name, bucket_path) in buckets {
        let before = BucketStat::from_path(&bucket_path)?;
        if !full && marker_is_v2 && saved.get(&bucket_name) == Some(&before) {
            stats.skipped_buckets += 1;
            new_state.insert(bucket_name, before);
            continue;
        }
        for entry in fs::read_dir(&bucket_path)? {
            let entry = entry?;
            let path = entry.path();
            let kind = entry.file_type()?;
            if !kind.is_file() {
                bail!("verity store: not a regular object: {}", path.display());
            }
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            if !is_lower_hex_str(name, 62) {
                bail!(
                    "verity store: not a digest-named object: {}",
                    path.display()
                );
            }
            let expected = format!("{bucket_name}{name}");
            verify_object(&path, &expected)?;
            stats.checked_objects += 1;
        }
        stats.checked_buckets += 1;
        let after = BucketStat::from_path(&bucket_path)?;
        if after == before {
            new_state.insert(bucket_name, before);
        }
    }

    if let Some(marker) = &state_path {
        if new_state != saved || !marker_is_v2 {
            write_bucket_state(marker, &new_state)?;
        }
    }

    Ok(stats)
}

/// Enable + validate fs-verity on digest-named objects in a composefs CAS `objects/`
/// directory, skipping unchanged `HH/` bucket directories recorded in `<parent>/.verity-ready`.
pub fn enable_store_verity(objects: &Path) -> Result<StoreSyncStats> {
    sync_store_verity_with(objects, false, verify_and_enable_object)
}

/// Force a full re-validation and enabling walk over every bucket in a composefs CAS
/// `objects/` directory, updating `<parent>/.verity-ready`.
pub fn enable_store_verity_full(objects: &Path) -> Result<StoreSyncStats> {
    sync_store_verity_with(objects, true, verify_and_enable_object)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::fs::{utimensat, AtFlags, Timespec, Timestamps, CWD};

    #[test]
    fn enable_store_verity_rejects_symlinks_and_bad_object_names() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("outside");
        fs::write(&target, b"data").unwrap();

        let store_link = dir.path().join("store-link");
        let bucket = store_link.join("ab");
        fs::create_dir_all(&bucket).unwrap();
        std::os::unix::fs::symlink(&target, bucket.join("c".repeat(62))).unwrap();
        assert!(enable_store_verity(&store_link).is_err());

        for (p, n) in [("ab", "C".repeat(62)), ("ab", "c".repeat(60))] {
            let store_bad = dir.path().join(format!("bad-{p}-{n}"));
            fs::create_dir_all(store_bad.join(p)).unwrap();
            fs::write(store_bad.join(p).join(n), b"x").unwrap();
            assert!(enable_store_verity(&store_bad).is_err());
        }

        // Extra non-bucket top-level entries are ignored rather than failing hard.
        for (p, n) in [("AB", "c".repeat(62)), ("abc", "c".repeat(61))] {
            let store_extra = dir.path().join(format!("extra-{p}-{n}"));
            fs::create_dir_all(store_extra.join(p)).unwrap();
            fs::write(store_extra.join(p).join(n), b"x").unwrap();
            assert!(enable_store_verity(&store_extra).is_ok());
        }
    }

    #[test]
    fn marker_is_written_only_after_success_and_catches_new_entries() {
        let temp = tempfile::tempdir().unwrap();
        let objects = temp.path().join("objects");
        let marker = temp.path().join(".verity-ready");
        fs::create_dir(&objects).unwrap();
        fs::create_dir_all(objects.join("objects/ab")).unwrap();
        fs::write(objects.join("objects/ab/ignored"), b"not a CAS object").unwrap();
        fs::write(objects.join("ab"), b"not a bucket directory").unwrap();
        assert!(enable_store_verity(&objects).is_err());
        assert!(!marker.exists());

        fs::remove_file(objects.join("ab")).unwrap();
        enable_store_verity(&objects).unwrap();
        assert!(fs::read_to_string(&marker).unwrap().starts_with("v2\n"));

        fs::write(objects.join("ab"), b"not a bucket directory").unwrap();
        assert!(enable_store_verity(&objects).is_err());
        fs::remove_file(objects.join("ab")).unwrap();
        fs::remove_file(&marker).unwrap();
        fs::create_dir(objects.join("ab")).unwrap();
        fs::write(objects.join("ab").join("invalid"), b"bad").unwrap();
        assert!(enable_store_verity(&objects).is_err());
        assert!(!marker.exists());
    }

    #[test]
    fn incremental_bucket_sync_skips_unchanged_and_detects_rewound_mtime() {
        let temp = tempfile::tempdir().unwrap();
        let objects = temp.path().join("objects");
        let marker = temp.path().join(".verity-ready");
        let ab = objects.join("ab");
        let cd = objects.join("cd");
        fs::create_dir_all(&ab).unwrap();
        fs::create_dir_all(&cd).unwrap();
        let name_a1 = "1".repeat(62);
        let name_a2 = "2".repeat(62);
        let name_c1 = "3".repeat(62);
        fs::write(ab.join(&name_a1), b"a1").unwrap();
        fs::write(cd.join(&name_c1), b"c1").unwrap();

        let mut seen = Vec::new();
        let stats1 = sync_store_verity_with(&objects, false, |_, hex| {
            seen.push(hex.to_string());
            Ok(())
        })
        .unwrap();
        assert_eq!(stats1.checked_objects, 2);
        assert_eq!(stats1.checked_buckets, 2);
        assert_eq!(stats1.skipped_buckets, 0);
        assert!(fs::read_to_string(&marker).unwrap().starts_with("v2\n"));

        seen.clear();
        let stats2 = sync_store_verity_with(&objects, false, |_, hex| {
            seen.push(hex.to_string());
            Ok(())
        })
        .unwrap();
        assert_eq!(stats2.checked_objects, 0);
        assert_eq!(stats2.checked_buckets, 0);
        assert_eq!(stats2.skipped_buckets, 2);
        assert!(seen.is_empty());

        fs::write(ab.join(&name_a2), b"a2").unwrap();
        seen.clear();
        let stats3 = sync_store_verity_with(&objects, false, |_, hex| {
            seen.push(hex.to_string());
            Ok(())
        })
        .unwrap();
        assert_eq!(stats3.checked_objects, 2);
        assert_eq!(stats3.checked_buckets, 1);
        assert_eq!(stats3.skipped_buckets, 1);
        assert!(seen.iter().any(|h| h == &format!("ab{name_a2}")));

        let old = Timestamps {
            last_access: Timespec {
                tv_sec: 1_000,
                tv_nsec: 0,
            },
            last_modification: Timespec {
                tv_sec: 1_000,
                tv_nsec: 0,
            },
        };
        utimensat(CWD, &ab, &old, AtFlags::empty()).unwrap();
        seen.clear();
        let stats4 = sync_store_verity_with(&objects, false, |_, hex| {
            seen.push(hex.to_string());
            Ok(())
        })
        .unwrap();
        assert_eq!(stats4.checked_objects, 2);
        assert_eq!(stats4.checked_buckets, 1);
        assert_eq!(stats4.skipped_buckets, 1);

        let stats5 = sync_store_verity_with(&objects, true, |_, _| Ok(())).unwrap();
        assert_eq!(stats5.checked_objects, 3);
        assert_eq!(stats5.checked_buckets, 2);
        assert_eq!(stats5.skipped_buckets, 0);

        fs::write(&marker, b"1\n").unwrap();
        let stats6 = sync_store_verity_with(&objects, false, |_, _| Ok(())).unwrap();
        assert_eq!(stats6.checked_objects, 3);
        assert_eq!(stats6.checked_buckets, 2);
        assert_eq!(stats6.skipped_buckets, 0);
        assert!(fs::read_to_string(&marker).unwrap().starts_with("v2\n"));
    }

    #[test]
    fn trusted_tree_does_not_require_digest_names_or_measurement() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("nested")).unwrap();
        fs::write(dir.path().join("nested/arbitrary-name"), b"trusted").unwrap();
        let mut count = 0;
        provision_tree_with(dir.path(), &mut |_| {
            count += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(count, 1);
    }

    #[test]
    fn provisioning_failure_is_not_ignored() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("object"), b"trusted").unwrap();
        let error = provision_tree_with(dir.path(), &mut |_| {
            Err(io::Error::from_raw_os_error(
                rustix::io::Errno::IO.raw_os_error(),
            ))
        })
        .unwrap_err();
        assert_eq!(
            error.raw_os_error(),
            Some(rustix::io::Errno::IO.raw_os_error())
        );
    }
}
