//! Optional `redb`-backed object source & stat-cache index (`sources.redb`).
//!
//! Strictly a non-authoritative build/sync cache behind `feature = "index"`:
//! - Never consulted for signature verification or kernel mounting (`mount.rs`,
//!   `verify.rs`, and `initos` do not enable `cfs-cas/index`).
//! - Missing, unreadable, or corrupt database files degrade cleanly to an empty view,
//!   and any subsequent write recreates `<cas>/sources.redb`.
//! - When `feature = "index"` is disabled, [`SourcesIndex`] compiles to a zero-dep
//!   empty stub so runtime binaries carry no `redb` dependency.

use std::path::{Path, PathBuf};

use anyhow::Result;

/// Filename of the optional build/sync object index database under `<cas>`.
pub const SOURCES_INDEX_FILE: &str = "sources.redb";

/// Source file metadata tracked in the native-path object index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedSource {
    pub path: PathBuf,
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: u32,
}

/// Complete record linking an fs-verity digest to a native source file and its stat fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceRecord {
    pub digest: [u8; 32],
    pub source: IndexedSource,
}

/// Abstract index mapping fs-verity digests to backing paths and caching file stat digests.
pub trait ObjectIndex {
    fn paths_for_digest(&self, digest: &[u8; 32]) -> Result<Vec<PathBuf>>;

    fn lookup_stat(
        &self,
        dev: u64,
        ino: u64,
        size: u64,
        mtime_sec: i64,
        mtime_nsec: u32,
    ) -> Result<Option<[u8; 32]>>;
}

#[cfg(not(feature = "index"))]
mod imp {
    use super::*;

    /// Empty read view when `cfs-cas/index` is disabled (zero `redb` dependency).
    #[derive(Debug, Default)]
    pub struct SourcesIndex;

    impl SourcesIndex {
        /// Returns an empty index view.
        pub fn open(_cas: &Path) -> Self {
            Self
        }

        /// Always returns `false` when `cfs-cas/index` is disabled.
        pub fn has_path_for_digest(&self, _digest: &[u8; 32], _path: &Path) -> bool {
            false
        }

        /// Rejects non-empty writes when `cfs-cas/index` is disabled.
        pub fn record_batch(_cas: &Path, records: &[SourceRecord]) -> Result<usize> {
            if records.is_empty() {
                return Ok(0);
            }
            anyhow::bail!("source index support requires the `cfs-cas/index` feature")
        }
    }

    impl ObjectIndex for SourcesIndex {
        fn paths_for_digest(&self, _digest: &[u8; 32]) -> Result<Vec<PathBuf>> {
            Ok(Vec::new())
        }

        fn lookup_stat(
            &self,
            _dev: u64,
            _ino: u64,
            _size: u64,
            _mtime_sec: i64,
            _mtime_nsec: u32,
        ) -> Result<Option<[u8; 32]>> {
            Ok(None)
        }
    }
}

#[cfg(feature = "index")]
mod imp {
    use std::ffi::OsStr;
    use std::fmt;
    use std::fs::{self, File};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;

    use anyhow::{ensure, Context};
    use redb::{
        ConcurrencyMode, Database, ReadOnlyDatabase, ReadableDatabase, ReadableTable,
        TableDefinition,
    };
    use rustix::fs::{flock, open, FlockOperation, Mode, OFlags};

    use super::*;

    const SOURCES_LOCK_FILE: &str = ".sources.lock";
    const SOURCES_INDEX_VERSION: u64 = 1;
    const MAX_PATHS_PER_DIGEST: usize = 8;
    const REDB_CACHE_BYTES: usize = 16 * 1024 * 1024;

    const META: TableDefinition<&str, u64> = TableDefinition::new("meta");
    const BY_DIGEST: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("by_digest");
    const BY_INO: TableDefinition<&[u8; 16], &[u8; 52]> = TableDefinition::new("by_ino");

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct StatCacheEntry {
        size: u64,
        mtime_sec: i64,
        mtime_nsec: u32,
        digest: [u8; 32],
    }

    /// Read view over `<cas>/sources.redb`.
    #[derive(Default)]
    pub struct SourcesIndex {
        db: Option<ReadOnlyDatabase>,
    }

    impl fmt::Debug for SourcesIndex {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("SourcesIndex")
                .field("open", &self.db.is_some())
                .finish()
        }
    }

    impl SourcesIndex {
        /// Open `<cas>/sources.redb` read-only. Missing or corrupt files degrade cleanly to empty.
        pub fn open(cas: &Path) -> Self {
            let db_path = cas.join(SOURCES_INDEX_FILE);
            if !db_path.is_file() {
                return Self { db: None };
            }
            let mut builder = Database::builder();
            builder
                .set_concurrency_mode(ConcurrencyMode::MultiWriter)
                .set_cache_size(REDB_CACHE_BYTES)
                .set_check_integrity_on_open(true);
            let db = builder
                .open_read_only(&db_path)
                .ok()
                .filter(has_supported_schema_version);
            Self { db }
        }

        /// Returns `true` if `path` is already recorded as one of the candidate paths for `digest`.
        pub fn has_path_for_digest(&self, digest: &[u8; 32], path: &Path) -> bool {
            self.paths_for_digest(digest)
                .map(|paths| paths.iter().any(|p| p == path))
                .unwrap_or(false)
        }

        /// Record a batch of source records into `<cas>/sources.redb` under `<cas>/.sources.lock`.
        pub fn record_batch(cas: &Path, records: &[SourceRecord]) -> Result<usize> {
            if records.is_empty() {
                return Ok(0);
            }
            for rec in records {
                ensure!(
                    rec.source.path.is_absolute(),
                    "refusing non-absolute source path {:?} in index",
                    rec.source.path
                );
            }

            let _lock = lock_sources_exclusive(cas)?;
            let db_path = cas.join(SOURCES_INDEX_FILE);
            let db = open_or_recreate_rw(&db_path)?;

            let write_txn = db
                .begin_write()
                .with_context(|| format!("starting write transaction on {:?}", db_path))?;
            {
                let mut meta = write_txn
                    .open_table(META)
                    .with_context(|| format!("opening meta table in {:?}", db_path))?;
                meta.insert("version", SOURCES_INDEX_VERSION)
                    .with_context(|| format!("writing schema version to {:?}", db_path))?;

                let mut by_digest = write_txn
                    .open_table(BY_DIGEST)
                    .with_context(|| format!("opening by_digest table in {:?}", db_path))?;
                let mut by_ino = write_txn
                    .open_table(BY_INO)
                    .with_context(|| format!("opening by_ino table in {:?}", db_path))?;

                for rec in records {
                    let mut paths = {
                        by_digest
                            .get(&rec.digest)?
                            .and_then(|guard| decode_paths(guard.value()))
                            .unwrap_or_default()
                    };
                    push_front_dedup(&mut paths, rec.source.path.clone(), MAX_PATHS_PER_DIGEST);
                    let encoded_paths = encode_paths(&paths)?;
                    by_digest.insert(&rec.digest, encoded_paths.as_slice())?;

                    let ino_key = encode_ino_key(rec.source.dev, rec.source.ino);
                    let stat_val = encode_stat_val(StatCacheEntry {
                        size: rec.source.size,
                        mtime_sec: rec.source.mtime_sec,
                        mtime_nsec: rec.source.mtime_nsec,
                        digest: rec.digest,
                    });
                    by_ino.insert(&ino_key, &stat_val)?;
                }
            }
            write_txn
                .commit()
                .with_context(|| format!("committing {:?}", db_path))?;

            Ok(records.len())
        }
    }

    impl ObjectIndex for SourcesIndex {
        fn paths_for_digest(&self, digest: &[u8; 32]) -> Result<Vec<PathBuf>> {
            let Some(db) = &self.db else {
                return Ok(Vec::new());
            };
            let Ok(read_txn) = db.begin_read() else {
                return Ok(Vec::new());
            };
            let Ok(table) = read_txn.open_table(BY_DIGEST) else {
                return Ok(Vec::new());
            };
            let Ok(Some(guard)) = table.get(digest) else {
                return Ok(Vec::new());
            };
            Ok(decode_paths(guard.value()).unwrap_or_default())
        }

        fn lookup_stat(
            &self,
            dev: u64,
            ino: u64,
            size: u64,
            mtime_sec: i64,
            mtime_nsec: u32,
        ) -> Result<Option<[u8; 32]>> {
            let Some(db) = &self.db else {
                return Ok(None);
            };
            let Ok(read_txn) = db.begin_read() else {
                return Ok(None);
            };
            let Ok(table) = read_txn.open_table(BY_INO) else {
                return Ok(None);
            };
            let key = encode_ino_key(dev, ino);
            let Ok(Some(guard)) = table.get(&key) else {
                return Ok(None);
            };
            let entry = decode_stat_val(guard.value());
            if entry.size == size
                && entry.mtime_sec == mtime_sec
                && entry.mtime_nsec == mtime_nsec
            {
                return Ok(Some(entry.digest));
            }
            Ok(None)
        }
    }

    fn db_builder() -> redb::Builder {
        let mut builder = Database::builder();
        builder
            .set_concurrency_mode(ConcurrencyMode::MultiWriter)
            .set_cache_size(REDB_CACHE_BYTES)
            .set_check_integrity_on_open(true);
        builder
    }

    fn has_supported_schema_version(db: &ReadOnlyDatabase) -> bool {
        let Ok(read_txn) = db.begin_read() else {
            return false;
        };
        let Ok(meta) = read_txn.open_table(META) else {
            return false;
        };
        let supported =
            matches!(meta.get("version"), Ok(Some(v)) if v.value() == SOURCES_INDEX_VERSION);
        supported
    }

    fn open_or_recreate_rw(db_path: &Path) -> Result<Database> {
        let builder = db_builder();
        let db = match builder.create(db_path) {
            Ok(db) => {
                let version = db
                    .begin_read()
                    .ok()
                    .and_then(|txn| txn.open_table(META).ok())
                    .and_then(|meta| meta.get("version").ok().flatten().map(|v| v.value()));
                if version.is_some_and(|v| v != SOURCES_INDEX_VERSION) {
                    drop(db);
                    let _ = fs::remove_file(db_path);
                    db_builder()
                        .create(db_path)
                        .with_context(|| format!("recreating {:?}", db_path))?
                } else {
                    db
                }
            }
            Err(_) => {
                // Non-authoritative cache: replace corrupt/truncated DB cleanly.
                let _ = fs::remove_file(db_path);
                db_builder()
                    .create(db_path)
                    .with_context(|| format!("creating {:?}", db_path))?
            }
        };
        let _ = fs::set_permissions(db_path, fs::Permissions::from_mode(0o644));
        Ok(db)
    }

    fn lock_sources_exclusive(cas: &Path) -> Result<File> {
        let lock_path = cas.join(SOURCES_LOCK_FILE);
        let fd = open(
            &lock_path,
            OFlags::CREATE | OFlags::RDWR | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o644),
        )
        .with_context(|| format!("opening {:?}", lock_path))?;
        let file = File::from(fd);
        flock(&file, FlockOperation::LockExclusive)
            .with_context(|| format!("locking {:?}", lock_path))?;
        Ok(file)
    }

    fn encode_paths(paths: &[PathBuf]) -> Result<Vec<u8>> {
        let capped = &paths[..paths.len().min(MAX_PATHS_PER_DIGEST)];
        let mut buf = Vec::new();
        buf.push(capped.len() as u8);
        for p in capped {
            ensure!(p.is_absolute(), "refusing non-absolute path {:?}", p);
            let raw = p.as_os_str().as_bytes();
            let len = u32::try_from(raw.len()).context("source path exceeds u32 length")?;
            buf.extend_from_slice(&len.to_le_bytes());
            buf.extend_from_slice(raw);
        }
        Ok(buf)
    }

    fn decode_paths(bytes: &[u8]) -> Option<Vec<PathBuf>> {
        let count = (*bytes.first()?) as usize;
        let take = count.min(MAX_PATHS_PER_DIGEST);
        let mut offset = 1usize;
        let mut out = Vec::with_capacity(take);
        for _ in 0..take {
            let len_bytes: [u8; 4] = bytes.get(offset..offset + 4)?.try_into().ok()?;
            let len = u32::from_le_bytes(len_bytes) as usize;
            offset += 4;
            let end = offset.checked_add(len)?;
            let raw = bytes.get(offset..end)?;
            offset = end;
            let p = PathBuf::from(OsStr::from_bytes(raw));
            if p.is_absolute() && !out.contains(&p) {
                out.push(p);
            }
        }
        Some(out)
    }

    #[inline]
    fn encode_ino_key(dev: u64, ino: u64) -> [u8; 16] {
        let mut key = [0u8; 16];
        key[..8].copy_from_slice(&dev.to_le_bytes());
        key[8..16].copy_from_slice(&ino.to_le_bytes());
        key
    }

    #[inline]
    fn encode_stat_val(entry: StatCacheEntry) -> [u8; 52] {
        let mut out = [0u8; 52];
        out[0..8].copy_from_slice(&entry.size.to_le_bytes());
        out[8..16].copy_from_slice(&entry.mtime_sec.to_le_bytes());
        out[16..20].copy_from_slice(&entry.mtime_nsec.to_le_bytes());
        out[20..52].copy_from_slice(&entry.digest);
        out
    }

    #[inline]
    fn decode_stat_val(bytes: &[u8; 52]) -> StatCacheEntry {
        StatCacheEntry {
            size: u64::from_le_bytes(bytes[0..8].try_into().expect("8 bytes")),
            mtime_sec: i64::from_le_bytes(bytes[8..16].try_into().expect("8 bytes")),
            mtime_nsec: u32::from_le_bytes(bytes[16..20].try_into().expect("4 bytes")),
            digest: bytes[20..52].try_into().expect("32 bytes"),
        }
    }

    fn push_front_dedup(paths: &mut Vec<PathBuf>, path: PathBuf, cap: usize) {
        if let Some(pos) = paths.iter().position(|p| p == &path) {
            paths.remove(pos);
        }
        paths.insert(0, path);
        if paths.len() > cap {
            paths.truncate(cap);
        }
    }
}

pub use imp::SourcesIndex;

#[cfg(all(test, feature = "index"))]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    fn make_rec(seed: u8, path: &str, dev: u64, ino: u64, size: u64, mtime_sec: i64) -> SourceRecord {
        let mut digest = [seed; 32];
        digest[0] = seed;
        digest[31] = seed ^ 0x5A;
        SourceRecord {
            digest,
            source: IndexedSource {
                path: PathBuf::from(path),
                dev,
                ino,
                size,
                mtime_sec,
                mtime_nsec: 123_456_789,
            },
        }
    }

    #[test]
    fn round_trip_updates_and_stat_cache() {
        let dir = TempDir::new().unwrap();
        let cas = dir.path();

        let r1 = make_rec(1, "/store/pkg-a/bin/one", 10, 101, 4096, 1_700_000_001);
        let r2 = make_rec(2, "/store/pkg-b/bin/two\twith-tab", 10, 102, 8192, -5);
        assert_eq!(SourcesIndex::record_batch(cas, &[r1.clone(), r2.clone()]).unwrap(), 2);
        assert!(cas.join(SOURCES_INDEX_FILE).is_file());

        let idx = SourcesIndex::open(cas);
        assert_eq!(
            idx.paths_for_digest(&r1.digest).unwrap(),
            vec![PathBuf::from("/store/pkg-a/bin/one")]
        );
        assert_eq!(
            idx.paths_for_digest(&r2.digest).unwrap(),
            vec![PathBuf::from("/store/pkg-b/bin/two\twith-tab")]
        );
        assert!(idx.has_path_for_digest(&r1.digest, Path::new("/store/pkg-a/bin/one")));
        assert_eq!(
            idx.lookup_stat(10, 102, 8192, -5, 123_456_789).unwrap(),
            Some(r2.digest)
        );
        assert_eq!(idx.lookup_stat(10, 102, 8193, -5, 123_456_789).unwrap(), None);
        assert_eq!(idx.lookup_stat(10, 102, 8192, -4, 123_456_789).unwrap(), None);
        assert_eq!(idx.lookup_stat(10, 102, 8192, -5, 0).unwrap(), None);
        drop(idx);

        // Second batch pushes newest path to the front while keeping concurrent reader valid.
        let r3 = make_rec(1, "/store/pkg-c/bin/one-dup", 10, 103, 4096, 1_700_000_009);
        assert_eq!(SourcesIndex::record_batch(cas, &[r3.clone()]).unwrap(), 1);

        let idx2 = SourcesIndex::open(cas);
        assert_eq!(
            idx2.paths_for_digest(&r1.digest).unwrap(),
            vec![
                PathBuf::from("/store/pkg-c/bin/one-dup"),
                PathBuf::from("/store/pkg-a/bin/one"),
            ]
        );
        assert_eq!(
            idx2.lookup_stat(10, 103, 4096, 1_700_000_009, 123_456_789)
                .unwrap(),
            Some(r1.digest)
        );

        // Concurrent write alongside live ReadOnlyDatabase (`ConcurrencyMode::MultiWriter`).
        let r4 = make_rec(3, "/store/pkg-d/bin/three", 11, 200, 999, 1_700_000_020);
        assert_eq!(SourcesIndex::record_batch(cas, &[r4.clone()]).unwrap(), 1);
        assert!(idx2.has_path_for_digest(&r1.digest, Path::new("/store/pkg-a/bin/one")));
        drop(idx2);

        let idx3 = SourcesIndex::open(cas);
        assert_eq!(
            idx3.paths_for_digest(&r1.digest).unwrap(),
            vec![
                PathBuf::from("/store/pkg-c/bin/one-dup"),
                PathBuf::from("/store/pkg-a/bin/one"),
            ]
        );
        assert_eq!(
            idx3.paths_for_digest(&r4.digest).unwrap(),
            vec![PathBuf::from("/store/pkg-d/bin/three")]
        );
        assert_eq!(
            idx3.lookup_stat(11, 200, 999, 1_700_000_020, 123_456_789)
                .unwrap(),
            Some(r4.digest)
        );
    }

    #[test]
    fn caps_paths_per_digest_and_recovers_from_corrupt_db() {
        let dir = TempDir::new().unwrap();
        let cas = dir.path();

        let recs: Vec<SourceRecord> = (0..12u8)
            .map(|i| make_rec(7, &format!("/store/p/{i}"), 1, i as u64 + 1, 100, i as i64))
            .collect();
        SourcesIndex::record_batch(cas, &recs).unwrap();

        let idx = SourcesIndex::open(cas);
        let paths = idx.paths_for_digest(&recs[0].digest).unwrap();
        assert_eq!(paths.len(), 8);
        assert_eq!(paths[0], PathBuf::from("/store/p/11"));
        assert_eq!(paths[7], PathBuf::from("/store/p/4"));
        drop(idx);

        // Corrupt sources.redb: open degrades cleanly and next write recreates it.
        fs::write(cas.join(SOURCES_INDEX_FILE), b"corrupt-redb-bytes").unwrap();
        let recovered = SourcesIndex::open(cas);
        assert_eq!(recovered.paths_for_digest(&recs[0].digest).unwrap(), Vec::<PathBuf>::new());
        assert_eq!(recovered.lookup_stat(1, 1, 100, 0, 123_456_789).unwrap(), None);
        drop(recovered);

        let extra = make_rec(9, "/store/recovered", 2, 50, 200, 10);
        assert_eq!(SourcesIndex::record_batch(cas, &[extra.clone()]).unwrap(), 1);
        let reopened = SourcesIndex::open(cas);
        assert_eq!(
            reopened.paths_for_digest(&extra.digest).unwrap(),
            vec![PathBuf::from("/store/recovered")]
        );
        assert_eq!(
            reopened.lookup_stat(2, 50, 200, 10, 123_456_789).unwrap(),
            Some(extra.digest)
        );
    }
}

#[cfg(all(test, not(feature = "index")))]
mod stub_tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn disabled_index_returns_empty_and_rejects_writes() {
        let dir = TempDir::new().unwrap();
        let idx = SourcesIndex::open(dir.path());
        assert_eq!(idx.paths_for_digest(&[1u8; 32]).unwrap(), Vec::<PathBuf>::new());
        assert_eq!(idx.lookup_stat(1, 2, 3, 4, 5).unwrap(), None);
        assert!(!idx.has_path_for_digest(&[1u8; 32], Path::new("/a")));
        assert_eq!(SourcesIndex::record_batch(dir.path(), &[]).unwrap(), 0);

        let rec = SourceRecord {
            digest: [1u8; 32],
            source: IndexedSource {
                path: PathBuf::from("/store/pkg"),
                dev: 1,
                ino: 2,
                size: 3,
                mtime_sec: 4,
                mtime_nsec: 5,
            },
        };
        assert!(SourcesIndex::record_batch(dir.path(), &[rec]).is_err());
    }
}
