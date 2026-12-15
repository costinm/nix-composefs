//! Sharded `fval4` + append-only `fval2` object source & stat-cache index (`sources.fval` / `sources.log`).
//!
//! Replaces the plain-text `sources.tsv` index for `--no-copy` builders and `cfs-sync serve`:
//! - Base snapshot `<cas>/sources.fval`: `fval4` buffer with an appended Robin Hood hash index
//!   containing two 256-way [`ShardedMap`]s:
//!   - `by_digest` (`ShardMode::FirstByte`): 32-byte fs-verity SHA-256 digest -> `LIST` of up to 8
//!     native source paths (most recent first, arbitrary OS bytes).
//!   - `by_ino` (`ShardMode::Murmur3`): `[dev LE; 8] ++ [ino LE; 8]` -> `[size, mtime_sec, mtime_nsec, digest]`,
//!     acting as a builder stat cache when kernel `fs-verity` is unavailable.
//! - Append delta `<cas>/sources.log`: self-delimited `fval2` records appended incrementally and
//!   atomically compacted into `sources.fval` under an exclusive `flock` on `<cas>/.sources.lock`.
//! - Always non-authoritative: corrupt/missing files degrade cleanly, and `<cas>/sources.tsv` is
//!   still accepted as a read-only legacy fallback (and migrated on first compaction).

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use fval::flat::{append_index_with_limit, Builder, Flat, IndexMode, IndexOptions, Kind, Val};
use fval::sharded::{ShardMode, ShardedMap, ShardedMapBuilder};
use fval::wire::{Decoder, Encoder};
use fval::DEFAULT_MAX_ITEMS;
use rustix::fs::{fchmod, flock, open, FlockOperation, Mode, OFlags};
use tempfile::NamedTempFile;

const SOURCES_FVAL_FILE: &str = "sources.fval";
const SOURCES_LOG_FILE: &str = "sources.log";
const SOURCES_TSV_FILE: &str = "sources.tsv";
const SOURCES_LOCK_FILE: &str = ".sources.lock";

const SOURCES_FVAL_VERSION: u64 = 1;
const MAX_PATHS_PER_DIGEST: usize = 8;

const COMPACT_LOG_BYTES: u64 = 256 * 1024;
const COMPACT_LOG_RECORDS: usize = 1024;

const ROOT_TAG_VERSION: u32 = 1;
const ROOT_TAG_BY_DIGEST: u32 = 2;
const ROOT_TAG_BY_INO: u32 = 3;

const LOG_TAG_DIGEST: u32 = 1;
const LOG_TAG_PATH: u32 = 2;
const LOG_TAG_DEV: u32 = 3;
const LOG_TAG_INO: u32 = 4;
const LOG_TAG_SIZE: u32 = 5;
const LOG_TAG_MTIME_SEC: u32 = 6;
const LOG_TAG_MTIME_NSEC: u32 = 7;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StatCacheEntry {
    size: u64,
    mtime_sec: i64,
    mtime_nsec: u32,
    digest: [u8; 32],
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

/// Combined read view over `<cas>/sources.fval` and its append-only delta `<cas>/sources.log`.
#[derive(Debug, Default)]
pub struct SourcesIndex {
    base: Option<Vec<u8>>,
    delta_by_digest: HashMap<[u8; 32], Vec<PathBuf>>,
    delta_by_ino: HashMap<(u64, u64), StatCacheEntry>,
    delta_records: usize,
}

impl SourcesIndex {
    /// Open the index in `cas`. Missing or corrupt cache files degrade cleanly to an empty view.
    pub fn open(cas: &Path) -> Self {
        let mut idx = Self::default();
        let fval_path = cas.join(SOURCES_FVAL_FILE);
        let log_path = cas.join(SOURCES_LOG_FILE);

        let has_fval_file = fval_path.is_file();
        let has_log_file = log_path.is_file();

        if has_fval_file {
            if let Ok(bytes) = fs::read(&fval_path) {
                if validate_base_bytes(&bytes) {
                    idx.base = Some(bytes);
                }
            }
        }

        if has_log_file {
            if let Ok(bytes) = fs::read(&log_path) {
                idx.replay_log_bytes(&bytes);
            }
        }

        if !has_fval_file && !has_log_file {
            idx.load_legacy_tsv(&cas.join(SOURCES_TSV_FILE));
        }

        idx
    }

    /// Returns `true` if `path` is already recorded as one of the candidate paths for `digest`.
    pub fn has_path_for_digest(&self, digest: &[u8; 32], path: &Path) -> bool {
        self.paths_for_digest(digest)
            .map(|paths| paths.iter().any(|p| p == path))
            .unwrap_or(false)
    }

    /// Append or compact a batch of source records into `<cas>/sources.fval` / `<cas>/sources.log`.
    pub fn record_batch(cas: &Path, records: &[SourceRecord]) -> Result<usize> {
        Self::record_batch_with_limits(cas, records, COMPACT_LOG_BYTES, COMPACT_LOG_RECORDS)
    }

    pub(crate) fn record_batch_with_limits(
        cas: &Path,
        records: &[SourceRecord],
        max_log_bytes: u64,
        max_log_records: usize,
    ) -> Result<usize> {
        if records.is_empty() {
            return Ok(0);
        }

        let _lock = lock_sources_exclusive(cas)?;
        let fval_path = cas.join(SOURCES_FVAL_FILE);
        let log_path = cas.join(SOURCES_LOG_FILE);

        let encoded_batch = encode_log_batch(records)?;
        let base_ok = fval_path.is_file()
            && fs::read(&fval_path)
                .map(|b| validate_base_bytes(&b))
                .unwrap_or(false);

        let need_compact = if !base_ok {
            true
        } else if let Ok(meta) = fs::metadata(&log_path) {
            let projected_bytes = meta.len().saturating_add(encoded_batch.len() as u64);
            if projected_bytes >= max_log_bytes {
                true
            } else if meta.len() > 0 {
                let existing_count = fs::read(&log_path)
                    .map(|b| count_log_records(&b))
                    .unwrap_or(usize::MAX);
                existing_count.saturating_add(records.len()) >= max_log_records
            } else {
                records.len() >= max_log_records
            }
        } else {
            encoded_batch.len() as u64 >= max_log_bytes || records.len() >= max_log_records
        };

        if need_compact {
            compact_into_fval(cas, &fval_path, &log_path, records)?;
        } else {
            let mut file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&log_path)
                .with_context(|| format!("opening {:?} for append", log_path))?;
            file.write_all(&encoded_batch)
                .with_context(|| format!("appending {} bytes to {:?}", encoded_batch.len(), log_path))?;
        }

        Ok(records.len())
    }

    fn base_roots(&self) -> Option<(ShardedMap<'_>, ShardedMap<'_>)> {
        let bytes = self.base.as_deref()?;
        let flat = Flat::from_bytes(bytes).ok()?;
        let root = flat.root();
        let by_digest_val = root.tag(ROOT_TAG_BY_DIGEST).ok()??;
        let by_ino_val = root.tag(ROOT_TAG_BY_INO).ok()??;
        let by_digest = ShardedMap::from_val(by_digest_val, ShardMode::FirstByte).ok()?;
        let by_ino = ShardedMap::from_val(by_ino_val, ShardMode::Murmur3).ok()?;
        Some((by_digest, by_ino))
    }

    fn replay_log_bytes(&mut self, bytes: &[u8]) {
        let mut dec = Decoder::new(bytes);
        while !dec.is_finished() {
            let Ok(rec) = decode_log_record(&mut dec) else {
                // Stop cleanly on truncated/corrupt trailing record (e.g. crash mid-append).
                break;
            };
            self.delta_records += 1;
            let list = self.delta_by_digest.entry(rec.digest).or_default();
            push_front_dedup(list, rec.source.path, MAX_PATHS_PER_DIGEST);
            self.delta_by_ino.insert(
                (rec.source.dev, rec.source.ino),
                StatCacheEntry {
                    size: rec.source.size,
                    mtime_sec: rec.source.mtime_sec,
                    mtime_nsec: rec.source.mtime_nsec,
                    digest: rec.digest,
                },
            );
        }
    }

    fn load_legacy_tsv(&mut self, tsv_path: &Path) {
        let Ok(text) = fs::read_to_string(tsv_path) else {
            return;
        };
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((hex_str, file_path)) = line.split_once('\t') else {
                continue;
            };
            if hex_str.len() != 64 {
                continue;
            }
            let mut digest = [0u8; 32];
            if hex::decode_to_slice(hex_str, &mut digest).is_ok()
                && Path::new(file_path).is_absolute()
            {
                let list = self.delta_by_digest.entry(digest).or_default();
                push_front_dedup(list, PathBuf::from(file_path), MAX_PATHS_PER_DIGEST);
            }
        }
    }
}

impl ObjectIndex for SourcesIndex {
    fn paths_for_digest(&self, digest: &[u8; 32]) -> Result<Vec<PathBuf>> {
        let mut out = Vec::new();
        if let Some(delta_paths) = self.delta_by_digest.get(digest) {
            for p in delta_paths {
                if !out.contains(p) {
                    out.push(p.clone());
                    if out.len() >= MAX_PATHS_PER_DIGEST {
                        return Ok(out);
                    }
                }
            }
        }

        if let Some((by_digest, _)) = self.base_roots() {
            if let Ok(Some(list_val)) = by_digest.get_bytes(digest) {
                if list_val.kind() == Ok(Kind::List) {
                    let count = list_val.len().unwrap_or(0);
                    for i in 0..count {
                        let Ok(item) = list_val.at(i) else {
                            continue;
                        };
                        let Ok(raw) = item.as_bytes() else {
                            continue;
                        };
                        let p = PathBuf::from(OsStr::from_bytes(raw));
                        if !out.contains(&p) {
                            out.push(p);
                            if out.len() >= MAX_PATHS_PER_DIGEST {
                                break;
                            }
                        }
                    }
                }
            }
        }

        Ok(out)
    }

    fn lookup_stat(
        &self,
        dev: u64,
        ino: u64,
        size: u64,
        mtime_sec: i64,
        mtime_nsec: u32,
    ) -> Result<Option<[u8; 32]>> {
        if let Some(entry) = self.delta_by_ino.get(&(dev, ino)) {
            if entry.size == size
                && entry.mtime_sec == mtime_sec
                && entry.mtime_nsec == mtime_nsec
            {
                return Ok(Some(entry.digest));
            }
            return Ok(None);
        }

        if let Some((_, by_ino)) = self.base_roots() {
            let key = encode_ino_key(dev, ino);
            if let Some(val) = by_ino.get_bytes(&key)? {
                if let Some(entry) = decode_stat_val(val) {
                    if entry.size == size
                        && entry.mtime_sec == mtime_sec
                        && entry.mtime_nsec == mtime_nsec
                    {
                        return Ok(Some(entry.digest));
                    }
                }
            }
        }

        Ok(None)
    }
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

fn validate_base_bytes(bytes: &[u8]) -> bool {
    let Ok(flat) = Flat::from_bytes(bytes) else {
        return false;
    };
    let max_items = (bytes.len() / 4).max(DEFAULT_MAX_ITEMS);
    if flat
        .validate_with_limits(fval::DEFAULT_MAX_DEPTH, max_items)
        .is_err()
    {
        return false;
    }
    let root = flat.root();
    if root.kind() != Ok(Kind::Tagged) {
        return false;
    }
    let Ok(Some(ver)) = root.tag(ROOT_TAG_VERSION) else {
        return false;
    };
    if ver.as_u64() != Ok(SOURCES_FVAL_VERSION) {
        return false;
    }
    let Ok(Some(d_val)) = root.tag(ROOT_TAG_BY_DIGEST) else {
        return false;
    };
    let Ok(Some(i_val)) = root.tag(ROOT_TAG_BY_INO) else {
        return false;
    };
    ShardedMap::from_val(d_val, ShardMode::FirstByte).is_ok()
        && ShardedMap::from_val(i_val, ShardMode::Murmur3).is_ok()
}

fn compact_into_fval(
    cas: &Path,
    fval_path: &Path,
    log_path: &Path,
    new_records: &[SourceRecord],
) -> Result<()> {
    let current = SourcesIndex::open(cas);

    let mut by_digest: ShardedMapBuilder<Vec<PathBuf>> =
        ShardedMapBuilder::new(ShardMode::FirstByte);
    let mut by_ino: ShardedMapBuilder<StatCacheEntry> = ShardedMapBuilder::new(ShardMode::Murmur3);

    // 1. Seed from base snapshot (preserving existing newest-first order).
    if let Some((base_digest, base_ino)) = current.base_roots() {
        base_digest.for_each(|k, val| {
            if k.len() == 32 && val.kind() == Ok(Kind::List) {
                let mut paths = Vec::new();
                let n = val.len().unwrap_or(0);
                for i in 0..n {
                    if let Ok(item) = val.at(i) {
                        if let Ok(raw) = item.as_bytes() {
                            let p = PathBuf::from(OsStr::from_bytes(raw));
                            if !paths.contains(&p) {
                                paths.push(p);
                                if paths.len() >= MAX_PATHS_PER_DIGEST {
                                    break;
                                }
                            }
                        }
                    }
                }
                if !paths.is_empty() {
                    by_digest.insert(k.to_vec(), paths);
                }
            }
            Ok(())
        })?;

        base_ino.for_each(|k, val| {
            if k.len() == 16 {
                if let Some(entry) = decode_stat_val(val) {
                    by_ino.insert(k.to_vec(), entry);
                }
            }
            Ok(())
        })?;
    }

    // 2. Apply delta records (`delta_by_digest` is stored newest-first, so iterate `.rev()`
    //    when pushing to front to preserve exact chronological order).
    for (digest, paths) in &current.delta_by_digest {
        let entry = by_digest.entry(digest.to_vec()).or_default();
        for p in paths.iter().rev() {
            push_front_dedup(entry, p.clone(), MAX_PATHS_PER_DIGEST);
        }
    }
    for (&(dev, ino), &stat_entry) in &current.delta_by_ino {
        by_ino.insert(encode_ino_key(dev, ino).to_vec(), stat_entry);
    }

    // 3. Apply the new batch in forward order (last entry becomes most-recent).
    for rec in new_records {
        let entry = by_digest.entry(rec.digest.to_vec()).or_default();
        push_front_dedup(entry, rec.source.path.clone(), MAX_PATHS_PER_DIGEST);
        by_ino.insert(
            encode_ino_key(rec.source.dev, rec.source.ino).to_vec(),
            StatCacheEntry {
                size: rec.source.size,
                mtime_sec: rec.source.mtime_sec,
                mtime_nsec: rec.source.mtime_nsec,
                digest: rec.digest,
            },
        );
    }

    // 4. Serialize into canonical sorted `fval4` + O(1) hash index.
    let mut b = Builder::new_vec().with_sorted(true);
    b.begin_tagged()?;
    b.u64(ROOT_TAG_VERSION as u64)?;
    b.u64(SOURCES_FVAL_VERSION)?;

    b.u64(ROOT_TAG_BY_DIGEST as u64)?;
    by_digest.write_into(&mut b, |b, paths| {
        b.begin_list()?;
        for p in paths {
            b.bytes(p.as_os_str().as_bytes())?;
        }
        b.end()
    })?;

    b.u64(ROOT_TAG_BY_INO as u64)?;
    by_ino.write_into(&mut b, |b, stat| {
        b.begin_list()?;
        b.u64(stat.size)?;
        b.i64(stat.mtime_sec)?;
        b.u64(stat.mtime_nsec as u64)?;
        b.bytes(&stat.digest)?;
        b.end()
    })?;

    b.end()?;
    let mut buf = b.finish_vec()?;

    let max_items = (buf.len() / 4).max(DEFAULT_MAX_ITEMS);
    let opts = IndexOptions {
        mode: IndexMode::CompactHash,
        min_entries: 4,
        index_tagged: false,
        seed: 0,
    };
    append_index_with_limit(&mut buf, opts, max_items)
        .context("building hash index for sources.fval")?;

    let mut tmp = NamedTempFile::new_in(cas)
        .with_context(|| format!("staging {} in {:?}", SOURCES_FVAL_FILE, cas))?;
    tmp.write_all(&buf)?;
    tmp.as_file().flush()?;
    fchmod(tmp.as_file(), Mode::from_raw_mode(0o644))?;
    tmp.persist(fval_path)
        .with_context(|| format!("persisting {:?}", fval_path))?;

    match fs::remove_file(log_path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("removing compacted {:?}", log_path)),
    }

    Ok(())
}

fn encode_log_batch(records: &[SourceRecord]) -> Result<Vec<u8>> {
    let mut enc = Encoder::to_vec();
    for rec in records {
        enc.tagged_sorted(|tw| {
            tw.field_bytes(LOG_TAG_DIGEST, &rec.digest)?;
            tw.field_bytes(LOG_TAG_PATH, rec.source.path.as_os_str().as_bytes())?;
            tw.field_u64(LOG_TAG_DEV, rec.source.dev)?;
            tw.field_u64(LOG_TAG_INO, rec.source.ino)?;
            tw.field_u64(LOG_TAG_SIZE, rec.source.size)?;
            tw.field_i64(LOG_TAG_MTIME_SEC, rec.source.mtime_sec)?;
            tw.field_u64(LOG_TAG_MTIME_NSEC, rec.source.mtime_nsec as u64)?;
            Ok(())
        })?;
    }
    Ok(enc.finish_vec())
}

fn count_log_records(bytes: &[u8]) -> usize {
    let mut dec = Decoder::new(bytes);
    let mut count = 0usize;
    while !dec.is_finished() {
        if dec.skip().is_err() {
            break;
        }
        count += 1;
    }
    count
}

fn decode_log_record(dec: &mut Decoder<'_>) -> fval::Result<SourceRecord> {
    dec.begin_tagged()?;
    let mut digest: Option<[u8; 32]> = None;
    let mut path: Option<PathBuf> = None;
    let mut dev: Option<u64> = None;
    let mut ino: Option<u64> = None;
    let mut size: Option<u64> = None;
    let mut mtime_sec: Option<i64> = None;
    let mut mtime_nsec: Option<u32> = None;

    while let Some(tag) = dec.next_tag()? {
        match tag {
            LOG_TAG_DIGEST => {
                let raw = dec.bytes()?;
                if raw.len() != 32 {
                    return Err(fval::Error::Invalid);
                }
                let mut d = [0u8; 32];
                d.copy_from_slice(raw);
                digest = Some(d);
            }
            LOG_TAG_PATH => {
                let raw = dec.bytes()?;
                let p = PathBuf::from(OsStr::from_bytes(raw));
                if !p.is_absolute() {
                    return Err(fval::Error::Invalid);
                }
                path = Some(p);
            }
            LOG_TAG_DEV => dev = Some(dec.u64()?),
            LOG_TAG_INO => ino = Some(dec.u64()?),
            LOG_TAG_SIZE => size = Some(dec.u64()?),
            LOG_TAG_MTIME_SEC => mtime_sec = Some(dec.i64()?),
            LOG_TAG_MTIME_NSEC => {
                let nsec = dec.u64()?;
                mtime_nsec = Some(u32::try_from(nsec).map_err(|_| fval::Error::Bounds)?);
            }
            _ => dec.skip()?,
        }
    }

    Ok(SourceRecord {
        digest: digest.ok_or(fval::Error::Invalid)?,
        source: IndexedSource {
            path: path.ok_or(fval::Error::Invalid)?,
            dev: dev.ok_or(fval::Error::Invalid)?,
            ino: ino.ok_or(fval::Error::Invalid)?,
            size: size.ok_or(fval::Error::Invalid)?,
            mtime_sec: mtime_sec.ok_or(fval::Error::Invalid)?,
            mtime_nsec: mtime_nsec.ok_or(fval::Error::Invalid)?,
        },
    })
}

#[inline]
fn encode_ino_key(dev: u64, ino: u64) -> [u8; 16] {
    let mut key = [0u8; 16];
    key[..8].copy_from_slice(&dev.to_le_bytes());
    key[8..16].copy_from_slice(&ino.to_le_bytes());
    key
}

fn decode_stat_val(val: Val<'_>) -> Option<StatCacheEntry> {
    if val.kind().ok()? != Kind::List || val.len().ok()? < 4 {
        return None;
    }
    let size = val.at(0).ok()?.as_u64().ok()?;
    let mtime_sec = val.at(1).ok()?.as_i64().ok()?;
    let mtime_nsec = u32::try_from(val.at(2).ok()?.as_u64().ok()?).ok()?;
    let digest_raw = val.at(3).ok()?.as_bytes().ok()?;
    if digest_raw.len() != 32 {
        return None;
    }
    let mut digest = [0u8; 32];
    digest.copy_from_slice(digest_raw);
    Some(StatCacheEntry {
        size,
        mtime_sec,
        mtime_nsec,
        digest,
    })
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

#[cfg(test)]
mod tests {
    use super::*;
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
    fn round_trip_base_delta_compaction_and_stat_cache() {
        let dir = TempDir::new().unwrap();
        let cas = dir.path();

        // First write creates sources.fval directly (no sources.fval existed yet).
        let r1 = make_rec(1, "/store/pkg-a/bin/one", 10, 101, 4096, 1_700_000_001);
        let r2 = make_rec(2, "/store/pkg-b/bin/two\twith-tab", 10, 102, 8192, -5);
        assert_eq!(SourcesIndex::record_batch(cas, &[r1.clone(), r2.clone()]).unwrap(), 2);
        assert!(cas.join(SOURCES_FVAL_FILE).is_file());
        assert!(!cas.join(SOURCES_LOG_FILE).exists());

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
        // Mismatched size or mtime misses stat cache.
        assert_eq!(idx.lookup_stat(10, 102, 8193, -5, 123_456_789).unwrap(), None);
        assert_eq!(idx.lookup_stat(10, 102, 8192, -4, 123_456_789).unwrap(), None);
        assert_eq!(idx.lookup_stat(10, 102, 8192, -5, 0).unwrap(), None);

        // Append delta (limit = 4 records -> stays in sources.log).
        let r3 = make_rec(1, "/store/pkg-c/bin/one-dup", 10, 103, 4096, 1_700_000_009);
        assert_eq!(
            SourcesIndex::record_batch_with_limits(cas, &[r3.clone()], 64 * 1024, 4).unwrap(),
            1
        );
        assert!(cas.join(SOURCES_LOG_FILE).is_file());

        let idx2 = SourcesIndex::open(cas);
        // Most recent path comes first across delta + base.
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

        // Trigger compaction (limit = 2 records) and verify sources.log is removed.
        let r4 = make_rec(3, "/store/pkg-d/bin/three", 11, 200, 999, 1_700_000_020);
        assert_eq!(
            SourcesIndex::record_batch_with_limits(cas, &[r4.clone()], 64 * 1024, 2).unwrap(),
            1
        );
        assert!(!cas.join(SOURCES_LOG_FILE).exists());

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
    fn caps_paths_per_digest_and_degrades_on_corrupt_files() {
        let dir = TempDir::new().unwrap();
        let cas = dir.path();

        let recs: Vec<SourceRecord> = (0..12u8)
            .map(|i| make_rec(7, &format!("/store/p/{i}"), 1, i as u64 + 1, 100, i as i64))
            .collect();
        SourcesIndex::record_batch(cas, &recs).unwrap();

        let idx = SourcesIndex::open(cas);
        let paths = idx.paths_for_digest(&recs[0].digest).unwrap();
        assert_eq!(paths.len(), MAX_PATHS_PER_DIGEST);
        assert_eq!(paths[0], PathBuf::from("/store/p/11"));
        assert_eq!(paths[MAX_PATHS_PER_DIGEST - 1], PathBuf::from("/store/p/4"));

        // Corrupt sources.fval and append one valid delta + trailing torn garbage.
        fs::write(cas.join(SOURCES_FVAL_FILE), b"corrupt-fval-bytes").unwrap();
        let extra = make_rec(9, "/store/recovered", 2, 50, 200, 10);
        let mut log_bytes = encode_log_batch(&[extra.clone()]).unwrap();
        log_bytes.extend_from_slice(&[0xF4, 0x01, 0x84, 0xAA]); // truncated record tail
        fs::write(cas.join(SOURCES_LOG_FILE), &log_bytes).unwrap();

        let recovered = SourcesIndex::open(cas);
        assert_eq!(recovered.paths_for_digest(&recs[0].digest).unwrap(), Vec::<PathBuf>::new());
        assert_eq!(
            recovered.paths_for_digest(&extra.digest).unwrap(),
            vec![PathBuf::from("/store/recovered")]
        );
        assert_eq!(
            recovered.lookup_stat(2, 50, 200, 10, 123_456_789).unwrap(),
            Some(extra.digest)
        );
    }

    #[test]
    fn legacy_sources_tsv_fallback_and_migration() {
        let dir = TempDir::new().unwrap();
        let cas = dir.path();

        let digest = [0xAB; 32];
        fs::write(
            cas.join(SOURCES_TSV_FILE),
            format!("{}\t/legacy/store/file\n", hex::encode(digest)),
        )
        .unwrap();

        let idx = SourcesIndex::open(cas);
        assert_eq!(
            idx.paths_for_digest(&digest).unwrap(),
            vec![PathBuf::from("/legacy/store/file")]
        );

        // First write compacts legacy TSV into sources.fval.
        let r = make_rec(0xCD, "/new/store/file", 3, 7, 500, 42);
        SourcesIndex::record_batch(cas, &[r.clone()]).unwrap();
        assert!(cas.join(SOURCES_FVAL_FILE).is_file());

        let idx2 = SourcesIndex::open(cas);
        assert_eq!(
            idx2.paths_for_digest(&digest).unwrap(),
            vec![PathBuf::from("/legacy/store/file")]
        );
        assert_eq!(
            idx2.paths_for_digest(&r.digest).unwrap(),
            vec![PathBuf::from("/new/store/file")]
        );
    }
}
