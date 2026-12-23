//! Native-path materialization (`--native`) for `composefs-sync pull`.
//!
//! Instead of writing content-addressed payload files into `<cas>/objects/xx/<62-hex>`,
//! `--native` validates a native-redirect EROFS image, deduplicates against local
//! files via `<cas>/sources.redb` and existing verified files, writes missing objects
//! directly to their canonical tree paths under `--native <DIR>` with kernel `fs-verity`,
//! hardlinks any duplicate paths within `<DIR>`, and updates `<cas>/sources.redb`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{bail, ensure, Context, Result};
use rustix::fs::{
    fchmod, fstat, ioctl_ficlone, linkat, mkdirat, openat, renameat, statat, unlinkat, AtFlags,
    FileType, Mode, OFlags, CWD,
};
use rustix::io::Errno;

use crate::erofs::collect_external_files;
#[cfg(feature = "index")]
use crate::index::{IndexedSource, SourceRecord};
use crate::index::{ObjectIndex, SourcesIndex};
use crate::store::{CasStore, HashingWriter};
use fs_verity::{
    digest_to_object_pathname, enable_verity_with_retry, enable_verity_with_temp_write,
    is_verity_unsupported_enable, is_verity_unsupported_measure, measure_verity,
    measure_verity_with_fallback, parse_object_pathname, EnableVerityError, FsVerityHasher,
    MeasureVerityError, Sha256HashValue,
};

static NATIVE_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Materialization target for one content digest inside a `--native` directory.
#[derive(Debug, Clone)]
pub struct NativeDigestTarget {
    /// Canonical relative path inside `native_root` (no leading `/`).
    pub canonical_rel: PathBuf,
    /// Additional relative paths inside `native_root` that hardlink to `canonical_rel`.
    pub alias_rels: Vec<PathBuf>,
    /// Read-only target mode (`0o444` or `0o555` if any alias/entry is executable).
    pub mode: u32,
    /// Expected byte length.
    pub size: u64,
}

/// Validated materialization plan extracted from a native-redirect EROFS image.
#[derive(Debug, Clone)]
pub struct NativePlan {
    pub targets_by_digest: BTreeMap<[u8; 32], NativeDigestTarget>,
    pub required: BTreeSet<[u8; 32]>,
}

/// Validate a `--native <DIR>` root path and normalize it to a canonical path safe
/// for composefs `basedir=...` mount options.
pub fn validate_basedir_path(dir: &Path) -> Result<PathBuf> {
    fs::create_dir_all(dir)
        .with_context(|| format!("creating native data directory {:?}", dir))?;
    let canon = dir
        .canonicalize()
        .with_context(|| format!("canonicalizing native data directory {:?}", dir))?;
    ensure!(
        canon.is_absolute(),
        "native data directory must resolve to an absolute path: {:?}",
        canon
    );
    let s = canon
        .to_str()
        .with_context(|| format!("native data directory is not valid UTF-8: {:?}", canon))?;
    ensure!(
        !s.contains(['\n', '\r', ',', '\0']),
        "native data directory contains forbidden character (newline, comma, or NUL): {:?}",
        canon
    );
    Ok(canon)
}

fn validate_native_rel_path(raw: &[u8]) -> Result<PathBuf> {
    ensure!(
        !raw.contains(&0),
        "native EROFS path contains NUL byte"
    );
    let trimmed = raw
        .strip_prefix(b"/")
        .with_context(|| format!("native EROFS path missing leading '/': {:?}", String::from_utf8_lossy(raw)))?;
    ensure!(
        !trimmed.is_empty(),
        "native EROFS path cannot be root '/'"
    );

    let mut out = PathBuf::new();
    for seg in trimmed.split(|&b| b == b'/') {
        ensure!(
            !seg.is_empty() && seg != b"." && seg != b"..",
            "invalid component in native EROFS path: {:?}",
            String::from_utf8_lossy(raw)
        );
        out.push(OsStr::from_bytes(seg));
    }
    Ok(out)
}

impl NativePlan {
    /// Extract and validate all native-redirect targets from an EROFS image.
    pub fn from_erofs(erofs: &[u8]) -> Result<Self> {
        let entries = collect_external_files(erofs)?;
        let mut targets_by_digest: BTreeMap<[u8; 32], NativeDigestTarget> = BTreeMap::new();
        let mut path_to_digest: HashMap<PathBuf, [u8; 32]> = HashMap::new();

        for entry in entries {
            let entry_rel = validate_native_rel_path(&entry.path)?;
            let raw_redirect = entry.redirect.as_deref().with_context(|| {
                format!(
                    "EROFS entry {:?} is missing `trusted.overlay.redirect`; use `--native` image",
                    entry_rel
                )
            })?;
            let redirect_rel = validate_native_rel_path(raw_redirect)?;

            let trimmed_redirect = raw_redirect.strip_prefix(b"/").unwrap_or(raw_redirect);
            if parse_object_pathname(trimmed_redirect) == Some(entry.digest)
                && redirect_rel != entry_rel
            {
                bail!(
                    "image uses CAS /xx/<62-hex> redirects, not native redirects; rebuild with `nix-cfs build --native` / `nix-cfs import --native`, or pull without `--native`"
                );
            }

            if let Some(prev) = path_to_digest.insert(redirect_rel.clone(), entry.digest) {
                ensure!(
                    prev == entry.digest,
                    "conflicting digests for native redirect path {:?}",
                    redirect_rel
                );
            }
            if let Some(prev) = path_to_digest.insert(entry_rel.clone(), entry.digest) {
                ensure!(
                    prev == entry.digest,
                    "conflicting digests for native entry path {:?}",
                    entry_rel
                );
            }

            let want_exec = (entry.mode & 0o111) != 0;
            match targets_by_digest.get_mut(&entry.digest) {
                None => {
                    let mut alias_rels = Vec::new();
                    if entry_rel != redirect_rel {
                        alias_rels.push(entry_rel);
                    }
                    targets_by_digest.insert(
                        entry.digest,
                        NativeDigestTarget {
                            canonical_rel: redirect_rel,
                            alias_rels,
                            mode: if want_exec { 0o555 } else { 0o444 },
                            size: entry.size,
                        },
                    );
                }
                Some(existing) => {
                    ensure!(
                        existing.size == entry.size,
                        "conflicting sizes for digest {} ({} vs {})",
                        hex::encode(entry.digest),
                        existing.size,
                        entry.size
                    );
                    if want_exec {
                        existing.mode = 0o555;
                    }
                    if redirect_rel != existing.canonical_rel
                        && !existing.alias_rels.contains(&redirect_rel)
                    {
                        existing.alias_rels.push(redirect_rel);
                    }
                    if entry_rel != existing.canonical_rel
                        && !existing.alias_rels.contains(&entry_rel)
                    {
                        existing.alias_rels.push(entry_rel);
                    }
                }
            }
        }

        // Reject file-vs-directory ancestor conflicts within the plan.
        let mut ancestor_dirs: HashSet<PathBuf> = HashSet::new();
        for path in path_to_digest.keys() {
            let mut cur = path.as_path();
            while let Some(parent) = cur.parent() {
                if parent.as_os_str().is_empty() {
                    break;
                }
                ancestor_dirs.insert(parent.to_path_buf());
                cur = parent;
            }
        }
        for path in path_to_digest.keys() {
            ensure!(
                !ancestor_dirs.contains(path),
                "native target path {:?} conflicts between file and directory",
                path
            );
        }

        let required = targets_by_digest.keys().copied().collect();
        Ok(Self {
            targets_by_digest,
            required,
        })
    }
}

struct TempCleanup<'a> {
    dirfd: &'a OwnedFd,
    name: Option<String>,
}

impl Drop for TempCleanup<'_> {
    fn drop(&mut self) {
        if let Some(name) = self.name.take() {
            let _ = unlinkat(self.dirfd, &name, AtFlags::empty());
        }
    }
}

fn next_tmp_name(prefix: &str) -> String {
    let seq = NATIVE_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!(".{prefix}.{}.{}", std::process::id(), seq)
}

fn open_rel_readonly_nofollow(root_fd: &OwnedFd, rel: &Path) -> Result<Option<OwnedFd>> {
    let comps: Vec<&OsStr> = rel.iter().collect();
    let Some((leaf, parents)) = comps.split_last() else {
        bail!("empty relative path");
    };

    let mut cur: Option<OwnedFd> = None;
    for comp in parents {
        let dirfd = cur.as_ref().unwrap_or(root_fd);
        match openat(
            dirfd,
            *comp,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(next) => cur = Some(next),
            Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => return Ok(None),
            Err(e) => {
                return Err(e).with_context(|| format!("traversing native directory {:?}", comp));
            }
        }
    }

    let parent_fd = cur.as_ref().unwrap_or(root_fd);
    match openat(
        parent_fd,
        *leaf,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => Ok(Some(fd)),
        Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => Ok(None),
        Err(e) => Err(e).with_context(|| format!("opening native path {:?}", rel)),
    }
}

fn ensure_parent_dir(root_fd: &OwnedFd, rel: &Path) -> Result<(OwnedFd, OsString)> {
    let comps: Vec<&OsStr> = rel.iter().collect();
    let Some((leaf, parents)) = comps.split_last() else {
        bail!("empty relative path");
    };

    let mut cur: Option<OwnedFd> = None;
    for comp in parents {
        let dirfd = cur.as_ref().unwrap_or(root_fd);
        let next = match openat(
            dirfd,
            *comp,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => {
                match mkdirat(dirfd, *comp, Mode::from_raw_mode(0o755)) {
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(e) => {
                        return Err(e)
                            .with_context(|| format!("creating native directory {:?}", comp));
                    }
                }
                openat(
                    dirfd,
                    *comp,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .with_context(|| format!("opening newly created directory {:?}", comp))?
            }
            Err(Errno::NOTDIR | Errno::LOOP) => {
                let st = statat(dirfd, *comp, AtFlags::SYMLINK_NOFOLLOW)
                    .with_context(|| format!("statting conflicting component {:?}", comp))?;
                ensure!(
                    FileType::from_raw_mode(st.st_mode) != FileType::Directory,
                    "unexpected directory state at {:?}",
                    comp
                );
                unlinkat(dirfd, *comp, AtFlags::empty())
                    .with_context(|| format!("removing non-directory {:?} before mkdir", comp))?;
                match mkdirat(dirfd, *comp, Mode::from_raw_mode(0o755)) {
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(e) => {
                        return Err(e)
                            .with_context(|| format!("creating native directory {:?}", comp));
                    }
                }
                openat(
                    dirfd,
                    *comp,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .with_context(|| format!("opening replaced directory {:?}", comp))?
            }
            Err(e) => {
                return Err(e).with_context(|| format!("opening native directory {:?}", comp));
            }
        };
        cur = Some(next);
    }

    let parent_fd = match cur {
        Some(fd) => fd,
        None => root_fd.try_clone().context("cloning native root fd")?,
    };
    Ok((parent_fd, (*leaf).to_os_string()))
}

fn check_existing_native_target(
    fd: &OwnedFd,
    rel: &Path,
    expected: &[u8; 32],
    target_mode: u32,
    sources: &SourcesIndex,
    require_verity: bool,
    verify_existing: bool,
    unsigned: bool,
) -> Result<bool> {
    let st = fstat(fd).with_context(|| format!("statting native file {:?}", rel))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Ok(false);
    }

    let stat_cache_matches = || -> bool {
        if verify_existing {
            return false;
        }
        let Ok(size) = u64::try_from(st.st_size) else {
            return false;
        };
        sources
            .lookup_stat(
                st.st_dev as u64,
                st.st_ino as u64,
                size,
                st.st_mtime,
                st.st_mtime_nsec as u32,
            )
            .ok()
            .flatten()
            == Some(*expected)
    };

    let userspace_matches = || -> Result<bool> {
        let cloned = fd
            .try_clone()
            .with_context(|| format!("cloning fd for {:?}", rel))?;
        let mut file = File::from(cloned);
        std::io::Seek::rewind(&mut file)
            .with_context(|| format!("rewinding native file {:?}", rel))?;
        let actual: [u8; 32] = measure_verity_with_fallback::<Sha256HashValue>(&file)
            .with_context(|| format!("hashing existing native file {:?}", rel))?
            .into();
        Ok(actual == *expected)
    };

    let exec_matches = (st.st_mode & 0o111 != 0) == (target_mode & 0o111 != 0);

    if unsigned {
        if !exec_matches {
            return Ok(false);
        }
        return if stat_cache_matches() {
            Ok(true)
        } else {
            userspace_matches()
        };
    }

    match measure_verity::<Sha256HashValue>(fd) {
        Ok(measured) => Ok(<[u8; 32]>::from(measured) == *expected && exec_matches),
        Err(MeasureVerityError::VerityMissing) => {
            if !exec_matches || !userspace_matches()? {
                return Ok(false);
            }
            let seal_target_mode = || {
                if (st.st_mode & 0o7777) != target_mode {
                    let _ = fchmod(fd, Mode::from_raw_mode(target_mode));
                }
            };
            match enable_verity_with_temp_write::<Sha256HashValue>(fd, Some(target_mode)) {
                Ok(()) | Err(EnableVerityError::AlreadyEnabled) => {
                    let measured: [u8; 32] = measure_verity::<Sha256HashValue>(fd)
                        .with_context(|| format!("measuring verity after enable on {:?}", rel))?
                        .into();
                    let matched = measured == *expected;
                    if matched {
                        seal_target_mode();
                    }
                    Ok(matched)
                }
                Err(ref e) if is_verity_unsupported_enable(e) => {
                    if require_verity {
                        bail!(
                            "filesystem does not support fs-verity for {:?} (--require-verity set)",
                            rel
                        );
                    }
                    seal_target_mode();
                    Ok(true)
                }
                Err(e) => {
                    if require_verity {
                        return Err(anyhow::Error::new(e))
                            .with_context(|| format!("enabling fs-verity on {:?}", rel));
                    }
                    seal_target_mode();
                    Ok(true)
                }
            }
        }
        Err(ref e) if is_verity_unsupported_measure(e) => {
            if require_verity {
                bail!(
                    "filesystem does not support fs-verity for {:?} (--require-verity set)",
                    rel
                );
            }
            if !exec_matches {
                return Ok(false);
            }
            if stat_cache_matches() {
                Ok(true)
            } else {
                userspace_matches()
            }
        }
        Err(e) => {
            Err(anyhow::Error::new(e)).with_context(|| format!("measuring fs-verity on {:?}", rel))
        }
    }
}

fn try_reuse_local_digest(
    store: &CasStore,
    sources: &SourcesIndex,
    native_root: &Path,
    native_root_fd: &OwnedFd,
    digest: &[u8; 32],
    target: &NativeDigestTarget,
    require_verity: bool,
    unsigned: bool,
) -> Result<bool> {
    let mut candidates = sources.paths_for_digest(digest)?;
    let cas_obj = store
        .root()
        .join("objects")
        .join(digest_to_object_pathname(digest));
    if !candidates.contains(&cas_obj) {
        candidates.push(cas_obj);
    }

    let canon_abs = native_root.join(&target.canonical_rel);
    for cand_path in candidates {
        if cand_path == canon_abs {
            continue;
        }
        let cand_fd = match openat(
            CWD,
            &cand_path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(_) => continue,
        };
        let Ok(cand_st) = fstat(&cand_fd) else {
            continue;
        };
        if FileType::from_raw_mode(cand_st.st_mode) != FileType::RegularFile {
            continue;
        }
        let (digest_ok, has_verity) = match measure_verity::<Sha256HashValue>(&cand_fd) {
            Ok(measured) if measured == Sha256HashValue::from(*digest) => (true, true),
            Ok(_) => (false, true),
            Err(ref e)
                if matches!(e, MeasureVerityError::VerityMissing)
                    || is_verity_unsupported_measure(e) =>
            {
                let Ok(cloned) = cand_fd.try_clone() else {
                    continue;
                };
                let mut f = File::from(cloned);
                if std::io::Seek::rewind(&mut f).is_err() {
                    continue;
                }
                match measure_verity_with_fallback::<Sha256HashValue>(&f) {
                    Ok(actual) if actual == Sha256HashValue::from(*digest) => (true, false),
                    _ => (false, false),
                }
            }
            Err(_) => (false, false),
        };
        if !digest_ok {
            continue;
        }

        let (parent_fd, leaf_name) = ensure_parent_dir(native_root_fd, &target.canonical_rel)?;
        let parent_st = fstat(&parent_fd).context("statting native target parent directory")?;
        let can_hardlink = cand_st.st_dev == parent_st.st_dev
            && (cand_st.st_mode & 0o222) == 0
            && ((cand_st.st_mode & 0o111 != 0) == (target.mode & 0o111 != 0))
            && (has_verity || unsigned);

        if can_hardlink {
            let tmp_name = next_tmp_name("cfs-link");
            let mut cleanup = TempCleanup {
                dirfd: &parent_fd,
                name: Some(tmp_name.clone()),
            };
            let proc_fd = format!("/proc/self/fd/{}", cand_fd.as_raw_fd());
            let linked = linkat(
                CWD,
                &proc_fd,
                &parent_fd,
                &tmp_name,
                AtFlags::SYMLINK_FOLLOW,
            )
            .is_ok();
            if linked {
                renameat(&parent_fd, &tmp_name, &parent_fd, &leaf_name).with_context(|| {
                    format!("publishing reused native file {:?}", target.canonical_rel)
                })?;
                cleanup.name = None;
                drop(cleanup);
                if !unsigned {
                    File::from(parent_fd).sync_all()?;
                }
                return Ok(true);
            }
            drop(cleanup);
        }

        drop(parent_fd);
        let write_mode = if unsigned {
            crate::store::ObjectWriteMode::VerifyDigestOnly
        } else {
            crate::store::ObjectWriteMode::SealVerity { require_verity }
        };
        write_verified_native_object_with(
            native_root_fd,
            target,
            digest,
            write_mode,
            |writer| {
                if ioctl_ficlone(&writer.file, &cand_fd).is_ok() {
                    if let Some(hasher) = &mut writer.hasher {
                        let mut f = File::from(cand_fd);
                        io::Seek::rewind(&mut f)?;
                        io::copy(&mut f, hasher)?;
                    }
                } else {
                    let mut f = File::from(cand_fd);
                    io::Seek::rewind(&mut f)?;
                    io::copy(&mut f, writer)?;
                }
                Ok(())
            },
        )?;
        return Ok(true);
    }

    Ok(false)
}

/// Inspect existing files under `native_root`, reuse/hardlink matching local files indexed in
/// `<cas>/sources.redb` or `<cas>/objects`, and return only digests missing locally.
pub fn prepare_native_objects(
    store: &CasStore,
    native_root: &Path,
    native_root_fd: &OwnedFd,
    plan: &NativePlan,
    require_verity: bool,
    verify_existing: bool,
    unsigned: bool,
) -> Result<Vec<[u8; 32]>> {
    let sources = SourcesIndex::open(store.root());
    let mut missing = Vec::new();

    for (digest, target) in &plan.targets_by_digest {
        if let Some(fd) = open_rel_readonly_nofollow(native_root_fd, &target.canonical_rel)? {
            if check_existing_native_target(
                &fd,
                &target.canonical_rel,
                digest,
                target.mode,
                &sources,
                require_verity,
                verify_existing,
                unsigned,
            )? {
                continue;
            }
        }

        if try_reuse_local_digest(
            store,
            &sources,
            native_root,
            native_root_fd,
            digest,
            target,
            require_verity,
            unsigned,
        )? {
            continue;
        }

        missing.push(*digest);
    }

    Ok(missing)
}

/// Stream a verified object payload directly into a temporary file in its target native
/// Stage a native-redirect file, optionally verify its digest and enable kernel `fs-verity`
/// according to `mode`, set read-only permissions, and atomically publish via `renameat`.
pub fn write_verified_native_object_with(
    native_root_fd: &OwnedFd,
    target: &NativeDigestTarget,
    expected: &[u8; 32],
    mode: crate::store::ObjectWriteMode,
    fill: impl FnOnce(&mut HashingWriter) -> Result<()>,
) -> Result<()> {
    let seal_verity = mode.seal_verity();
    let require_verity = mode.require_verity();
    let unsigned = !seal_verity;
    let (parent_fd, leaf_name) = ensure_parent_dir(native_root_fd, &target.canonical_rel)?;
    let expected_hex = hex::encode(expected);
    let tmp_name = next_tmp_name("cfs-tmp");
    let mut cleanup = TempCleanup {
        dirfd: &parent_fd,
        name: Some(tmp_name.clone()),
    };

    let tmp_fd = openat(
        &parent_fd,
        &tmp_name,
        OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .with_context(|| format!("creating temporary native file for {:?}", target.canonical_rel))?;

    let mut writer = HashingWriter {
        file: File::from(tmp_fd),
        hasher: mode.verify_digest().then(FsVerityHasher::<Sha256HashValue>::new),
    };
    fill(&mut writer)
        .with_context(|| format!("receiving native object {:?}", target.canonical_rel))?;

    if let Some(mut hasher) = writer.hasher.take() {
        let actual: [u8; 32] = hasher.digest().into();
        ensure!(
            actual == *expected,
            "fs-verity digest mismatch for {:?}: expected {}, got {}",
            target.canonical_rel,
            expected_hex,
            hex::encode(actual)
        );
    }

    if !unsigned {
        writer
            .file
            .sync_all()
            .with_context(|| format!("syncing temporary native file {:?}", target.canonical_rel))?;
    }

    let ro_fd = openat(
        &parent_fd,
        &tmp_name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| {
        format!(
            "re-opening temporary native file {:?} read-only",
            target.canonical_rel
        )
    })?;
    drop(writer);

    if !unsigned {
        match enable_verity_with_retry::<Sha256HashValue>(&ro_fd) {
            Ok(()) | Err(EnableVerityError::AlreadyEnabled) => {
                let measured: [u8; 32] = measure_verity::<Sha256HashValue>(&ro_fd)
                    .with_context(|| {
                        format!(
                            "measuring fs-verity after enable on {:?}",
                            target.canonical_rel
                        )
                    })?
                    .into();
                ensure!(
                    measured == *expected,
                    "kernel fs-verity mismatch on {:?}: expected {}, got {}",
                    target.canonical_rel,
                    expected_hex,
                    hex::encode(measured)
                );
            }
            Err(ref e) if is_verity_unsupported_enable(e) => {
                if require_verity {
                    bail!(
                        "filesystem does not support fs-verity for {:?} (--require-verity set)",
                        target.canonical_rel
                    );
                }
            }
            Err(e) => {
                return Err(anyhow::Error::new(e)).with_context(|| {
                    format!("enabling fs-verity on {:?}", target.canonical_rel)
                });
            }
        }
    }
    fchmod(&ro_fd, Mode::from_raw_mode(target.mode)).with_context(|| {
        format!(
            "chmod {:o} on temporary native file {:?}",
            target.mode, target.canonical_rel
        )
    })?;
    drop(ro_fd);

    renameat(&parent_fd, &tmp_name, &parent_fd, &leaf_name)
        .with_context(|| format!("publishing native file {:?}", target.canonical_rel))?;
    cleanup.name = None;
    drop(cleanup);

    if !unsigned {
        File::from(parent_fd)
            .sync_all()
            .with_context(|| format!("syncing parent directory of {:?}", target.canonical_rel))?;
    }
    Ok(())
}

/// Hardlink all duplicate/alias native paths from their canonical native paths
/// and batch-record every materialized native path into `<cas>/sources.redb`.
pub fn finalize_native_pull(
    store: &CasStore,
    native_root: &Path,
    native_root_fd: &OwnedFd,
    plan: &NativePlan,
    unsigned: bool,
) -> Result<()> {
    #[cfg(feature = "index")]
    let mut records = Vec::new();
    #[cfg(not(feature = "index"))]
    let _ = store;

    for (digest, target) in &plan.targets_by_digest {
        let canon_fd = open_rel_readonly_nofollow(native_root_fd, &target.canonical_rel)?
            .with_context(|| {
                format!(
                    "missing canonical native file {:?} after pull",
                    target.canonical_rel
                )
            })?;
        let canon_st = fstat(&canon_fd)
            .with_context(|| format!("statting canonical native file {:?}", target.canonical_rel))?;

        #[cfg(feature = "index")]
        {
            let size = u64::try_from(canon_st.st_size).context("negative native file size")?;
            records.push(SourceRecord {
                digest: *digest,
                source: IndexedSource {
                    path: native_root.join(&target.canonical_rel),
                    dev: canon_st.st_dev as u64,
                    ino: canon_st.st_ino as u64,
                    size,
                    mtime_sec: canon_st.st_mtime,
                    mtime_nsec: canon_st.st_mtime_nsec as u32,
                },
            });
        }
        #[cfg(not(feature = "index"))]
        let _ = (digest, native_root);

        let (canon_parent_fd, canon_leaf) = if !target.alias_rels.is_empty() {
            let (p, l) = ensure_parent_dir(native_root_fd, &target.canonical_rel)?;
            (Some(p), Some(l))
        } else {
            (None, None)
        };

        for alias_rel in &target.alias_rels {
            let (alias_parent_fd, alias_leaf) = ensure_parent_dir(native_root_fd, alias_rel)?;
            let already_linked = match statat(&alias_parent_fd, &alias_leaf, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => st.st_dev == canon_st.st_dev && st.st_ino == canon_st.st_ino,
                Err(_) => false,
            };

            if !already_linked {
                let tmp_name = next_tmp_name("cfs-alias");
                let mut cleanup = TempCleanup {
                    dirfd: &alias_parent_fd,
                    name: Some(tmp_name.clone()),
                };
                linkat(
                    canon_parent_fd.as_ref().expect("canon parent fd").as_fd(),
                    canon_leaf.as_ref().expect("canon leaf"),
                    &alias_parent_fd,
                    &tmp_name,
                    AtFlags::empty(),
                )
                .with_context(|| {
                    format!(
                        "hardlinking alias {:?} -> {:?}",
                        alias_rel, target.canonical_rel
                    )
                })?;
                renameat(&alias_parent_fd, &tmp_name, &alias_parent_fd, &alias_leaf)
                    .with_context(|| format!("publishing alias hardlink {:?}", alias_rel))?;
                cleanup.name = None;
                drop(cleanup);
                if !unsigned {
                    File::from(alias_parent_fd).sync_all()?;
                }
            }

            #[cfg(feature = "index")]
            {
                let size = u64::try_from(canon_st.st_size).context("negative native file size")?;
                records.push(SourceRecord {
                    digest: *digest,
                    source: IndexedSource {
                        path: native_root.join(alias_rel),
                        dev: canon_st.st_dev as u64,
                        ino: canon_st.st_ino as u64,
                        size,
                        mtime_sec: canon_st.st_mtime,
                        mtime_nsec: canon_st.st_mtime_nsec as u32,
                    },
                });
            }
        }
    }

    #[cfg(feature = "index")]
    if !records.is_empty() {
        SourcesIndex::record_batch(store.root(), &records)?;
    }
    Ok(())
}
