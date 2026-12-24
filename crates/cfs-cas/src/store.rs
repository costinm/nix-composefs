//! Safe CAS repository operations for `composefs-sync`.

use std::collections::{BTreeSet, HashSet};
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use anyhow::{bail, ensure, Context, Result};
use rustix::fs::{
    fchmod, flock, fstat, linkat, mkdirat, open, openat, readlinkat, renameat, symlinkat, unlinkat,
    AtFlags, FileType, FlockOperation, Mode, OFlags, CWD,
};
use rustix::io::Errno;

use super::index::{ObjectIndex, SourcesIndex};
use fs_verity::{
    compute_verity_sha256 as compute_verity, digest_to_object_pathname, enable_verity_with_retry,
    enable_verity_with_temp_write, is_verity_unsupported_enable, is_verity_unsupported_measure,
    measure_verity, measure_verity_opt, measure_verity_with_fallback, parse_object_pathname,
    parse_sha256_digest, EnableVerityError, FsVerityHasher, MeasureVerityError, Sha256HashValue,
};

pub const MAX_CONTROL_FRAME: usize = 64 * 1024 * 1024;
pub const MAX_SIDECAR_SIZE: usize = 4 * 1024 * 1024;
pub const MAX_SIDECARS: usize = 16;

/// Detached signature or metadata sidecar attached to an EROFS image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sidecar {
    pub suffix: String,
    pub data: Vec<u8>,
}

/// Decoded EROFS image and sidecars carried in `RESP_REF_DATA` or `REQ_STAGE_REF`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefPayload {
    pub erofs_digest: [u8; 32],
    pub erofs: Vec<u8>,
    pub sidecars: Vec<Sidecar>,
}

/// Result of resolving and opening an image ref once.
pub struct OpenedRef {
    pub resolved_ref: String,
    pub leaf_ref: String,
    pub backing_path: PathBuf,
    pub file: File,
    pub bundle: RefBundle,
}

/// How downloaded CAS objects and EROFS images are verified and sealed on write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectWriteMode {
    /// Verify userspace `fsverity-sha256-12` digest, `sync_all`, and enable kernel `fs-verity`.
    SealVerity { require_verity: bool },
    /// Verify userspace `fsverity-sha256-12` digest, skip `sync_all` and kernel `fs-verity`.
    VerifyDigestOnly,
    /// Skip userspace digest hashing, `sync_all`, and kernel `fs-verity` (zip/tar-like
    /// streaming in unverified user mode over an authenticated transport).
    Unchecked,
}

impl ObjectWriteMode {
    pub fn seal_verity(self) -> bool {
        matches!(self, Self::SealVerity { .. })
    }

    pub fn require_verity(self) -> bool {
        matches!(self, Self::SealVerity { require_verity: true })
    }

    pub fn verify_digest(self) -> bool {
        !matches!(self, Self::Unchecked)
    }
}

/// Summary metadata for a ref discovered under `<cas>/images/refs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredRefEntry {
    pub ref_name: String,
    pub symlink_target: Option<String>,
    pub leaf_ref: String,
    pub erofs_digest: Option<[u8; 32]>,
    pub erofs_size: Option<u64>,
    pub sidecars: Vec<String>,
}

/// Parse a keyed detached signature suffix `.<16-hex-key-id>.sig`, returning `<key-id>`.
pub fn parse_keyed_sig_suffix(suffix: &str) -> Option<&str> {
    let key_id = suffix.strip_prefix('.')?.strip_suffix(".sig")?;
    (key_id.len() == 16
        && key_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .then_some(key_id)
}

/// Validate a detached signature filename suffix against the protocol allowlist
/// (`<16-hex-key-id>.sig` prefixed by `.`).
pub fn is_valid_sidecar_suffix(suffix: &str) -> bool {
    parse_keyed_sig_suffix(suffix).is_some()
}

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Local composefs CAS handle (`<cas>/objects`, `<cas>/images`).
pub struct CasStore {
    root: PathBuf,
    root_fd: OwnedFd,
    sources_index: OnceLock<SourcesIndex>,
}

/// Resolved EROFS image plus its optional signature/metadata sidecars.
#[derive(Debug, Clone)]
pub struct RefBundle {
    pub digest: [u8; 32],
    pub erofs: Vec<u8>,
    pub sidecars: Vec<Sidecar>,
}

impl RefBundle {
    pub fn into_payload(self) -> RefPayload {
        RefPayload {
            erofs_digest: self.digest,
            erofs: self.erofs,
            sidecars: self.sidecars,
        }
    }

    pub fn from_payload(payload: RefPayload) -> Result<Self> {
        Self::from_payload_with_verify(payload, true)
    }

    pub fn from_payload_with_verify(payload: RefPayload, verify_digest: bool) -> Result<Self> {
        if verify_digest {
            let actual = compute_verity(&payload.erofs);
            ensure!(
                actual == payload.erofs_digest,
                "EROFS fs-verity digest mismatch: expected {}, got {}",
                hex::encode(payload.erofs_digest),
                hex::encode(actual)
            );
        }
        Ok(Self {
            digest: payload.erofs_digest,
            erofs: payload.erofs,
            sidecars: payload.sidecars,
        })
    }
}

pub fn validate_ref_name(name: &str) -> Result<Vec<String>> {
    ensure!(!name.is_empty(), "image ref name cannot be empty");
    let mut parts = Vec::new();
    for component in Path::new(name).components() {
        match component {
            Component::Normal(p) => {
                let s = p
                    .to_str()
                    .with_context(|| format!("image ref name is not valid UTF-8: {name:?}"))?;
                parts.push(s.to_owned());
            }
            _ => bail!("invalid image ref name: {name:?}"),
        }
    }
    ensure!(!parts.is_empty(), "invalid image ref name: {name:?}");
    Ok(parts)
}

pub fn replace_symlinkat(target: &Path, dirfd: impl AsFd, name: &Path) -> Result<()> {
    match symlinkat(target, &dirfd, name) {
        Ok(()) => return Ok(()),
        Err(Errno::EXIST) => {}
        Err(e) => return Err(e.into()),
    }

    if let Ok(current) = readlinkat(&dirfd, name, []) {
        if current.into_bytes() == target.as_os_str().as_bytes() {
            return Ok(());
        }
    }

    let tmp_name = format!(
        ".symlink-{}-{}",
        std::process::id(),
        name.file_name()
            .map(|n| n.to_string_lossy())
            .unwrap_or_default()
    );
    let _ = unlinkat(&dirfd, &tmp_name, AtFlags::empty());
    symlinkat(target, &dirfd, &tmp_name)?;
    if let Err(e) = renameat(&dirfd, &tmp_name, &dirfd, name) {
        let _ = unlinkat(&dirfd, &tmp_name, AtFlags::empty());
        return Err(e.into());
    }
    Ok(())
}

impl CasStore {
    /// Open an existing composefs repository.
    pub fn open_existing(cas: &Path) -> Result<Self> {
        let root = cas
            .canonicalize()
            .with_context(|| format!("resolving composefs repository {:?}", cas))?;
        let root_fd = open(
            &root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| format!("opening composefs repository {:?}", root))?;
        Ok(Self {
            root,
            root_fd,
            sources_index: OnceLock::new(),
        })
    }

    /// Open or initialize a composefs repository for receiving objects, refs, and trust keys.
    pub fn open_or_create(cas: &Path) -> Result<Self> {
        fs::create_dir_all(cas.join("objects"))
            .with_context(|| format!("creating objects directory {:?}", cas.join("objects")))?;
        fs::create_dir_all(cas.join("images/refs")).with_context(|| {
            format!("creating refs directory {:?}", cas.join("images/refs"))
        })?;
        fs::create_dir_all(cas.join("trust"))
            .with_context(|| format!("creating trust directory {:?}", cas.join("trust")))?;
        Self::open_existing(cas)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Acquire a shared `flock` on the repository root so concurrent `gc` waits
    /// until diff + object writes + ref commit finish.
    pub fn lock_shared(&self) -> Result<File> {
        let fd = open(
            &self.root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| format!("opening {:?} for shared flock", self.root))?;
        let file = File::from(fd);
        flock(&file, FlockOperation::LockShared)
            .with_context(|| format!("acquiring shared flock on {:?}", self.root))?;
        Ok(file)
    }

    /// Acquire an exclusive `flock` on the repository root across mutating slot transitions.
    pub fn lock_exclusive(&self) -> Result<File> {
        let fd = open(
            &self.root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| format!("opening {:?} for exclusive flock", self.root))?;
        let file = File::from(fd);
        flock(&file, FlockOperation::LockExclusive)
            .with_context(|| format!("acquiring exclusive flock on {:?}", self.root))?;
        Ok(file)
    }

    fn load_sources_index(&self) -> &SourcesIndex {
        self.sources_index
            .get_or_init(|| SourcesIndex::open(&self.root))
    }

    fn resolve_ref_source(&self, ref_name: &str) -> Result<Option<PathBuf>> {
        validate_ref_name(ref_name)?;
        if ref_name.ends_with(".sig") {
            return Ok(None);
        }
        let ref_path = self.root.join("images/refs").join(ref_name);
        let source = match ref_path.canonicalize() {
            Ok(p) => p,
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                return Ok(None);
            }
            Err(e) => return Err(e).with_context(|| format!("resolving ref {:?}", ref_name)),
        };
        ensure!(
            source.starts_with(self.root.join("images"))
                || source.starts_with(self.root.join("objects")),
            "composefs ref {ref_name} resolves outside the image and object stores"
        );
        Ok(Some(source))
    }

    /// Resolve a user-supplied image name (`app` or `app.cfs`) to
    /// the stored ref name under `<cas>/images/refs/`.
    pub fn resolve_ref_name(&self, ref_name: &str) -> Result<Option<String>> {
        validate_ref_name(ref_name)?;
        if ref_name.ends_with(".sig") {
            return Ok(None);
        }
        let mut candidates = vec![ref_name.to_owned()];
        if !ref_name.ends_with(".cfs") && !ref_name.ends_with(".erofs") {
            candidates.push(format!("{ref_name}.cfs"));
        }
        for candidate in candidates {
            if self.resolve_ref_source(&candidate)?.is_some() {
                return Ok(Some(candidate));
            }
        }
        Ok(None)
    }

    /// Follow relative ref-to-ref symlinks staying strictly inside `<cas>/images/refs`
    /// to resolve the concrete target ref (e.g., `app.cfs -> app-2.cfs`), stopping before
    /// the symlink pointing out into `images/<hex>` or `objects/`.
    pub fn resolve_leaf_ref(&self, ref_name: &str) -> Result<String> {
        let refs_dir = self.root.join("images/refs");
        let mut cur = PathBuf::from(ref_name);
        for _ in 0..8 {
            let full = refs_dir.join(&cur);
            let Ok(meta) = fs::symlink_metadata(&full) else {
                break;
            };
            if !meta.file_type().is_symlink() {
                break;
            }
            let target = fs::read_link(&full)
                .with_context(|| format!("reading symlink {:?}", full))?;
            if target.is_absolute() {
                break;
            }
            let parent_rel = cur.parent().unwrap_or_else(|| Path::new(""));
            let joined = parent_rel.join(&target);
            let mut normalized = Vec::new();
            let mut escaped = false;
            for comp in joined.components() {
                match comp {
                    Component::Normal(c) => normalized.push(c.to_owned()),
                    Component::CurDir => {}
                    Component::ParentDir => {
                        if normalized.pop().is_none() {
                            escaped = true;
                            break;
                        }
                    }
                    Component::RootDir | Component::Prefix(_) => {
                        escaped = true;
                        break;
                    }
                }
            }
            if escaped || normalized.is_empty() {
                break;
            }
            let next: PathBuf = normalized.into_iter().collect();
            let next_str = next
                .to_str()
                .context("resolved ref path is not valid UTF-8")?
                .to_owned();
            if next_str == cur.to_string_lossy() {
                break;
            }
            cur = next;
        }
        Ok(cur.to_string_lossy().into_owned())
    }

    /// Open an image ref once, resolve intra-refs symlinks, read its EROFS bytes
    /// and sidecars, and return [`OpenedRef`].
    pub fn open_ref_bundle(&self, ref_name: &str) -> Result<Option<OpenedRef>> {
        let Some(resolved) = self.resolve_ref_name(ref_name)? else {
            return Ok(None);
        };
        let orig_parts = validate_ref_name(&resolved)?;
        let Some(source) = self.resolve_ref_source(&resolved)? else {
            return Ok(None);
        };
        let leaf_ref = self.resolve_leaf_ref(&resolved)?;
        let leaf_parts = validate_ref_name(&leaf_ref)?;
        let refs_dir = self.root.join("images/refs");
        let orig_path = refs_dir.join(&resolved);
        let leaf_path = refs_dir.join(&leaf_ref);

        let Some(mut file) = open_regular_optional(&source)? else {
            return Ok(None);
        };
        let len = file.metadata()?.len();
        ensure!(
            len <= MAX_CONTROL_FRAME as u64,
            "EROFS image {:?} size {} exceeds maximum {}",
            resolved,
            len,
            MAX_CONTROL_FRAME
        );
        let mut erofs = Vec::with_capacity(len as usize);
        file.read_to_end(&mut erofs)
            .with_context(|| format!("reading EROFS image for ref {:?}", resolved))?;
        io::Seek::rewind(&mut file)
            .with_context(|| format!("rewinding EROFS image {:?} after read", source))?;
        let digest = compute_verity(&erofs);
        let hex = hex::encode(digest);

        let leaf_parent = leaf_path.parent().unwrap_or(&refs_dir);
        let leaf_name = leaf_parts.last().expect("validated ref has leaf component");

        let mut sidecars = Vec::new();
        let mut seen = HashSet::new();
        // Collect signatures/sidecars from the concrete target ref first (important when resolving a slot alias).
        collect_sidecars_in_dir(leaf_parent, leaf_name, &mut seen, &mut sidecars)?;
        if leaf_ref != resolved {
            let orig_parent = orig_path.parent().unwrap_or(&refs_dir);
            let orig_name = orig_parts.last().expect("validated ref has leaf component");
            collect_sidecars_in_dir(orig_parent, orig_name, &mut seen, &mut sidecars)?;
        }
        collect_sidecars_in_dir(
            &self.root.join("images"),
            &hex,
            &mut seen,
            &mut sidecars,
        )?;
        sidecars.sort_by(|a, b| a.suffix.cmp(&b.suffix));
        ensure!(
            sidecars.len() <= MAX_SIDECARS,
            "ref {:?} has {} sidecars (max {MAX_SIDECARS})",
            resolved,
            sidecars.len()
        );

        Ok(Some(OpenedRef {
            resolved_ref: resolved,
            leaf_ref,
            backing_path: source,
            file,
            bundle: RefBundle {
                digest,
                erofs,
                sidecars,
            },
        }))
    }

    /// Enumerate refs under `<cas>/images/refs` with optional prefix filter, resolving
    /// slot symlink targets, EROFS digest/size (O(1) via canonical CAS path when possible),
    /// and signature sidecar suffixes.
    pub fn list_refs(&self, prefix: Option<&str>) -> Result<Vec<StoredRefEntry>> {
        if let Some(p) = prefix {
            ensure!(!p.is_empty(), "ref prefix cannot be empty");
            validate_ref_name(p)?;
        }
        let refs_dir = self.root.join("images/refs");
        if !refs_dir.is_dir() {
            return Ok(Vec::new());
        }
        let mut raw_refs = Vec::new();
        collect_ref_paths_recursive(&refs_dir, "", &mut raw_refs)?;
        raw_refs.sort();

        let prefix_slash = prefix.map(|p| format!("{p}/"));
        let mut out = Vec::new();
        for ref_name in raw_refs {
            if let Some(p) = prefix {
                if ref_name != p
                    && !prefix_slash
                        .as_deref()
                        .is_some_and(|ps| ref_name.starts_with(ps))
                    && !ref_name.starts_with(p)
                {
                    continue;
                }
            }
            let symlink_target = fs::read_link(refs_dir.join(&ref_name))
                .ok()
                .and_then(|t| t.to_str().map(str::to_owned))
                .filter(|t| !t.starts_with("../"));
            let leaf_ref = self.resolve_leaf_ref(&ref_name)?;
            let source_opt = self.resolve_ref_source(&ref_name).unwrap_or(None);

            let (erofs_digest, erofs_size) = match source_opt {
                Some(ref src) => {
                    if let Some(file) = open_regular_optional(src)? {
                        let size = file.metadata()?.len();
                        let digest = digest_from_backing_path(&self.root, src).or_else(|| {
                            measure_verity_with_fallback::<Sha256HashValue>(&file)
                                .ok()
                                .map(Into::into)
                        });
                        (digest, Some(size))
                    } else {
                        (None, None)
                    }
                }
                None => (None, None),
            };

            let mut sidecars = Vec::new();
            let mut seen = HashSet::new();
            let leaf_path = refs_dir.join(&leaf_ref);
            let leaf_parent = leaf_path.parent().unwrap_or(&refs_dir);
            if let Some(leaf_name) = leaf_path.file_name().and_then(|n| n.to_str()) {
                for (sfx, _) in list_sidecar_paths_in_dir(leaf_parent, leaf_name, &mut seen)? {
                    sidecars.push(sfx);
                }
            }
            if leaf_ref != ref_name {
                let orig_path = refs_dir.join(&ref_name);
                let orig_parent = orig_path.parent().unwrap_or(&refs_dir);
                if let Some(orig_name) = orig_path.file_name().and_then(|n| n.to_str()) {
                    for (sfx, _) in list_sidecar_paths_in_dir(orig_parent, orig_name, &mut seen)? {
                        sidecars.push(sfx);
                    }
                }
            }
            if let Some(dig) = erofs_digest {
                let hex_dig = hex::encode(dig);
                for (sfx, _) in
                    list_sidecar_paths_in_dir(&self.root.join("images"), &hex_dig, &mut seen)?
                {
                    sidecars.push(sfx);
                }
            }
            sidecars.sort();

            out.push(StoredRefEntry {
                ref_name,
                symlink_target,
                leaf_ref,
                erofs_digest,
                erofs_size,
                sidecars,
            });
        }
        Ok(out)
    }

    /// Read an image ref and any sidecars (`*.sig`, `*.db.sig`, `*.<key-id>.db.sig`).
    pub fn read_ref_bundle(&self, ref_name: &str) -> Result<Option<RefBundle>> {
        Ok(self.open_ref_bundle(ref_name)?.map(|opened| opened.bundle))
    }

    /// Return the subset of `required` digests missing from `<cas>/objects`,
    /// verifying existing objects (and enabling verity opportunistically unless `unsigned`).
    pub fn find_missing_objects(
        &self,
        required: &BTreeSet<[u8; 32]>,
        require_verity: bool,
        verify_existing: bool,
        unsigned: bool,
    ) -> Result<Vec<[u8; 32]>> {
        let objects_fd = match openat(
            &self.root_fd,
            "objects",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(required.iter().copied().collect()),
            Err(e) => return Err(e).context("opening objects/ directory"),
        };

        let mut missing = Vec::new();
        for raw in required {
            let rel = digest_to_object_pathname(raw);
            let fd = match openat(
                &objects_fd,
                &rel,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => fd,
                Err(Errno::NOENT) => {
                    missing.push(*raw);
                    continue;
                }
                Err(e) => return Err(e).with_context(|| format!("opening CAS object {rel}")),
            };

            let st = fstat(&fd).with_context(|| format!("statting CAS object {rel}"))?;
            ensure!(
                FileType::from_raw_mode(st.st_mode) == FileType::RegularFile,
                "CAS entry {rel} is not a regular file"
            );
            verify_existing_object(&fd, &rel, raw, st.st_mode, require_verity, verify_existing, unsigned)?;
        }
        Ok(missing)
    }

    /// Open a local CAS object for streaming over the wire (checking `<cas>/objects`
    /// first, then `<cas>/sources.redb` for `--no-copy` builder indexes).
    pub fn open_object_for_send(&self, digest: &[u8; 32]) -> Result<Option<(File, u64)>> {
        if let Ok(objects_fd) = openat(
            &self.root_fd,
            "objects",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            let rel = digest_to_object_pathname(digest);
            match openat(
                &objects_fd,
                &rel,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => {
                    let st = fstat(&fd).with_context(|| format!("statting CAS object {rel}"))?;
                    ensure!(
                        FileType::from_raw_mode(st.st_mode) == FileType::RegularFile,
                        "CAS entry {rel} is not a regular file"
                    );
                    let size = u64::try_from(st.st_size).context("negative CAS object size")?;
                    return Ok(Some((File::from(fd), size)));
                }
                Err(Errno::NOENT) => {}
                Err(e) => return Err(e).with_context(|| format!("opening CAS object {rel}")),
            }
        }

        for path in self.load_sources_index().paths_for_digest(digest)? {
            if let Some(found) = open_source_regular_verified(&path, digest)? {
                return Ok(Some(found));
            }
        }
        Ok(None)
    }

    /// Stream an uncompressed payload from `reader` (e.g. an OCI tar entry) into `<cas>/objects`
    /// using the requested `ObjectWriteMode`.
    ///
    /// Returns `true` if newly written, `false` if an identical object already existed.
    pub fn write_verified_object_from_reader(
        &self,
        expected: &[u8; 32],
        reader: &mut (impl Read + ?Sized),
        mode: ObjectWriteMode,
    ) -> Result<bool> {
        self.write_verified_object_with(expected, mode, |writer| {
            io::copy(reader, writer)?;
            Ok(())
        })
    }

    /// Stage, optionally hash/verify and enable fs-verity according to `mode`, and atomically
    /// publish a CAS object populated by `fill`.
    ///
    /// Returns `true` if newly written, `false` if an identical object already existed.
    pub fn write_verified_object_with(
        &self,
        expected: &[u8; 32],
        mode: ObjectWriteMode,
        fill: impl FnOnce(&mut HashingWriter) -> Result<()>,
    ) -> Result<bool> {
        let seal_verity = mode.seal_verity();
        let require_verity = mode.require_verity();
        let unsigned = !seal_verity;
        let rel = digest_to_object_pathname(expected);
        let expected_hex = hex::encode(expected);
        let (dir_name, file_name) = rel
            .split_once('/')
            .expect("digest_to_object_pathname always contains '/'");

        let objects_fd = openat(
            &self.root_fd,
            "objects",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .context("opening objects/ directory")?;

        match mkdirat(&objects_fd, dir_name, Mode::from_raw_mode(0o755)) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(e) => return Err(e).with_context(|| format!("creating objects/{dir_name}")),
        }
        let subdir_fd = openat(
            &objects_fd,
            dir_name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| format!("opening objects/{dir_name}"))?;

        enum TempTarget {
            Anon,
            Named(String),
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

        let (tmp_fd, tmp_target) = match openat(
            &objects_fd,
            ".",
            OFlags::RDWR | OFlags::TMPFILE | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        ) {
            Ok(fd) => (fd, TempTarget::Anon),
            Err(Errno::OPNOTSUPP | Errno::NOSYS | Errno::ISDIR) => {
                let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
                let tmp_name = format!(".sync-tmp.{}.{}", std::process::id(), seq);
                let fd = openat(
                    &subdir_fd,
                    &tmp_name,
                    OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
                    Mode::from_raw_mode(0o600),
                )
                .with_context(|| format!("creating temporary file in objects/{dir_name}"))?;
                (fd, TempTarget::Named(tmp_name))
            }
            Err(e) => return Err(e).context("creating temporary object file"),
        };

        let mut cleanup = TempCleanup {
            dirfd: &subdir_fd,
            name: match &tmp_target {
                TempTarget::Anon => None,
                TempTarget::Named(n) => Some(n.clone()),
            },
        };

        let mut writer = HashingWriter {
            file: File::from(tmp_fd),
            hasher: mode.verify_digest().then(FsVerityHasher::<Sha256HashValue>::new),
        };
        fill(&mut writer).with_context(|| format!("receiving CAS object {rel}"))?;

        if let Some(mut hasher) = writer.hasher.take() {
            let actual: [u8; 32] = hasher.digest().into();
            ensure!(
                actual == *expected,
                "fs-verity digest mismatch for {rel}: expected {}, got {}",
                expected_hex,
                hex::encode(actual)
            );
        }

        // Skipping `sync_all()` + kernel `FS_IOC_ENABLE_VERITY` in `--unsigned` mode
        // dramatically cuts small-object write overhead while still verifying wire digests
        // and keeping 0444 read-only objects. Measured on host6 (/ws/remote-unlock, 1,902
        // objects / ~37 MB over ~4.5 MB/s SSH to ext4):
        //   - cold push:        11.310s (verity+fsync) vs 2.916s (--unsigned) vs 2.155s (rsync)
        //   - incremental push:  0.348s (verity+verify-db) vs 0.265s (--unsigned) vs 1.589s (nix rsync)
        if !unsigned {
            writer
                .file
                .sync_all()
                .with_context(|| format!("syncing temporary CAS object {rel}"))?;
        }

        let ro_fd = match &tmp_target {
            TempTarget::Anon => {
                let proc_fd = format!("/proc/self/fd/{}", writer.file.as_raw_fd());
                open(&proc_fd, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty())
                    .with_context(|| format!("re-opening temporary object {rel} read-only"))?
            }
            TempTarget::Named(tmp_name) => openat(
                &subdir_fd,
                tmp_name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .with_context(|| format!("re-opening temporary object {rel} read-only"))?,
        };
        // Drop writable FD before enabling kernel fs-verity (kernel requires no open writers).
        drop(writer);

        if !unsigned {
            match enable_verity_with_retry::<Sha256HashValue>(&ro_fd) {
                Ok(()) | Err(EnableVerityError::AlreadyEnabled) => {
                    let measured: [u8; 32] = measure_verity::<Sha256HashValue>(&ro_fd)
                        .with_context(|| format!("measuring fs-verity after enable on {rel}"))?
                        .into();
                    ensure!(
                        measured == *expected,
                        "kernel fs-verity mismatch on {rel}: expected {}, got {}",
                        expected_hex,
                        hex::encode(measured)
                    );
                }
                Err(ref e) if is_verity_unsupported_enable(e) => {
                    if require_verity {
                        bail!(
                            "filesystem does not support fs-verity for {rel} (--require-verity set)"
                        );
                    }
                }
                Err(e) => {
                    return Err(anyhow::Error::new(e))
                        .with_context(|| format!("enabling fs-verity on {rel}"));
                }
            }
        }

        // FS_IOC_ENABLE_VERITY requires inode write permission on some setups, so strip write bits after sealing.
        fchmod(&ro_fd, Mode::from_raw_mode(0o444))
            .with_context(|| format!("chmod 0444 on temporary CAS object {rel}"))?;

        let link_res = match &tmp_target {
            TempTarget::Anon => {
                let proc_fd = format!("/proc/self/fd/{}", ro_fd.as_raw_fd());
                linkat(
                    CWD,
                    &proc_fd,
                    &subdir_fd,
                    file_name,
                    AtFlags::SYMLINK_FOLLOW,
                )
            }
            TempTarget::Named(tmp_name) => {
                linkat(&subdir_fd, tmp_name, &subdir_fd, file_name, AtFlags::empty())
            }
        };

        match link_res {
            Ok(()) => {
                if let TempTarget::Named(tmp_name) = &tmp_target {
                    let _ = unlinkat(&subdir_fd, tmp_name, AtFlags::empty());
                    cleanup.name = None;
                }
                drop(cleanup);
                drop(ro_fd);
                if !unsigned {
                    File::from(subdir_fd)
                        .sync_all()
                        .with_context(|| format!("syncing objects/{dir_name}"))?;
                }
                Ok(true)
            }
            Err(Errno::EXIST) => {
                drop(ro_fd);
                drop(cleanup);
                let existing = openat(
                    &subdir_fd,
                    file_name,
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .with_context(|| format!("opening existing CAS object {rel}"))?;
                let st = fstat(&existing).with_context(|| format!("statting existing {rel}"))?;
                ensure!(
                    FileType::from_raw_mode(st.st_mode) == FileType::RegularFile,
                    "existing CAS entry {rel} is not a regular file"
                );
                verify_existing_object(
                    &existing,
                    &rel,
                    expected,
                    st.st_mode,
                    require_verity,
                    !unsigned,
                    unsigned,
                )?;
                Ok(false)
            }
            Err(e) => Err(e).with_context(|| format!("linking CAS object {rel}")),
        }
    }

    /// Store the verified EROFS blob directly in `<cas>/images/<digest>` (without writing into
    /// `objects/xx/`), persist remote signature sidecars, and atomically update `images/refs/<ref_name>`.
    pub fn commit_ref_native(
        &self,
        ref_name: &str,
        bundle: &RefBundle,
        mode: ObjectWriteMode,
    ) -> Result<()> {
        let seal_verity = mode.seal_verity();
        let require_verity = mode.require_verity();
        let unsigned = !seal_verity;
        let parts = validate_ref_name(ref_name)?;
        if mode.verify_digest() {
            let actual = compute_verity(&bundle.erofs);
            ensure!(
                actual == bundle.digest,
                "EROFS fs-verity mismatch before commit: expected {}, got {}",
                hex::encode(bundle.digest),
                hex::encode(actual)
            );
        }

        let hex = hex::encode(bundle.digest);
        let images_fd = openat(
            &self.root_fd,
            "images",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .context("opening images/ directory")?;

        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".img-tmp.{}.{}", std::process::id(), seq);
        struct ImgTmpCleanup<'a> {
            dirfd: &'a OwnedFd,
            name: Option<String>,
        }
        impl Drop for ImgTmpCleanup<'_> {
            fn drop(&mut self) {
                if let Some(name) = self.name.take() {
                    let _ = unlinkat(self.dirfd, &name, AtFlags::empty());
                }
            }
        }
        let mut cleanup = ImgTmpCleanup {
            dirfd: &images_fd,
            name: Some(tmp_name.clone()),
        };

        let tmp_fd = openat(
            &images_fd,
            &tmp_name,
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .with_context(|| format!("creating temporary image file images/{tmp_name}"))?;
        let mut file = File::from(tmp_fd);
        file.write_all(&bundle.erofs)
            .with_context(|| format!("writing EROFS image images/{hex}"))?;
        if !unsigned {
            file.sync_all()
                .with_context(|| format!("syncing temporary EROFS image images/{hex}"))?;
        }

        let ro_fd = openat(
            &images_fd,
            &tmp_name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| format!("re-opening temporary EROFS image images/{hex} read-only"))?;
        drop(file);

        if !unsigned {
            match enable_verity_with_retry::<Sha256HashValue>(&ro_fd) {
                Ok(()) | Err(EnableVerityError::AlreadyEnabled) => {
                    let measured: [u8; 32] = measure_verity::<Sha256HashValue>(&ro_fd)
                        .with_context(|| format!("measuring fs-verity on images/{hex}"))?
                        .into();
                    ensure!(
                        measured == bundle.digest,
                        "kernel fs-verity mismatch on images/{hex}: expected {}, got {}",
                        hex,
                        hex::encode(measured)
                    );
                }
                Err(ref e) if is_verity_unsupported_enable(e) => {
                    if require_verity {
                        bail!(
                            "filesystem does not support fs-verity for images/{hex} (--require-verity set)"
                        );
                    }
                }
                Err(e) => {
                    return Err(anyhow::Error::new(e))
                        .with_context(|| format!("enabling fs-verity on images/{hex}"));
                }
            }
        }
        fchmod(&ro_fd, Mode::from_raw_mode(0o444))
            .with_context(|| format!("chmod 0444 on EROFS image images/{hex}"))?;
        drop(ro_fd);

        renameat(&images_fd, &tmp_name, &images_fd, &hex)
            .with_context(|| format!("publishing images/{hex}"))?;
        cleanup.name = None;
        drop(cleanup);

        let refs_dir = self.root.join("images/refs");
        let parent_fd = publish_ref_and_sidecars(
            &refs_dir,
            ref_name,
            parts.len(),
            &hex,
            &bundle.sidecars,
            !unsigned,
        )?;

        if !unsigned {
            File::from(parent_fd).sync_all()?;
            File::from(images_fd).sync_all()?;
        }
        Ok(())
    }

    /// Store the EROFS blob, `images/<digest>`, detached signatures, and atomically
    /// update `images/refs/<ref_name>`.
    pub fn commit_ref_and_sidecars(
        &self,
        ref_name: &str,
        bundle: &RefBundle,
        mode: ObjectWriteMode,
    ) -> Result<()> {
        let parts = validate_ref_name(ref_name)?;
        if mode.verify_digest() {
            let actual = compute_verity(&bundle.erofs);
            ensure!(
                actual == bundle.digest,
                "EROFS fs-verity mismatch before commit: expected {}, got {}",
                hex::encode(bundle.digest),
                hex::encode(actual)
            );
        }

        self.write_verified_object_with(&bundle.digest, mode, |writer| {
            writer.write_all(&bundle.erofs)?;
            Ok(())
        })?;

        let hex = hex::encode(bundle.digest);
        let images_fd = openat(
            &self.root_fd,
            "images",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .context("opening images/ directory")?;
        let obj_target = format!("../objects/{}", digest_to_object_pathname(&bundle.digest));
        replace_symlinkat(Path::new(&obj_target), &images_fd, Path::new(&hex))
            .with_context(|| format!("linking images/{hex}"))?;

        let refs_dir = self.root.join("images/refs");
        let parent_fd = publish_ref_and_sidecars(
            &refs_dir,
            ref_name,
            parts.len(),
            &hex,
            &bundle.sidecars,
            mode.seal_verity(),
        )?;

        if mode.seal_verity() {
            File::from(parent_fd).sync_all()?;
            File::from(images_fd).sync_all()?;
        }
        Ok(())
    }
}

fn publish_ref_and_sidecars(
    refs_dir: &Path,
    ref_name: &str,
    parts_len: usize,
    hex: &str,
    sidecars: &[Sidecar],
    sync_sidecars: bool,
) -> Result<OwnedFd> {
    let mut keep_suffixes = HashSet::with_capacity(sidecars.len());
    for sc in sidecars {
        ensure!(
            is_valid_sidecar_suffix(&sc.suffix),
            "refusing invalid sidecar suffix {:?}",
            sc.suffix
        );
        keep_suffixes.insert(sc.suffix.as_str());
    }

    let ref_parent_rel = Path::new(ref_name)
        .parent()
        .filter(|p| !p.as_os_str().is_empty());
    let parent_dir_path = match ref_parent_rel {
        Some(parent) => {
            let p = refs_dir.join(parent);
            fs::create_dir_all(&p)
                .with_context(|| format!("creating images/refs/{}", parent.display()))?;
            p
        }
        None => refs_dir.to_path_buf(),
    };
    let leaf = Path::new(ref_name)
        .file_name()
        .expect("validated ref has leaf name");
    let leaf_str = leaf
        .to_str()
        .context("validated ref leaf is not UTF-8")?;

    for sc in sidecars {
        let target_path = parent_dir_path.join(format!("{leaf_str}{}", sc.suffix));
        cfs_sig::sign::write_atomic_mode_sync(&target_path, &sc.data, 0o444, sync_sidecars)
            .with_context(|| format!("writing sidecar {:?}", target_path))?;
    }

    for entry in fs::read_dir(&parent_dir_path)
        .with_context(|| format!("reading {:?}", parent_dir_path))?
    {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(suffix) = name_str.strip_prefix(leaf_str) else {
            continue;
        };
        if cfs_sig::sign::is_recognized_sig_suffix(suffix) && !keep_suffixes.contains(suffix) {
            let path = entry.path();
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(e).with_context(|| format!("removing stale signature {:?}", path));
                }
            }
        }
    }

    let parent_fd = open(
        &parent_dir_path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening {:?}", parent_dir_path))?;
    let ref_target = format!("{}{hex}", "../".repeat(parts_len));
    replace_symlinkat(Path::new(&ref_target), &parent_fd, Path::new(leaf))
        .with_context(|| format!("linking images/refs/{ref_name}"))?;

    Ok(parent_fd)
}

fn collect_ref_paths_recursive(dir: &Path, prefix: &str, out: &mut Vec<String>) -> Result<()> {
    for entry in fs::read_dir(dir).with_context(|| format!("reading {:?}", dir))? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.starts_with('.') {
            continue;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .with_context(|| format!("statting {:?}", path))?;
        let rel = if prefix.is_empty() {
            name_str.to_owned()
        } else {
            format!("{prefix}/{name_str}")
        };
        if meta.file_type().is_dir() {
            collect_ref_paths_recursive(&path, &rel, out)?;
        } else if (meta.file_type().is_file() || meta.file_type().is_symlink())
            && !is_ref_sidecar_name(name_str)
        {
            out.push(rel);
        }
    }
    Ok(())
}

fn is_ref_sidecar_name(name: &str) -> bool {
    name.ends_with(".sig")
}

fn digest_from_backing_path(cas_root: &Path, source: &Path) -> Option<[u8; 32]> {
    if let Ok(rel_obj) = source.strip_prefix(cas_root.join("objects")) {
        if let Some(d) = parse_object_pathname(rel_obj.as_os_str().as_bytes()) {
            return Some(d);
        }
    }
    if let Ok(rel_img) = source.strip_prefix(cas_root.join("images")) {
        if let Some(name) = rel_img.to_str() {
            if !name.contains('/') {
                if let Some(hex_str) = parse_sha256_digest(name) {
                    let mut d = [0u8; 32];
                    if hex::decode_to_slice(hex_str, &mut d).is_ok() {
                        return Some(d);
                    }
                }
            }
        }
    }
    None
}

fn list_sidecar_paths_in_dir(
    dir: &Path,
    prefix: &str,
    seen: &mut HashSet<String>,
) -> Result<Vec<(String, PathBuf)>> {
    let entries = match fs::read_dir(dir) {
        Ok(it) => it,
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return Ok(Vec::new());
        }
        Err(e) => return Err(e).with_context(|| format!("reading directory {:?}", dir)),
    };
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(suffix) = name_str.strip_prefix(prefix) else {
            continue;
        };
        if !is_valid_sidecar_suffix(suffix) || !seen.insert(suffix.to_owned()) {
            continue;
        }
        found.push((suffix.to_owned(), entry.path()));
    }
    Ok(found)
}

fn collect_sidecars_in_dir(
    dir: &Path,
    prefix: &str,
    seen: &mut HashSet<String>,
    out: &mut Vec<Sidecar>,
) -> Result<()> {
    for (suffix, path) in list_sidecar_paths_in_dir(dir, prefix, seen)? {
        if let Some(sc_file) = open_regular_optional(&path)? {
            let mut data = Vec::new();
            sc_file
                .take((MAX_SIDECAR_SIZE + 1) as u64)
                .read_to_end(&mut data)?;
            ensure!(
                data.len() <= MAX_SIDECAR_SIZE,
                "sidecar {prefix}{suffix} exceeds MAX_SIDECAR_SIZE ({MAX_SIDECAR_SIZE})"
            );
            out.push(Sidecar { suffix, data });
        }
    }
    Ok(())
}

pub struct HashingWriter {
    pub file: File,
    pub hasher: Option<FsVerityHasher<Sha256HashValue>>,
}

impl Write for HashingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.file.write_all(buf)?;
        if let Some(hasher) = &mut self.hasher {
            hasher.write_all(buf)?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

fn verify_existing_object(
    fd: &OwnedFd,
    rel: &str,
    expected: &[u8; 32],
    st_mode: u32,
    require_verity: bool,
    verify_existing: bool,
    unsigned: bool,
) -> Result<()> {
    if unsigned {
        if verify_existing {
            verify_userspace_fd(fd, rel, expected)?;
        }
        return Ok(());
    }
    let expected_hex = hex::encode(expected);
    let ro_mode = (st_mode & 0o7777) & !0o222;
    let seal_ro = || -> Result<()> {
        if (st_mode & 0o222) != 0 {
            if let Err(e) = fchmod(fd, Mode::from_raw_mode(ro_mode)) {
                if !matches!(e, Errno::PERM | Errno::ACCESS | Errno::ROFS) {
                    return Err(e).with_context(|| format!("chmod existing {rel}"));
                }
            }
        }
        Ok(())
    };
    match measure_verity::<Sha256HashValue>(fd) {
        Ok(measured) => {
            let measured: [u8; 32] = measured.into();
            ensure!(
                measured == *expected,
                "kernel fs-verity mismatch on existing {rel}: expected {}, got {}",
                expected_hex,
                hex::encode(measured)
            );
            Ok(())
        }
        Err(MeasureVerityError::VerityMissing) => {
            match enable_verity_with_temp_write::<Sha256HashValue>(fd, Some(ro_mode)) {
                Ok(()) | Err(EnableVerityError::AlreadyEnabled) => {
                    let measured: [u8; 32] = measure_verity::<Sha256HashValue>(fd)
                        .with_context(|| format!("measuring verity after enable on {rel}"))?
                        .into();
                    ensure!(
                        measured == *expected,
                        "kernel fs-verity mismatch on existing {rel}: expected {}, got {}",
                        expected_hex,
                        hex::encode(measured)
                    );
                    Ok(())
                }
                Err(ref e) if is_verity_unsupported_enable(e) => {
                    if require_verity {
                        bail!(
                            "filesystem does not support fs-verity for {rel} (--require-verity set)"
                        );
                    }
                    if verify_existing {
                        verify_userspace_fd(fd, rel, expected)?;
                    }
                    seal_ro()?;
                    Ok(())
                }
                Err(e) => {
                    if require_verity {
                        return Err(anyhow::Error::new(e))
                            .with_context(|| format!("enabling fs-verity on {rel}"));
                    }
                    if verify_existing {
                        verify_userspace_fd(fd, rel, expected)?;
                    }
                    seal_ro()?;
                    Ok(())
                }
            }
        }
        Err(ref e) if is_verity_unsupported_measure(e) => {
            if require_verity {
                bail!("filesystem does not support fs-verity for {rel} (--require-verity set)");
            }
            if verify_existing {
                verify_userspace_fd(fd, rel, expected)?;
            }
            Ok(())
        }
        Err(e) => {
            Err(anyhow::Error::new(e)).with_context(|| format!("measuring fs-verity on {rel}"))
        }
    }
}

fn verify_userspace_fd(fd: &OwnedFd, rel: &str, expected: &[u8; 32]) -> Result<()> {
    let cloned = fd
        .try_clone()
        .with_context(|| format!("cloning fd for {rel}"))?;
    let mut file = File::from(cloned);
    std::io::Seek::rewind(&mut file)
        .with_context(|| format!("rewinding {rel} for fs-verity hashing"))?;
    let actual: [u8; 32] = measure_verity_with_fallback::<Sha256HashValue>(&file)
        .with_context(|| format!("computing userspace fs-verity digest for {rel}"))?
        .into();
    ensure!(
        actual == *expected,
        "fs-verity digest mismatch on existing {rel}: expected {}, got {}",
        hex::encode(expected),
        hex::encode(actual)
    );
    Ok(())
}

fn open_regular_optional(path: &Path) -> Result<Option<File>> {
    let fd = match open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT | Errno::NOTDIR) => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("opening {:?}", path)),
    };
    let st = fstat(&fd).with_context(|| format!("statting {:?}", path))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Ok(None);
    }
    Ok(Some(File::from(fd)))
}

fn open_source_regular_verified(path: &Path, expected_digest: &[u8; 32]) -> Result<Option<(File, u64)>> {
    let fd = match open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT | Errno::NOTDIR) => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("opening indexed source {:?}", path)),
    };
    let st = fstat(&fd).with_context(|| format!("statting indexed source {:?}", path))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Ok(None);
    }
    match measure_verity_opt::<Sha256HashValue>(&fd) {
        Ok(Some(actual)) if actual != Sha256HashValue::from(*expected_digest) => return Ok(None),
        Ok(_) => {}
        Err(e) => {
            return Err(anyhow::Error::new(e))
                .with_context(|| format!("measuring fs-verity on indexed source {:?}", path));
        }
    }
    let size = u64::try_from(st.st_size).context("negative source file size")?;
    Ok(Some((File::from(fd), size)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::{verify_bundle, VerifyConfig};
    use cfs_sig::sign::sign_ed25519_digest;
    use cfs_sig::verify::public_key_id;
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;

    fn ordered_ed25519_pair() -> ((SigningKey, String), (SigningKey, String)) {
        let a = SigningKey::generate(&mut OsRng);
        let a_id = public_key_id(a.verifying_key().as_bytes());
        let b = SigningKey::generate(&mut OsRng);
        let b_id = public_key_id(b.verifying_key().as_bytes());
        if a_id < b_id {
            ((a, a_id), (b, b_id))
        } else {
            ((b, b_id), (a, a_id))
        }
    }

    fn signed_bundle(data: &[u8], key: Option<(&SigningKey, &str)>) -> RefBundle {
        let digest = compute_verity(data);
        let sidecars = match key {
            Some((sk, kid)) => vec![Sidecar {
                suffix: format!(".{kid}.sig"),
                data: sign_ed25519_digest(&digest, sk).to_vec(),
            }],
            None => Vec::new(),
        };
        RefBundle {
            digest,
            erofs: data.to_vec(),
            sidecars,
        }
    }

    fn assert_commit_replaces_stale_sigs(native: bool) {
        let tmp = tempfile::tempdir().unwrap();
        let cas = tmp.path().join("cas");
        let store = CasStore::open_or_create(&cas).unwrap();
        let trust_dir = cas.join("trust");
        fs::create_dir_all(&trust_dir).unwrap();

        let ((old_key, old_id), (new_key, new_id)) = ordered_ed25519_pair();
        assert!(old_id < new_id);
        fs::write(trust_dir.join(&old_id), old_key.verifying_key().to_bytes()).unwrap();
        fs::write(trust_dir.join(&new_id), new_key.verifying_key().to_bytes()).unwrap();

        let commit = |bundle: &RefBundle| {
            if native {
                store
                    .commit_ref_native("app.cfs", bundle, ObjectWriteMode::VerifyDigestOnly)
                    .unwrap();
            } else {
                store
                    .commit_ref_and_sidecars("app.cfs", bundle, ObjectWriteMode::VerifyDigestOnly)
                    .unwrap();
            }
        };

        // v1 signed by old_key (which sorts lexicographically before new_key).
        let v1 = signed_bundle(b"image-v1", Some((&old_key, &old_id)));
        commit(&v1);

        let sibling_sig = cas.join(format!("images/refs/app.cfs.debug.cfs.{old_id}.sig"));
        fs::write(&sibling_sig, b"sibling-sig").unwrap();

        // v2 signed only by new_key must drop old_key's stale signature and verify cleanly.
        let v2 = signed_bundle(b"image-v2", Some((&new_key, &new_id)));
        commit(&v2);

        let old_sig_path = cas.join(format!("images/refs/app.cfs.{old_id}.sig"));
        let new_sig_path = cas.join(format!("images/refs/app.cfs.{new_id}.sig"));
        assert!(!old_sig_path.exists(), "stale sig should be removed (native={native})");
        assert!(new_sig_path.exists(), "new sig should exist (native={native})");
        assert!(sibling_sig.exists(), "sibling ref sig must be preserved");

        let read_v2 = store.read_ref_bundle("app.cfs").unwrap().unwrap();
        verify_bundle(&VerifyConfig::for_dir(&trust_dir), &read_v2).unwrap();

        // v3 committed with no signatures must remove v2's detached signature.
        let v3 = signed_bundle(b"image-v3", None);
        commit(&v3);
        assert!(
            !new_sig_path.exists(),
            "previous sig should be removed when committing unsigned ref (native={native})"
        );
    }

    #[test]
    fn commit_ref_and_sidecars_removes_superseded_sigs() {
        assert_commit_replaces_stale_sigs(false);
    }

    #[test]
    fn commit_ref_native_removes_superseded_sigs() {
        assert_commit_replaces_stale_sigs(true);
    }

    #[test]
    fn write_object_unchecked_skips_hashing_while_verify_digest_only_checks_it() {
        let tmp = tempfile::tempdir().unwrap();
        let cas = tmp.path().join("cas");
        let store = CasStore::open_or_create(&cas).unwrap();

        let expected = compute_verity(b"expected-payload");
        let mismatched = b"different-payload";

        let err = store
            .write_verified_object_from_reader(
                &expected,
                &mut mismatched.as_slice(),
                ObjectWriteMode::VerifyDigestOnly,
            )
            .unwrap_err();
        assert!(format!("{err:#}").contains("digest mismatch"), "{err:#}");
        let obj_path = cas.join("objects").join(digest_to_object_pathname(&expected));
        assert!(!obj_path.exists());

        let wrote = store
            .write_verified_object_from_reader(
                &expected,
                &mut mismatched.as_slice(),
                ObjectWriteMode::Unchecked,
            )
            .unwrap();
        assert!(wrote);
        assert_eq!(fs::read(&obj_path).unwrap(), mismatched);
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&fs::metadata(&obj_path).unwrap().permissions())
                & 0o777,
            0o444
        );
    }
}
