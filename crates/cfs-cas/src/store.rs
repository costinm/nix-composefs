//! Safe CAS repository operations for `composefs-sync` (zero OpenSSL).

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
use tempfile::NamedTempFile;

use super::index::{ObjectIndex, SourcesIndex};
use fs_verity::{
    compute_verity_sha256 as compute_verity, digest_to_object_pathname, enable_verity_with_retry,
    enable_verity_with_temp_write, is_verity_unsupported_enable, is_verity_unsupported_measure,
    measure_verity, measure_verity_opt, measure_verity_with_fallback, Algorithm, EnableVerityError,
    FsVerityHasher, MeasureVerityError, Sha256HashValue,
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

/// Validate a sidecar filename suffix against the protocol allowlist
/// (`.sig`, `.db.sig`, `.basedir`, and `.<16-hex>.db.sig`).
pub fn is_valid_sidecar_suffix(suffix: &str) -> bool {
    if matches!(suffix, ".sig" | ".db.sig" | ".basedir") {
        return true;
    }
    let Some(key_id) = suffix
        .strip_prefix('.')
        .and_then(|s| s.strip_suffix(".db.sig"))
    else {
        return false;
    };
    key_id.len() == 16
        && key_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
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
        let actual = compute_verity(&payload.erofs);
        ensure!(
            actual == payload.erofs_digest,
            "EROFS fs-verity digest mismatch: expected {}, got {}",
            hex::encode(payload.erofs_digest),
            hex::encode(actual)
        );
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

fn check_repo_metadata(root_fd: &OwnedFd) -> Result<()> {
    if let Some(alg) = composefs::repository::read_repo_algorithm(root_fd)? {
        ensure!(
            alg == Algorithm::SHA256,
            "repository algorithm {alg} does not match expected {}",
            Algorithm::SHA256
        );
    }
    Ok(())
}

impl CasStore {
    /// Open an existing composefs repository and verify its fs-verity algorithm.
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
        check_repo_metadata(&root_fd)?;
        Ok(Self {
            root,
            root_fd,
            sources_index: OnceLock::new(),
        })
    }

    /// Open or initialize a composefs repository for receiving objects and refs.
    pub fn open_or_create(cas: &Path) -> Result<Self> {
        fs::create_dir_all(cas.join("objects"))
            .with_context(|| format!("creating objects directory {:?}", cas.join("objects")))?;
        fs::create_dir_all(cas.join("images/refs")).with_context(|| {
            format!("creating refs directory {:?}", cas.join("images/refs"))
        })?;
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

    fn load_sources_index(&self) -> &SourcesIndex {
        self.sources_index
            .get_or_init(|| SourcesIndex::open(&self.root))
    }

    fn resolve_ref_source(&self, ref_name: &str) -> Result<Option<PathBuf>> {
        validate_ref_name(ref_name)?;
        if ref_name.ends_with(".sig") || ref_name.ends_with(".basedir") {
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

    /// Resolve a user-supplied image name (`app`, `app.cfs`, or `app.composefs`) to
    /// the stored ref name under `<cas>/images/refs/`.
    pub fn resolve_ref_name(&self, ref_name: &str) -> Result<Option<String>> {
        validate_ref_name(ref_name)?;
        if ref_name.ends_with(".sig") || ref_name.ends_with(".basedir") {
            return Ok(None);
        }
        let mut candidates = vec![ref_name.to_owned()];
        if !ref_name.ends_with(".cfs")
            && !ref_name.ends_with(".composefs")
            && !ref_name.ends_with(".erofs")
        {
            candidates.push(format!("{ref_name}.cfs"));
            candidates.push(format!("{ref_name}.composefs"));
        } else if let Some(stem) = ref_name.strip_suffix(".cfs") {
            candidates.push(format!("{stem}.composefs"));
        }
        for candidate in candidates {
            if self.resolve_ref_source(&candidate)?.is_some() {
                return Ok(Some(candidate));
            }
        }
        Ok(None)
    }

    /// Open an image ref once, read its EROFS bytes and sidecars, and return
    /// `(resolved_ref_name, resolved_backing_path, rewound_file, RefBundle)`.
    pub fn open_ref_bundle(
        &self,
        ref_name: &str,
    ) -> Result<Option<(String, PathBuf, File, RefBundle)>> {
        let Some(resolved) = self.resolve_ref_name(ref_name)? else {
            return Ok(None);
        };
        let parts = validate_ref_name(&resolved)?;
        let Some(source) = self.resolve_ref_source(&resolved)? else {
            return Ok(None);
        };
        let ref_path = self.root.join("images/refs").join(&resolved);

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

        let refs_dir = self.root.join("images/refs");
        let ref_parent = ref_path.parent().unwrap_or(&refs_dir);
        let leaf = parts.last().expect("validated ref has leaf component");

        let mut sidecars = Vec::new();
        let mut seen = HashSet::new();
        collect_sidecars_in_dir(ref_parent, leaf, &mut seen, &mut sidecars)?;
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

        Ok(Some((
            resolved,
            source,
            file,
            RefBundle {
                digest,
                erofs,
                sidecars,
            },
        )))
    }

    /// Read an image ref and any sidecars (`*.sig`, `*.db.sig`, `*.<key-id>.db.sig`, `*.basedir`).
    pub fn read_ref_bundle(&self, ref_name: &str) -> Result<Option<RefBundle>> {
        Ok(self.open_ref_bundle(ref_name)?.map(|(_, _, _, b)| b))
    }

    /// Return the subset of `required` digests missing from `<cas>/objects`,
    /// verifying existing objects (and enabling verity opportunistically unless `insecure`).
    pub fn find_missing_objects(
        &self,
        required: &BTreeSet<[u8; 32]>,
        require_verity: bool,
        verify_existing: bool,
        insecure: bool,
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
            verify_existing_object(&fd, &rel, raw, st.st_mode, require_verity, verify_existing, insecure)?;
        }
        Ok(missing)
    }

    /// Open a local CAS object for streaming over the wire (checking `<cas>/objects`
    /// first, then `<cas>/sources.fval` / `sources.log` / legacy `sources.tsv` for
    /// `--no-copy` builder indexes).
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

    /// Stream an uncompressed payload from `reader` (e.g. an OCI tar entry) into `<cas>/objects`,
    /// verifying its `fsverity-sha256-12` digest matches `expected`.
    ///
    /// Returns `true` if newly written, `false` if an identical object already existed.
    pub fn write_verified_object_from_reader(
        &self,
        expected: &[u8; 32],
        reader: &mut (impl Read + ?Sized),
        require_verity: bool,
        insecure: bool,
    ) -> Result<bool> {
        self.write_verified_object_with(expected, require_verity, insecure, |writer| {
            io::copy(reader, writer)?;
            Ok(())
        })
    }

    /// Stage, hash, verify, enable fs-verity (unless `insecure`), and atomically
    /// publish a CAS object populated by `fill`.
    ///
    /// Returns `true` if newly written, `false` if an identical object already existed.
    pub fn write_verified_object_with(
        &self,
        expected: &[u8; 32],
        require_verity: bool,
        insecure: bool,
        fill: impl FnOnce(&mut HashingWriter) -> Result<()>,
    ) -> Result<bool> {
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
            hasher: FsVerityHasher::<Sha256HashValue>::new(),
        };
        fill(&mut writer).with_context(|| format!("receiving CAS object {rel}"))?;

        let actual: [u8; 32] = writer.hasher.digest().into();
        ensure!(
            actual == *expected,
            "fs-verity digest mismatch for {rel}: expected {}, got {}",
            expected_hex,
            hex::encode(actual)
        );

        // Skipping `sync_all()` + kernel `FS_IOC_ENABLE_VERITY` in `--insecure` mode
        // dramatically cuts small-object write overhead while still verifying wire digests
        // and keeping 0444 read-only objects. Measured on host6 (/ws/remote-unlock, 1,902
        // objects / ~37 MB over ~4.5 MB/s SSH to ext4):
        //   - cold push:        11.310s (verity+fsync) vs 2.916s (--insecure) vs 2.155s (rsync)
        //   - incremental push:  0.348s (verity+verify-db) vs 0.265s (--insecure) vs 1.589s (nix rsync)
        // A future fully-insecure dev mode could also skip userspace hashing if needed.
        if !insecure {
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

        if !insecure {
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
                if !insecure {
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
                    !insecure,
                    insecure,
                )?;
                Ok(false)
            }
            Err(e) => Err(e).with_context(|| format!("linking CAS object {rel}")),
        }
    }

    /// Store the verified EROFS blob directly in `<cas>/images/<digest>` (without writing into
    /// `objects/xx/`), persist remote signature sidecars, write the local `<ref>.basedir`
    /// sidecar pointing to `native_dir`, and atomically update `images/refs/<ref_name>`.
    pub fn commit_ref_native(
        &self,
        ref_name: &str,
        bundle: &RefBundle,
        native_dir: &Path,
        require_verity: bool,
        insecure: bool,
    ) -> Result<()> {
        let parts = validate_ref_name(ref_name)?;
        let actual = compute_verity(&bundle.erofs);
        ensure!(
            actual == bundle.digest,
            "EROFS fs-verity mismatch before commit: expected {}, got {}",
            hex::encode(bundle.digest),
            hex::encode(actual)
        );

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
        if !insecure {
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

        if !insecure {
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
            None => refs_dir.clone(),
        };
        let leaf = Path::new(ref_name)
            .file_name()
            .expect("validated ref has leaf name");
        let leaf_str = leaf
            .to_str()
            .context("validated ref leaf is not UTF-8")?;

        let write_sidecar = |suffix: &str, data: &[u8]| -> Result<()> {
            let target_path = parent_dir_path.join(format!("{leaf_str}{suffix}"));
            let mut tmp = NamedTempFile::new_in(&parent_dir_path)
                .with_context(|| format!("staging sidecar {:?}", target_path))?;
            tmp.write_all(data)?;
            if !insecure {
                tmp.as_file().sync_all()?;
            }
            fchmod(tmp.as_file(), Mode::from_raw_mode(0o444))?;
            tmp.persist(&target_path)
                .with_context(|| format!("persisting sidecar {:?}", target_path))?;
            Ok(())
        };

        for sc in &bundle.sidecars {
            ensure!(
                is_valid_sidecar_suffix(&sc.suffix),
                "refusing invalid sidecar suffix {:?}",
                sc.suffix
            );
            // Ignore remote .basedir so the local --native directory owns the sidecar.
            if sc.suffix == ".basedir" {
                continue;
            }
            write_sidecar(&sc.suffix, &sc.data)?;
        }

        let basedir_payload = format!("{}\n", native_dir.display());
        write_sidecar(".basedir", basedir_payload.as_bytes())?;

        let parent_fd = open(
            &parent_dir_path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| format!("opening {:?}", parent_dir_path))?;
        let ref_target = format!("{}{hex}", "../".repeat(parts.len()));
        replace_symlinkat(Path::new(&ref_target), &parent_fd, Path::new(leaf))
            .with_context(|| format!("linking images/refs/{ref_name}"))?;

        if !insecure {
            File::from(parent_fd).sync_all()?;
            File::from(images_fd).sync_all()?;
        }
        Ok(())
    }

    /// Store the verified EROFS blob, `images/<digest>`, sidecars, and atomically
    /// update `images/refs/<ref_name>`.
    pub fn commit_ref_and_sidecars(
        &self,
        ref_name: &str,
        bundle: &RefBundle,
        require_verity: bool,
        insecure: bool,
    ) -> Result<()> {
        let parts = validate_ref_name(ref_name)?;
        let actual = compute_verity(&bundle.erofs);
        ensure!(
            actual == bundle.digest,
            "EROFS fs-verity mismatch before commit: expected {}, got {}",
            hex::encode(bundle.digest),
            hex::encode(actual)
        );

        self.write_verified_object_with(&bundle.digest, require_verity, insecure, |writer| {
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
            None => refs_dir.clone(),
        };
        let leaf = Path::new(ref_name)
            .file_name()
            .expect("validated ref has leaf name");
        let leaf_str = leaf
            .to_str()
            .context("validated ref leaf is not UTF-8")?;

        for sc in &bundle.sidecars {
            ensure!(
                is_valid_sidecar_suffix(&sc.suffix),
                "refusing invalid sidecar suffix {:?}",
                sc.suffix
            );
            let target_path = parent_dir_path.join(format!("{leaf_str}{}", sc.suffix));
            let mut tmp = NamedTempFile::new_in(&parent_dir_path)
                .with_context(|| format!("staging sidecar {:?}", target_path))?;
            tmp.write_all(&sc.data)?;
            if !insecure {
                tmp.as_file().sync_all()?;
            }
            fchmod(tmp.as_file(), Mode::from_raw_mode(0o444))?;
            tmp.persist(&target_path)
                .with_context(|| format!("persisting sidecar {:?}", target_path))?;
        }

        let parent_fd = open(
            &parent_dir_path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| format!("opening {:?}", parent_dir_path))?;
        let ref_target = format!("{}{hex}", "../".repeat(parts.len()));
        replace_symlinkat(Path::new(&ref_target), &parent_fd, Path::new(leaf))
            .with_context(|| format!("linking images/refs/{ref_name}"))?;

        File::from(parent_fd).sync_all()?;
        File::from(images_fd).sync_all()?;
        Ok(())
    }
}

fn collect_sidecars_in_dir(
    dir: &Path,
    prefix: &str,
    seen: &mut HashSet<String>,
    out: &mut Vec<Sidecar>,
) -> Result<()> {
    let entries = match fs::read_dir(dir) {
        Ok(it) => it,
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return Ok(());
        }
        Err(e) => return Err(e).with_context(|| format!("reading directory {:?}", dir)),
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(suffix) = name_str.strip_prefix(prefix) else {
            continue;
        };
        if !is_valid_sidecar_suffix(suffix) || seen.contains(suffix) {
            continue;
        }
        if let Some(sc_file) = open_regular_optional(&entry.path())? {
            let mut data = Vec::new();
            sc_file
                .take((MAX_SIDECAR_SIZE + 1) as u64)
                .read_to_end(&mut data)?;
            ensure!(
                data.len() <= MAX_SIDECAR_SIZE,
                "sidecar {name_str} exceeds MAX_SIDECAR_SIZE ({MAX_SIDECAR_SIZE})"
            );
            seen.insert(suffix.to_owned());
            out.push(Sidecar {
                suffix: suffix.to_owned(),
                data,
            });
        }
    }
    Ok(())
}

pub struct HashingWriter {
    pub file: File,
    pub hasher: FsVerityHasher<Sha256HashValue>,
}

impl Write for HashingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.file.write_all(buf)?;
        self.hasher.write_all(buf)?;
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
    insecure: bool,
) -> Result<()> {
    if insecure {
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
