//! Verified read-only composefs mount and unmount helpers (`cfs-sync mount` / `umount`).
//!
//! Reads and cryptographically verifies the target EROFS image once via an open
//! file descriptor, then mounts directly via `mnt-rt` (Linux >= 6.15 new mount
//! API: `fsopen`/`fsconfig`/`fsmount`/`move_mount`).

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{bail, ensure, Context, Result};
use fs_verity::{
    compute_verity_from_fd, enable_verity_with_temp_write, is_verity_unsupported_enable,
    is_verity_unsupported_measure, measure_verity, measure_verity_opt, parse_object_pathname,
    EnableVerityError, FsVerityHashValue, MeasureVerityError, Sha256HashValue,
};
use rustix::fs::{fstat, open, openat, seek, FileType, Mode, OFlags, SeekFrom};

static VERITY_MARKER_SEQ: AtomicU64 = AtomicU64::new(0);

use crate::erofs::collect_external_files;
use crate::store::CasStore;
use crate::verify::{verify_bundle, VerifyConfig};

/// Marker file created by Verified Boot (`initos`) when kernel-enforced fs-verity
/// on mounted EROFS images is mandatory.
///
/// Security model: `root` can create, alter, or delete `/run/initos/verified`,
/// which is acceptable because `root` already holds `CAP_SYS_ADMIN` and can mount
/// arbitrary filesystems directly without invoking `cfs-sync mount`.
pub const DEFAULT_VERIFIED_BOOT_MARKER: &str = "/run/initos/verified";

/// Fixed allowlisted host root for native-redirect image backing directories outside `<cas>/native`.
const ALLOWLISTED_NATIVE_HOST_ROOT: &str = "/var/lib/cfs/native";

/// Options controlling `mount_image` / `prepare_verified_mount`.
#[derive(Debug, Clone)]
pub struct MountOptions {
    pub cas: PathBuf,
    pub name: String,
    pub mountpoint: Option<PathBuf>,
    pub restricted: bool,
    pub require_verity: bool,
    pub verify: VerifyConfig,
}

/// Summary returned after attaching a composefs mount.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountReport {
    pub ref_name: String,
    pub erofs_digest: String,
    pub basedir: PathBuf,
    pub mountpoint: PathBuf,
}

/// Summary returned by [`ensure_mount_objects_verity`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VerityPrepReport {
    pub cached: bool,
    pub objects_checked: usize,
    pub verity_enabled: usize,
    pub verity_already_enabled: usize,
}

struct PreparedMount {
    plan: VerifiedMountPlan,
    cas_root: PathBuf,
    erofs: Vec<u8>,
}

/// Verified handles and paths ready to pass to the kernel mount API.
#[derive(Debug)]
pub struct VerifiedMountPlan {
    pub stem: String,
    pub resolved_ref: String,
    pub image_path: PathBuf,
    pub image_fd: OwnedFd,
    pub basedir: PathBuf,
    pub basedir_fd: OwnedFd,
    pub mountpoint: PathBuf,
    pub require_verity: bool,
    pub erofs_digest: String,
}

/// Validate a composefs image name (`app`, `app.cfs`, or nested `owner/project/name-1.cfs`)
/// for mount/umount. Returns the clean ref stem (without `.cfs`).
pub fn validate_mount_name(raw: &str) -> Result<String> {
    let stem = raw.strip_suffix(".cfs").unwrap_or(raw);
    ensure!(!stem.is_empty(), "invalid image name: {:?}", raw);
    ensure!(
        !stem.starts_with('/') && !stem.ends_with('/'),
        "invalid image name: {:?}",
        raw
    );
    let segments: Vec<&str> = stem.split('/').collect();
    ensure!(
        (1..=4).contains(&segments.len()),
        "image name {:?} must have 1..=4 path segments",
        raw
    );
    for seg in &segments {
        ensure!(
            !seg.is_empty() && *seg != "." && *seg != ".." && !seg.contains(".."),
            "invalid image name segment {:?} in {:?}",
            seg,
            raw
        );
        let mut bytes = seg.bytes();
        ensure!(
            bytes.next().is_some_and(|b| b.is_ascii_alphanumeric()),
            "invalid image name segment {:?} in {:?}",
            seg,
            raw
        );
        ensure!(
            bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')),
            "invalid image name segment {:?} in {:?}",
            seg,
            raw
        );
    }
    Ok(stem.to_owned())
}

/// Default mountpoint for a validated ref stem: `/mnt/<stem>` for flat refs,
/// `/mnt/cfs/<stem>` for nested refs (e.g. `costinm/ssh-mesh/ssh-mesh-1`).
pub fn default_mountpoint_for_ref(stem: &str) -> PathBuf {
    if stem.contains('/') {
        PathBuf::from("/mnt/cfs").join(stem)
    } else {
        PathBuf::from("/mnt").join(stem)
    }
}

fn unescape_mountinfo_field(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let oct = &bytes[i + 1..i + 4];
            if oct.iter().all(|b| matches!(b, b'0'..=b'7')) {
                let val = ((oct[0] - b'0') << 6) | ((oct[1] - b'0') << 3) | (oct[2] - b'0');
                out.push(val);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Return `true` when `/proc/self/mountinfo` already has a `composefs:*` overlay
/// mounted at `mountpoint`.
pub fn is_composefs_mounted_at(mountpoint: &Path) -> Result<bool> {
    let raw_target = mountpoint.to_string_lossy().into_owned();
    let canon_target = mountpoint
        .canonicalize()
        .ok()
        .map(|p| p.to_string_lossy().into_owned());
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo")
        .context("reading /proc/self/mountinfo")?;
    for line in mountinfo.lines() {
        let parts: Vec<&str> = line.split(' ').collect();
        let Some(sep) = parts.iter().position(|&p| p == "-") else {
            continue;
        };
        if parts.len() <= sep + 2 {
            continue;
        }
        let mp = unescape_mountinfo_field(parts[4]);
        let fstype = parts[sep + 1];
        let source = parts[sep + 2];
        if fstype == "overlay"
            && source.starts_with("composefs:")
            && (mp == raw_target || canon_target.as_deref() == Some(mp.as_str()))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Validate an explicit mountpoint or native basedir directory path.
pub fn validate_mountpoint(path: &Path) -> Result<PathBuf> {
    ensure!(
        path.is_absolute(),
        "mountpoint must be an absolute path: {:?}",
        path
    );
    let s = path
        .to_str()
        .with_context(|| format!("path is not valid UTF-8: {:?}", path))?;
    ensure!(!s.is_empty(), "mountpoint path cannot be empty");
    ensure!(
        !path
            .components()
            .any(|c| matches!(c, Component::ParentDir)),
        "invalid mountpoint (contains '..'): {:?}",
        path
    );
    ensure!(
        !s.chars()
            .any(|c| c == ',' || c == '\0' || c.is_whitespace() || c.is_control()),
        "invalid mountpoint (contains forbidden character): {:?}",
        path
    );
    Ok(path.to_path_buf())
}

/// Resolve the data `basedir` for a mount using fixed allowlisted rules (never `.basedir` sidecars):
/// - Standard CAS images (external redirects are `/xx/<62-hex>` or empty): `<cas>/objects`.
/// - Native-redirect images (`--native`): first existing validated directory under
///   `<cas>/native/<stem>` or `/var/lib/cfs/native/<stem>`.
pub fn resolve_basedir(
    cas_root: &Path,
    resolved_stem: &str,
    leaf_stem: &str,
    erofs: &[u8],
) -> Result<PathBuf> {
    let is_native_redirect = if erofs.is_empty() {
        false
    } else {
        collect_external_files(erofs)?.into_iter().any(|entry| {
            entry
                .redirect
                .as_deref()
                .is_some_and(|r| parse_object_pathname(r.strip_prefix(b"/").unwrap_or(r)).is_none())
        })
    };

    if !is_native_redirect {
        let objects = cas_root.join("objects");
        ensure!(objects.is_dir(), "CAS objects directory missing: {:?}", objects);
        return Ok(objects);
    }

    let mut stems = Vec::new();
    for s in [leaf_stem, resolved_stem] {
        let clean = validate_mount_name(s)?;
        if !stems.contains(&clean) {
            stems.push(clean);
        }
    }

    let host_root = Path::new(ALLOWLISTED_NATIVE_HOST_ROOT);
    let mut checked = Vec::new();
    for (root, check_canonical_root) in [(cas_root.join("native"), true), (host_root.to_path_buf(), false)] {
        for stem in &stems {
            let candidate = root.join(stem);
            checked.push(candidate.clone());
            if !candidate.is_dir() {
                continue;
            }
            let canon = candidate
                .canonicalize()
                .with_context(|| format!("canonicalizing native basedir {:?}", candidate))?;
            if check_canonical_root {
                let canon_root = root
                    .canonicalize()
                    .with_context(|| format!("canonicalizing native root {:?}", root))?;
                ensure!(
                    canon.starts_with(&canon_root),
                    "native basedir {:?} escapes {:?}",
                    canon,
                    canon_root
                );
            } else if root.is_dir() {
                let canon_root = root.canonicalize()?;
                ensure!(
                    canon.starts_with(&canon_root),
                    "native basedir {:?} escapes {:?}",
                    canon,
                    canon_root
                );
            }
            return Ok(canon);
        }
    }

    bail!(
        "native image {:?} requires an allowlisted backing directory (checked {:?})",
        leaf_stem,
        checked
    )
}

fn verify_image_fd_verity(
    image_file: &std::fs::File,
    image_path: &Path,
    expected_digest: &[u8; 32],
    verified_boot: bool,
    verify_enabled: bool,
) -> Result<()> {
    let expected = Sha256HashValue::from(*expected_digest);
    if verified_boot {
        let measured = measure_verity::<Sha256HashValue>(image_file).map_err(|e| match e {
            MeasureVerityError::VerityMissing => anyhow::anyhow!(
                "verified boot requires kernel fs-verity on EROFS image {:?}, but verity is not enabled",
                image_path
            ),
            other if is_verity_unsupported_measure(&other) => anyhow::anyhow!(
                "verified boot requires kernel fs-verity on EROFS image {:?}, but kernel/filesystem does not support FS_IOC_MEASURE_VERITY ({other})",
                image_path
            ),
            other => anyhow::Error::new(other).context(format!(
                "measuring kernel fs-verity on EROFS image {:?}",
                image_path
            )),
        })?;
        ensure!(
            measured == expected,
            "EROFS image {:?} kernel fs-verity mismatch: expected {}, got {}",
            image_path,
            hex::encode(expected_digest),
            measured.to_hex()
        );
        return Ok(());
    }

    match measure_verity_opt::<Sha256HashValue>(image_file) {
        Ok(Some(measured)) => {
            ensure!(
                measured == expected,
                "EROFS image {:?} kernel fs-verity mismatch: expected {}, got {}",
                image_path,
                hex::encode(expected_digest),
                measured.to_hex()
            );
        }
        Ok(None) if verify_enabled => {
            match enable_verity_with_temp_write::<Sha256HashValue>(image_file, Some(0o444)) {
                Ok(()) | Err(EnableVerityError::AlreadyEnabled) => {
                    if let Ok(Some(measured)) = measure_verity_opt::<Sha256HashValue>(image_file) {
                        ensure!(
                            measured == expected,
                            "EROFS image {:?} kernel fs-verity mismatch after enable: expected {}, got {}",
                            image_path,
                            hex::encode(expected_digest),
                            measured.to_hex()
                        );
                    }
                }
                Err(ref e) if is_verity_unsupported_enable(e) => {}
                Err(EnableVerityError::Io(ref io_e))
                    if matches!(
                        io_e.kind(),
                        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
                    ) => {}
                Err(_) => {}
            }
        }
        Ok(None) => {}
        Err(ref e) if is_verity_unsupported_measure(e) => {}
        Err(e) => {
            return Err(anyhow::Error::new(e)).context(format!(
                "measuring fs-verity on EROFS image {:?}",
                image_path
            ));
        }
    }
    Ok(())
}

/// Open, validate, and verify signatures (and Verified Boot kernel `fs-verity` when
/// `/run/initos/verified` exists) on a composefs ref without creating the target
/// mountpoint or issuing mount syscalls.
pub fn prepare_verified_mount(opts: &MountOptions) -> Result<VerifiedMountPlan> {
    prepare_verified_mount_with_marker(opts, Path::new(DEFAULT_VERIFIED_BOOT_MARKER))
}

/// Like [`prepare_verified_mount`], taking an explicit Verified Boot marker path for testing.
pub fn prepare_verified_mount_with_marker(
    opts: &MountOptions,
    verified_marker: &Path,
) -> Result<VerifiedMountPlan> {
    Ok(prepare_verified_mount_inner(opts, verified_marker)?.plan)
}

fn prepare_verified_mount_inner(
    opts: &MountOptions,
    verified_marker: &Path,
) -> Result<PreparedMount> {
    let stem = validate_mount_name(&opts.name)?;
    if opts.restricted {
        ensure!(
            opts.mountpoint.is_none(),
            "custom mountpoint is disallowed with --restricted"
        );
        ensure!(
            opts.require_verity,
            "fs-verity cannot be disabled with --restricted"
        );
        ensure!(
            opts.verify.is_enabled(),
            "signature verification cannot be disabled with --restricted"
        );
    }

    let mountpoint = match &opts.mountpoint {
        Some(mp) => validate_mountpoint(mp)?,
        None => default_mountpoint_for_ref(&stem),
    };

    let store = CasStore::open_existing(&opts.cas)?;
    let cas_root = store.root().to_path_buf();
    let opened = store
        .open_ref_bundle(&opts.name)?
        .with_context(|| {
            format!(
                "composefs ref {:?} not found under {:?}/images/refs",
                opts.name,
                store.root()
            )
        })?;

    if opts.verify.is_enabled() {
        verify_bundle(&opts.verify, &opened.bundle)?;
    }

    let verified_boot = verified_marker
        .try_exists()
        .with_context(|| format!("checking verified boot marker {:?}", verified_marker))?;
    verify_image_fd_verity(
        &opened.file,
        &opened.backing_path,
        &opened.bundle.digest,
        verified_boot,
        opts.verify.is_enabled(),
    )?;

    let resolved_stem = validate_mount_name(&opened.resolved_ref)?;
    let leaf_stem = validate_mount_name(&opened.leaf_ref)?;
    let basedir = resolve_basedir(
        store.root(),
        &resolved_stem,
        &leaf_stem,
        &opened.bundle.erofs,
    )?;
    let basedir_fd = open(
        &basedir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening basedir {:?}", basedir))?;

    Ok(PreparedMount {
        plan: VerifiedMountPlan {
            stem,
            resolved_ref: opened.resolved_ref,
            image_path: opened.backing_path,
            image_fd: OwnedFd::from(opened.file),
            basedir,
            basedir_fd,
            mountpoint,
            require_verity: opts.require_verity,
            erofs_digest: hex::encode(opened.bundle.digest),
        },
        cas_root,
        erofs: opened.bundle.erofs,
    })
}

fn validate_relative_object_path(raw: &[u8]) -> Result<String> {
    let stripped = raw.strip_prefix(b"/").unwrap_or(raw);
    let rel = std::str::from_utf8(stripped)
        .context("EROFS redirect path is not valid UTF-8")?;
    ensure!(
        !rel.is_empty()
            && !rel.as_bytes().contains(&0)
            && !rel.starts_with('/')
            && !rel.ends_with('/'),
        "invalid relative backing object path {rel:?}"
    );
    ensure!(
        rel.split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != ".."),
        "invalid relative backing object path {rel:?}"
    );
    Ok(rel.to_owned())
}

fn open_relative_regular_nofollow(basedir_fd: &OwnedFd, rel: &str) -> Result<OwnedFd> {
    let mut parts = rel.split('/');
    let leaf = parts
        .next_back()
        .filter(|s| !s.is_empty())
        .with_context(|| format!("empty relative backing object path {rel:?}"))?;
    let mut cur_fd: Option<OwnedFd> = None;
    for dir in parts {
        let parent = cur_fd.as_ref().unwrap_or(basedir_fd);
        let next = openat(
            parent,
            dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| format!("opening backing object directory {dir:?} for {rel:?}"))?;
        cur_fd = Some(next);
    }
    let parent = cur_fd.as_ref().unwrap_or(basedir_fd);
    openat(
        parent,
        leaf,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening backing object {rel:?}"))
}

fn ensure_image_fd_verity(
    image_fd: &OwnedFd,
    image_path: &Path,
    expected_erofs: &Sha256HashValue,
) -> Result<()> {
    match measure_verity::<Sha256HashValue>(image_fd) {
        Ok(measured) => {
            ensure!(
                measured == *expected_erofs,
                "EROFS image {:?} kernel fs-verity mismatch: expected {}, got {}",
                image_path,
                expected_erofs.to_hex(),
                measured.to_hex()
            );
            Ok(())
        }
        Err(MeasureVerityError::VerityMissing) => {
            seek(image_fd, SeekFrom::Start(0))
                .with_context(|| format!("rewinding EROFS image {:?}", image_path))?;
            let st = fstat(image_fd)
                .with_context(|| format!("statting EROFS image {:?}", image_path))?;
            let computed = compute_verity_from_fd::<Sha256HashValue>(
                image_fd,
                u64::try_from(st.st_size).ok(),
            )
            .with_context(|| format!("hashing EROFS image {:?}", image_path))?;
            ensure!(
                computed == *expected_erofs,
                "EROFS image {:?} digest mismatch: expected {}, got {}",
                image_path,
                expected_erofs.to_hex(),
                computed.to_hex()
            );
            match enable_verity_with_temp_write::<Sha256HashValue>(image_fd, Some(0o444)) {
                Ok(()) | Err(EnableVerityError::AlreadyEnabled) => {
                    let measured = measure_verity::<Sha256HashValue>(image_fd).with_context(|| {
                        format!("measuring fs-verity after enable on EROFS image {:?}", image_path)
                    })?;
                    ensure!(
                        measured == *expected_erofs,
                        "EROFS image {:?} kernel fs-verity mismatch after enable: expected {}, got {}",
                        image_path,
                        expected_erofs.to_hex(),
                        measured.to_hex()
                    );
                    Ok(())
                }
                Err(ref e) if is_verity_unsupported_enable(e) => bail!(
                    "filesystem for EROFS image {:?} does not support fs-verity; pass --unsigned to mount without verity",
                    image_path
                ),
                Err(e) => Err(anyhow::Error::new(e)).with_context(|| {
                    format!("enabling fs-verity on EROFS image {:?}", image_path)
                }),
            }
        }
        Err(ref e) if is_verity_unsupported_measure(e) => bail!(
            "filesystem for EROFS image {:?} does not support fs-verity; pass --unsigned to mount without verity",
            image_path
        ),
        Err(e) => Err(anyhow::Error::new(e))
            .with_context(|| format!("measuring fs-verity on EROFS image {:?}", image_path)),
    }
}

fn ensure_object_fd_verity(
    fd: &OwnedFd,
    rel: &str,
    expected_digest: &[u8; 32],
    report: &mut VerityPrepReport,
) -> Result<()> {
    let st = fstat(fd).with_context(|| format!("statting backing object {rel:?}"))?;
    ensure!(
        FileType::from_raw_mode(st.st_mode) == FileType::RegularFile,
        "backing object {rel:?} is not a regular file"
    );
    let expected_hex = hex::encode(expected_digest);
    match measure_verity::<Sha256HashValue>(fd) {
        Ok(measured) => {
            let measured_bytes: [u8; 32] = measured.into();
            ensure!(
                measured_bytes == *expected_digest,
                "backing object {rel:?} kernel fs-verity digest mismatch: expected {}, got {}",
                expected_hex,
                hex::encode(measured_bytes)
            );
            report.verity_already_enabled += 1;
            Ok(())
        }
        Err(MeasureVerityError::VerityMissing) => {
            let computed: [u8; 32] = compute_verity_from_fd::<Sha256HashValue>(
                fd,
                u64::try_from(st.st_size).ok(),
            )
            .with_context(|| format!("hashing backing object {rel:?}"))?
            .into();
            ensure!(
                computed == *expected_digest,
                "backing object {rel:?} digest mismatch: expected {}, got {}",
                expected_hex,
                hex::encode(computed)
            );
            let ro_mode = {
                let m = ((st.st_mode as u32) & 0o7777) & !0o222;
                if m == 0 { 0o444 } else { m }
            };
            match enable_verity_with_temp_write::<Sha256HashValue>(fd, Some(ro_mode)) {
                Ok(()) => {
                    let measured: [u8; 32] = measure_verity::<Sha256HashValue>(fd)
                        .with_context(|| format!("measuring fs-verity after enable on {rel:?}"))?
                        .into();
                    ensure!(
                        measured == *expected_digest,
                        "backing object {rel:?} kernel fs-verity digest mismatch after enable: expected {}, got {}",
                        expected_hex,
                        hex::encode(measured)
                    );
                    report.verity_enabled += 1;
                    Ok(())
                }
                Err(EnableVerityError::AlreadyEnabled) => {
                    let measured: [u8; 32] = measure_verity::<Sha256HashValue>(fd)
                        .with_context(|| format!("measuring existing fs-verity on {rel:?}"))?
                        .into();
                    ensure!(
                        measured == *expected_digest,
                        "backing object {rel:?} kernel fs-verity digest mismatch: expected {}, got {}",
                        expected_hex,
                        hex::encode(measured)
                    );
                    report.verity_already_enabled += 1;
                    Ok(())
                }
                Err(ref e) if is_verity_unsupported_enable(e) => bail!(
                    "filesystem for backing object {rel:?} does not support fs-verity; pass --unsigned to mount without verity"
                ),
                Err(e) => Err(anyhow::Error::new(e))
                    .with_context(|| format!("enabling fs-verity on backing object {rel:?}")),
            }
        }
        Err(ref e) if is_verity_unsupported_measure(e) => bail!(
            "filesystem for backing object {rel:?} does not support fs-verity; pass --unsigned to mount without verity"
        ),
        Err(e) => Err(anyhow::Error::new(e))
            .with_context(|| format!("measuring fs-verity on backing object {rel:?}")),
    }
}

fn write_verity_marker(cache_dir: &Path, erofs_digest_hex: &str) -> Result<()> {
    if let Err(e) = fs::create_dir_all(cache_dir) {
        if matches!(
            e.kind(),
            ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem
        ) {
            return Ok(());
        }
        return Err(e).with_context(|| format!("creating verity cache directory {:?}", cache_dir));
    }
    let marker_path = cache_dir.join(erofs_digest_hex);
    let seq = VERITY_MARKER_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = cache_dir.join(format!(
        ".tmp.{}.{}.{}",
        std::process::id(),
        seq,
        erofs_digest_hex
    ));
    let _ = fs::remove_file(&tmp_path);
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&tmp_path)
    {
        Ok(mut f) => {
            let res = f
                .write_all(b"1\n")
                .and_then(|()| f.sync_all())
                .and_then(|()| fs::rename(&tmp_path, &marker_path));
            if let Err(e) = res {
                let _ = fs::remove_file(&tmp_path);
                if matches!(
                    e.kind(),
                    ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem
                ) {
                    return Ok(());
                }
                return Err(e)
                    .with_context(|| format!("writing verity cache marker {:?}", marker_path));
            }
            Ok(())
        }
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem
            ) =>
        {
            Ok(())
        }
        Err(e) => Err(e).with_context(|| format!("creating temporary verity marker {:?}", tmp_path)),
    }
}

/// On first verified mount of an EROFS digest (when `<cas>/cache/verity/<erofs_digest>`
/// is absent), ensure kernel `fs-verity` is enabled and matches expected digests on both
/// `image_fd` and every external backing object referenced by `erofs`, verifying userspace
/// digests before sealing unsealed objects and caching completion under `<cas>/cache/verity/`.
pub fn ensure_mount_objects_verity(
    cas_root: &Path,
    basedir_fd: &OwnedFd,
    image_fd: &OwnedFd,
    image_path: &Path,
    erofs_digest_hex: &str,
    erofs: &[u8],
) -> Result<VerityPrepReport> {
    let cache_dir = cas_root.join("cache/verity");
    let marker_path = cache_dir.join(erofs_digest_hex);
    if fs::symlink_metadata(&marker_path).is_ok_and(|m| m.file_type().is_file()) {
        return Ok(VerityPrepReport {
            cached: true,
            ..Default::default()
        });
    }

    let expected_erofs = Sha256HashValue::from_hex(erofs_digest_hex)
        .with_context(|| format!("invalid EROFS digest {:?}", erofs_digest_hex))?;
    ensure_image_fd_verity(image_fd, image_path, &expected_erofs)?;

    let mut report = VerityPrepReport::default();
    if !erofs.is_empty() {
        let external = collect_external_files(erofs).context("parsing EROFS external objects")?;
        let mut seen: HashMap<String, [u8; 32]> = HashMap::new();
        for entry in external {
            let rel = match entry.redirect.as_deref() {
                Some(raw) => validate_relative_object_path(raw)?,
                None => format!("{:02x}/{}", entry.digest[0], hex::encode(&entry.digest[1..])),
            };
            if let Some(prev) = seen.get(&rel) {
                ensure!(
                    prev == &entry.digest,
                    "conflicting digests for backing object {rel:?}"
                );
                continue;
            }
            seen.insert(rel.clone(), entry.digest);

            let fd = open_relative_regular_nofollow(basedir_fd, &rel)?;
            ensure_object_fd_verity(&fd, &rel, &entry.digest, &mut report)?;
            report.objects_checked += 1;
        }
    }

    write_verity_marker(&cache_dir, erofs_digest_hex)?;
    Ok(report)
}

/// Resolve and validate an `umount` target (short or nested ref name -> default mountpoint,
/// or absolute path when not `--restricted`).
pub fn resolve_umount_target(target: &str, restricted: bool) -> Result<PathBuf> {
    if restricted || !target.starts_with('/') {
        let stem = validate_mount_name(target)?;
        Ok(default_mountpoint_for_ref(&stem))
    } else {
        validate_mountpoint(Path::new(target))
    }
}

/// Verify and mount a composefs image read-only, optionally applying Option B
/// `/opt/<name>` symlinks from top-level `opt/` in the already-verified EROFS bytes.
pub fn mount_image_with_opt(
    opts: &MountOptions,
    opt_root: Option<&Path>,
) -> Result<(MountReport, Vec<PathBuf>)> {
    let prepared = prepare_verified_mount_inner(opts, Path::new(DEFAULT_VERIFIED_BOOT_MARKER))?;
    if prepared.plan.require_verity {
        ensure_mount_objects_verity(
            &prepared.cas_root,
            &prepared.plan.basedir_fd,
            &prepared.plan.image_fd,
            &prepared.plan.image_path,
            &prepared.plan.erofs_digest,
            &prepared.erofs,
        )?;
    }
    let img_fd = prepared
        .plan
        .image_fd
        .try_clone()
        .context("duplicating verified image file descriptor")?;

    let verity_req = if prepared.plan.require_verity {
        mnt_rt::VerityRequirement::Required
    } else {
        mnt_rt::VerityRequirement::Disabled
    };
    let rt_opts = mnt_rt::MountOptions::default();
    let mount_label = prepared.plan.stem.replace('/', "_");

    let canon_mp = mnt_rt::mount_composefs_at(
        img_fd,
        &mount_label,
        &[prepared.plan.basedir_fd.as_fd()],
        verity_req,
        &rt_opts,
        &prepared.plan.mountpoint,
    )
    .map_err(|e| {
        anyhow::Error::new(e).context(format!(
            "mounting composefs image at {:?}",
            prepared.plan.mountpoint
        ))
    })?;

    let opt_links = if let Some(root) = opt_root {
        crate::slots::apply_opt_links_in(root, &canon_mp, &prepared.erofs, true)?
    } else {
        Vec::new()
    };

    Ok((
        MountReport {
            ref_name: prepared.plan.resolved_ref,
            erofs_digest: prepared.plan.erofs_digest,
            basedir: prepared.plan.basedir,
            mountpoint: canon_mp,
        },
        opt_links,
    ))
}

/// Verify and mount a composefs image read-only.
pub fn mount_image(opts: &MountOptions) -> Result<MountReport> {
    mount_image_with_opt(opts, None).map(|(report, _)| report)
}

/// Unmount a composefs mountpoint by ref name (`/mnt/<name>`) or validated path.
pub fn umount_image(target: &str, restricted: bool, lazy: bool) -> Result<PathBuf> {
    let mp = resolve_umount_target(target, restricted)?;
    mnt_rt::unmount_path(&mp, lazy).with_context(|| format!("unmounting {:?}", mp))?;
    Ok(mp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sign::{sign_ref_in_cas, SignOptions};
    use fs_verity::compute_verity_sha256 as compute_verity;
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn validate_mount_name_accepts_and_rejects() {
        assert_eq!(validate_mount_name("app").unwrap(), "app");
        assert_eq!(validate_mount_name("app.cfs").unwrap(), "app");
        assert_eq!(validate_mount_name("my_app-1.2").unwrap(), "my_app-1.2");
        assert_eq!(
            validate_mount_name("costinm/ssh-mesh/ssh-mesh-1.cfs").unwrap(),
            "costinm/ssh-mesh/ssh-mesh-1"
        );
        assert_eq!(
            validate_mount_name("costinm/initos/kernel-vm-2").unwrap(),
            "costinm/initos/kernel-vm-2"
        );
        assert_eq!(
            default_mountpoint_for_ref("app"),
            PathBuf::from("/mnt/app")
        );
        assert_eq!(
            default_mountpoint_for_ref("costinm/ssh-mesh/ssh-mesh-1"),
            PathBuf::from("/mnt/cfs/costinm/ssh-mesh/ssh-mesh-1")
        );

        for bad in [
            "",
            ".cfs",
            "../app",
            "/app",
            "app/",
            "a//b",
            "a/../b",
            "a/./b",
            "a/b/c/d/e",
            "-app",
            "costinm/-ssh/app",
            ".hidden",
            "a..b",
            "app name",
            "app,opt",
        ] {
            assert!(
                validate_mount_name(bad).is_err(),
                "expected validate_mount_name({bad:?}) to fail"
            );
        }
    }

    #[test]
    fn validate_mountpoint_checks_path_safety() {
        assert_eq!(
            validate_mountpoint(Path::new("/mnt/app")).unwrap(),
            PathBuf::from("/mnt/app")
        );
        assert_eq!(
            validate_mountpoint(Path::new("/opt/my-app")).unwrap(),
            PathBuf::from("/opt/my-app")
        );

        for bad in ["mnt/app", "/mnt/../etc", "/mnt/a,b", "/mnt/a b", "/mnt/a\nb"] {
            assert!(
                validate_mountpoint(Path::new(bad)).is_err(),
                "expected validate_mountpoint({bad:?}) to fail"
            );
        }
    }

    fn test_erofs(native: bool) -> Vec<u8> {
        use composefs::erofs::writer::{mkfs_erofs_with_redirect, RedirectMode, ValidatedFileSystem};
        use composefs::generic_tree::Stat;
        use composefs::tree::{FileSystem, Inode, LeafContent, RegularFile};
        use std::collections::BTreeMap;

        let dir_stat = Stat {
            st_mode: 0o755,
            st_uid: 0,
            st_gid: 0,
            st_mtim_sec: 0,
            st_mtim_nsec: 0,
            xattrs: BTreeMap::new(),
        };
        let mut fs = FileSystem::<Sha256HashValue>::new(dir_stat);
        let leaf_idx = fs.push_leaf(
            Stat {
                st_mode: 0o644,
                st_uid: 0,
                st_gid: 0,
                st_mtim_sec: 0,
                st_mtim_nsec: 0,
                xattrs: BTreeMap::new(),
            },
            LeafContent::Regular(RegularFile::External(
                Sha256HashValue::from([0xAA; 32]),
                128,
            )),
        );
        fs.root.insert(
            std::ffi::OsStr::new("tool"),
            Inode::Leaf(leaf_idx, std::marker::PhantomData),
        );
        let mode = if native {
            RedirectMode::Native
        } else {
            RedirectMode::Cas
        };
        mkfs_erofs_with_redirect(&ValidatedFileSystem::new(fs).unwrap(), mode).into_vec()
    }

    #[test]
    fn resolve_basedir_uses_fixed_rules() {
        let tmp = tempfile::tempdir().unwrap();
        let cas = tmp.path();
        let objects = cas.join("objects");
        fs::create_dir_all(&objects).unwrap();

        let cas_erofs = test_erofs(false);
        assert_eq!(resolve_basedir(cas, "app", "app", &[]).unwrap(), objects);
        assert_eq!(
            resolve_basedir(cas, "app", "app", &cas_erofs).unwrap(),
            objects
        );

        let native_erofs = test_erofs(true);
        assert!(resolve_basedir(cas, "app", "app", &native_erofs).is_err());

        let allowlisted_native = cas.join("native/app");
        fs::create_dir_all(&allowlisted_native).unwrap();
        assert_eq!(
            resolve_basedir(cas, "app", "app", &native_erofs).unwrap(),
            allowlisted_native.canonicalize().unwrap()
        );
    }

    #[test]
    fn resolve_umount_target_checks_restricted_and_unrestricted() {
        assert_eq!(
            resolve_umount_target("app", true).unwrap(),
            PathBuf::from("/mnt/app")
        );
        assert_eq!(
            resolve_umount_target("app.cfs", true).unwrap(),
            PathBuf::from("/mnt/app")
        );
        assert!(resolve_umount_target("/opt/app", true).is_err());
        assert!(resolve_umount_target("../bad", true).is_err());

        assert_eq!(
            resolve_umount_target("app", false).unwrap(),
            PathBuf::from("/mnt/app")
        );
        assert_eq!(
            resolve_umount_target("costinm/ssh-mesh/ssh-mesh-1", false).unwrap(),
            PathBuf::from("/mnt/cfs/costinm/ssh-mesh/ssh-mesh-1")
        );
        assert_eq!(
            resolve_umount_target("/opt/app", false).unwrap(),
            PathBuf::from("/opt/app")
        );
        assert!(resolve_umount_target("rel/../path", false).is_err());
        assert!(resolve_umount_target("a/b/c/d/e", false).is_err());
        assert!(resolve_umount_target("/opt/../etc", false).is_err());
    }

    #[test]
    fn prepare_verified_mount_verifies_and_enforces_restricted() {
        let tmp = tempfile::tempdir().unwrap();
        let cas = tmp.path().join("cas");
        let objects = cas.join("objects");
        let images = cas.join("images");
        let refs = images.join("refs");
        fs::create_dir_all(&objects).unwrap();
        fs::create_dir_all(&refs).unwrap();

        let fake_erofs = test_erofs(false);
        let digest = compute_verity(&fake_erofs);
        let hex_digest = hex::encode(digest);
        fs::write(images.join(&hex_digest), &fake_erofs).unwrap();
        std::os::unix::fs::symlink(format!("../{hex_digest}"), refs.join("app.cfs")).unwrap();

        // Untrusted .basedir sidecar on disk must be ignored in favor of fixed `<cas>/objects`.
        let untrusted_basedir = tmp.path().join("native-basedir");
        fs::create_dir_all(&untrusted_basedir).unwrap();
        fs::write(
            refs.join("app.cfs.basedir"),
            format!("{}\n", untrusted_basedir.display()),
        )
        .unwrap();

        let signing = SigningKey::generate(&mut OsRng);
        let key_path = tmp.path().join("builder.key");
        let pub_path = tmp.path().join("builder.pub");
        fs::write(&key_path, signing.to_bytes()).unwrap();
        let pub_b64 = base64::engine::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            signing.verifying_key().to_bytes(),
        );
        fs::write(&pub_path, &pub_b64).unwrap();

        sign_ref_in_cas(
            &cas,
            "app.cfs",
            &SignOptions {
                ed25519_key: Some(key_path),
                ..Default::default()
            },
        )
        .unwrap();

        let verify_ok = VerifyConfig {
            pub_key_b64: Some(pub_path.to_string_lossy().into_owned()),
            ..Default::default()
        };

        let absent_marker = tmp.path().join("verified-absent");
        let plan = prepare_verified_mount_with_marker(
            &MountOptions {
                cas: cas.clone(),
                name: "app".to_owned(),
                mountpoint: Some(tmp.path().join("mnt-ok")),
                restricted: false,
                require_verity: true,
                verify: verify_ok.clone(),
            },
            &absent_marker,
        )
        .unwrap();
        assert_eq!(plan.stem, "app");
        assert_eq!(plan.resolved_ref, "app.cfs");
        assert_eq!(plan.basedir, objects);
        assert_eq!(plan.erofs_digest, hex_digest);
        assert!(
            !plan.mountpoint.exists(),
            "prepare_verified_mount should not eagerly create mountpoint"
        );

        // Verified Boot marker present without kernel fs-verity must fail closed unless image already has verity enabled.
        let present_marker = tmp.path().join("verified-present");
        fs::write(&present_marker, b"1\n").unwrap();
        let has_img_verity = measure_verity_opt::<Sha256HashValue>(&plan.image_fd)
            .ok()
            .flatten()
            .is_some();
        let vb_res = prepare_verified_mount_with_marker(
            &MountOptions {
                cas: cas.clone(),
                name: "app".to_owned(),
                mountpoint: Some(tmp.path().join("mnt-vb")),
                restricted: false,
                require_verity: true,
                verify: verify_ok.clone(),
            },
            &present_marker,
        );
        if has_img_verity {
            assert!(vb_res.is_ok(), "verity-sealed image should pass Verified Boot gate");
        } else {
            assert!(
                vb_res.is_err(),
                "Verified Boot gate must reject EROFS image without kernel fs-verity"
            );
        }

        let wrong_signing = SigningKey::generate(&mut OsRng);
        let wrong_pub_b64 = base64::engine::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            wrong_signing.verifying_key().to_bytes(),
        );
        let uncreated_mnt = tmp.path().join("mnt-bad");
        assert!(prepare_verified_mount(&MountOptions {
            cas: cas.clone(),
            name: "app".to_owned(),
            mountpoint: Some(uncreated_mnt.clone()),
            restricted: false,
            require_verity: true,
            verify: VerifyConfig {
                pub_key_b64: Some(wrong_pub_b64),
                ..Default::default()
            },
        })
        .is_err());
        assert!(!uncreated_mnt.exists());

        // --restricted checks
        assert!(prepare_verified_mount(&MountOptions {
            cas: cas.clone(),
            name: "app".to_owned(),
            mountpoint: Some(tmp.path().join("custom")),
            restricted: true,
            require_verity: true,
            verify: verify_ok.clone(),
        })
        .is_err());
        assert!(prepare_verified_mount(&MountOptions {
            cas: cas.clone(),
            name: "app".to_owned(),
            mountpoint: None,
            restricted: true,
            require_verity: false,
            verify: verify_ok,
        })
        .is_err());
        assert!(prepare_verified_mount(&MountOptions {
            cas: cas.clone(),
            name: "app".to_owned(),
            mountpoint: None,
            restricted: true,
            require_verity: true,
            verify: VerifyConfig::default(),
        })
        .is_err());

        // Nested signed release + slot symlink resolution verifies leaf signatures.
        let nested_dir = refs.join("costinm/ssh-mesh");
        fs::create_dir_all(&nested_dir).unwrap();
        std::os::unix::fs::symlink(
            format!("../../../{hex_digest}"),
            nested_dir.join("ssh-mesh-1.cfs"),
        )
        .unwrap();
        std::os::unix::fs::symlink("ssh-mesh-1.cfs", nested_dir.join("ssh-mesh.cfs")).unwrap();
        let nested_key = tmp.path().join("builder.key");
        let nested_pub = tmp.path().join("builder.pub");
        let signing2 = SigningKey::generate(&mut OsRng);
        fs::write(&nested_key, signing2.to_bytes()).unwrap();
        let pub2_b64 = base64::engine::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            signing2.verifying_key().to_bytes(),
        );
        fs::write(&nested_pub, &pub2_b64).unwrap();
        sign_ref_in_cas(
            &cas,
            "costinm/ssh-mesh/ssh-mesh-1.cfs",
            &SignOptions {
                ed25519_key: Some(nested_key),
                ..Default::default()
            },
        )
        .unwrap();
        let nested_plan = prepare_verified_mount(&MountOptions {
            cas,
            name: "costinm/ssh-mesh/ssh-mesh".to_owned(),
            mountpoint: None,
            restricted: true,
            require_verity: true,
            verify: VerifyConfig {
                pub_key_b64: Some(nested_pub.to_string_lossy().into_owned()),
                ..Default::default()
            },
        })
        .unwrap();
        assert_eq!(nested_plan.stem, "costinm/ssh-mesh/ssh-mesh");
        assert_eq!(
            nested_plan.mountpoint,
            PathBuf::from("/mnt/cfs/costinm/ssh-mesh/ssh-mesh")
        );
        assert_eq!(nested_plan.erofs_digest, hex_digest);
    }

    #[test]
    fn first_mount_verity_seals_unsealed_objects_and_caches_marker() {
        use composefs::erofs::writer::{mkfs_erofs_with_redirect, RedirectMode, ValidatedFileSystem};
        use composefs::generic_tree::Stat;
        use composefs::tree::{FileSystem, Inode, LeafContent, RegularFile};
        use std::collections::BTreeMap;

        let tmp = tempfile::tempdir().unwrap();
        let cas = tmp.path().join("cas");
        let objects = cas.join("objects");
        let images = cas.join("images");
        let refs = images.join("refs");
        fs::create_dir_all(&objects).unwrap();
        fs::create_dir_all(&refs).unwrap();

        let payload = vec![0x5a; 8192];
        let payload_digest = compute_verity(&payload);
        let obj_rel = format!(
            "{:02x}/{}",
            payload_digest[0],
            hex::encode(&payload_digest[1..])
        );
        let obj_path = objects.join(&obj_rel);
        fs::create_dir_all(obj_path.parent().unwrap()).unwrap();
        fs::write(&obj_path, &payload).unwrap();
        fs::set_permissions(&obj_path, fs::Permissions::from_mode(0o444)).unwrap();

        let dir_stat = Stat {
            st_mode: 0o755,
            st_uid: 0,
            st_gid: 0,
            st_mtim_sec: 0,
            st_mtim_nsec: 0,
            xattrs: BTreeMap::new(),
        };
        let mut fs_tree = FileSystem::<Sha256HashValue>::new(dir_stat);
        let leaf_idx = fs_tree.push_leaf(
            Stat {
                st_mode: 0o444,
                st_uid: 0,
                st_gid: 0,
                st_mtim_sec: 0,
                st_mtim_nsec: 0,
                xattrs: BTreeMap::new(),
            },
            LeafContent::Regular(RegularFile::External(
                Sha256HashValue::from(payload_digest),
                payload.len() as u64,
            )),
        );
        fs_tree.root.insert(
            std::ffi::OsStr::new("data.bin"),
            Inode::Leaf(leaf_idx, std::marker::PhantomData),
        );
        let erofs = mkfs_erofs_with_redirect(
            &ValidatedFileSystem::new(fs_tree).unwrap(),
            RedirectMode::Cas,
        )
        .into_vec();
        let erofs_digest = compute_verity(&erofs);
        let erofs_hex = hex::encode(erofs_digest);
        let img_path = images.join(&erofs_hex);
        fs::write(&img_path, &erofs).unwrap();
        fs::set_permissions(&img_path, fs::Permissions::from_mode(0o444)).unwrap();

        let basedir_fd = open(
            &objects,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let image_fd = open(
            &img_path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();

        let probe_path = tmp.path().join(".verity-probe");
        fs::write(&probe_path, &payload).unwrap();
        let probe_fd = open(&probe_path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()).unwrap();
        let verity_supported = match enable_verity_with_temp_write::<Sha256HashValue>(&probe_fd, None)
        {
            Ok(()) => true,
            Err(ref e) if is_verity_unsupported_enable(e) => false,
            Err(e) => panic!("probing fs-verity support on {:?}: {}", tmp.path(), e),
        };
        drop(probe_fd);
        let _ = fs::remove_file(&probe_path);

        let marker = cas.join("cache/verity").join(&erofs_hex);
        if !verity_supported {
            let err = ensure_mount_objects_verity(
                &cas,
                &basedir_fd,
                &image_fd,
                &img_path,
                &erofs_hex,
                &erofs,
            )
            .unwrap_err();
            assert!(
                format!("{err:#}").contains("--unsigned"),
                "expected --unsigned hint when verity unsupported, got: {err:#}"
            );
            assert!(!marker.exists());
            return;
        }

        let first = ensure_mount_objects_verity(
            &cas,
            &basedir_fd,
            &image_fd,
            &img_path,
            &erofs_hex,
            &erofs,
        )
        .unwrap();
        assert_eq!(
            first,
            VerityPrepReport {
                cached: false,
                objects_checked: 1,
                verity_enabled: 1,
                verity_already_enabled: 0,
            }
        );
        assert!(marker.is_file());
        assert_eq!(
            measure_verity_opt::<Sha256HashValue>(&image_fd).unwrap(),
            Some(Sha256HashValue::from(erofs_digest))
        );
        assert_eq!(
            measure_verity_opt::<Sha256HashValue>(fs::File::open(&obj_path).unwrap()).unwrap(),
            Some(Sha256HashValue::from(payload_digest))
        );

        let second = ensure_mount_objects_verity(
            &cas,
            &basedir_fd,
            &image_fd,
            &img_path,
            &erofs_hex,
            &erofs,
        )
        .unwrap();
        assert_eq!(
            second,
            VerityPrepReport {
                cached: true,
                objects_checked: 0,
                verity_enabled: 0,
                verity_already_enabled: 0,
            }
        );

        // Removing the marker and replacing the object with unsealed corrupted bytes must fail closed
        // and leave the corrupted file unsealed.
        fs::remove_file(&marker).unwrap();
        fs::remove_file(&obj_path).unwrap();
        fs::write(&obj_path, vec![0x99; 8192]).unwrap();
        fs::set_permissions(&obj_path, fs::Permissions::from_mode(0o444)).unwrap();

        let corrupt_err = ensure_mount_objects_verity(
            &cas,
            &basedir_fd,
            &image_fd,
            &img_path,
            &erofs_hex,
            &erofs,
        )
        .unwrap_err();
        assert!(
            format!("{corrupt_err:#}").contains("digest mismatch"),
            "expected digest mismatch on corrupted unsealed object, got: {corrupt_err:#}"
        );
        assert!(
            measure_verity_opt::<Sha256HashValue>(fs::File::open(&obj_path).unwrap())
                .unwrap()
                .is_none(),
            "corrupted object must remain unsealed"
        );
        assert!(!marker.exists());

        // Missing backing object must fail with an open error.
        fs::remove_file(&obj_path).unwrap();
        let missing_err = ensure_mount_objects_verity(
            &cas,
            &basedir_fd,
            &image_fd,
            &img_path,
            &erofs_hex,
            &erofs,
        )
        .unwrap_err();
        assert!(
            format!("{missing_err:#}").contains("opening backing object"),
            "expected missing backing object error, got: {missing_err:#}"
        );
    }
}
