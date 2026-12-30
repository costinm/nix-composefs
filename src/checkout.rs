//! Check out or export composefs EROFS images into directories with optional Nix DB registration.
//!
//! Because V1 composefs EROFS images preserve full POSIX metadata (mode, uid/gid,
//! mtime, xattrs), inline content (<= 64 bytes), and exact fs-verity digests
//! (`objects/xx/<62-hex>`) for external files, the `.cfs` EROFS image
//! itself serves as the manifest for both arbitrary directories and Nix
//! store closures:
//! - [`checkout`] hardlinks read-only CAS objects and verifies/enables `fs-verity`.
//! - [`export`] creates independent writable copies via `FICLONE` CoW reflinks (or copy).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static EXPORT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

use anyhow::{bail, ensure, Context, Result};
use cfs_cas::erofs::validate_opt_entry_name;
use cfs_cas::store::replace_symlinkat;
use composefs::digest::{Digest, Sha256};
use composefs::erofs::reader::erofs_to_filesystem;
use composefs::generic_tree::{Directory, Inode, Leaf, LeafContent};
use composefs::tree::{FileSystem, RegularFile};
use fs_verity::{
    enable_verity_with_temp_write, is_verity_unsupported_measure, measure_verity,
    measure_verity_with_fallback, EnableVerityError, FsVerityHashValue, MeasureVerityError,
    Sha256HashValue,
};
use rustix::fs::{
    access, fchmod, fstat, ioctl_ficlone, linkat, mkdirat, open, openat, renameat, statat,
    unlinkat, Access, AtFlags, FileType, Mode, OFlags,
};
use rustix::io::Errno;
use rustix::process::geteuid;

use crate::store::StorePath;

const IO_BUF_SIZE: usize = 64 * 1024;
const NIX32_HASH_LEN: usize = 32;

/// Options for [`checkout`].
#[derive(Debug, Clone)]
pub struct CheckoutOptions {
    /// Composefs repository root (`<cas>`).
    pub cas: PathBuf,
    /// Image ref name under `<cas>/images/refs/`, digest in `<cas>/images/`, or path to an image file.
    pub image: String,
    /// Destination directory.
    pub dest: PathBuf,
    /// Require kernel fs-verity to be enabled on every external object.
    pub require_verity: bool,
    /// Skip kernel fs-verity ioctls while still verifying userspace `fsverity-sha256-12` digests.
    pub skip_verity: bool,
    /// Register checked-out top-level Nix store paths in the Nix DB via `nix-store --load-db`.
    pub register_nix_db: bool,
    /// Re-materialize and re-register all paths even if already valid in the Nix DB.
    pub force: bool,
    /// Include the `nix-store --load-db` registration text in `CheckoutReport::registration` (and let CLI print it).
    pub print_nix_db: bool,
    /// Nix store prefix used for DB registration and reference scanning (default: `/nix/store`).
    pub nix_store_prefix: String,
}

/// Options for [`export`].
#[derive(Debug, Clone)]
pub struct ExportOptions {
    /// Composefs repository root (`<cas>`).
    pub cas: PathBuf,
    /// Image ref name under `<cas>/images/refs/`, digest in `<cas>/images/`, or path to an image file.
    pub image: String,
    /// Destination directory for independent R/W copies.
    pub dest: PathBuf,
    /// Require kernel fs-verity to be enabled on every backing CAS object.
    pub require_verity: bool,
    /// Skip kernel fs-verity ioctls while still verifying userspace `fsverity-sha256-12` digests.
    pub skip_verity: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CheckoutMode {
    Hardlink,
    CopyRw,
}

/// Summary statistics returned by [`checkout`] and [`export`].
#[derive(Debug, Clone, Default)]
pub struct CheckoutReport {
    pub directories: usize,
    pub hardlinked_files: usize,
    pub copied_files: usize,
    pub reflinked_files: usize,
    pub inlined_files: usize,
    pub symlinks: usize,
    pub verity_enabled: usize,
    pub skipped_valid_paths: usize,
    pub nix_registered_paths: usize,
    pub registration: String,
    pub opt_links: Vec<PathBuf>,
    pub gc_roots: Vec<PathBuf>,
}

/// Summary returned by [`checkout_versioned`].
#[derive(Debug, Clone)]
pub struct VersionedCheckoutReport {
    pub dest: PathBuf,
    pub link: PathBuf,
    pub digest8: String,
    pub previous_target: Option<PathBuf>,
    pub reused: bool,
    pub checkout: CheckoutReport,
}

/// Summary statistics returned by [`export`].
pub type ExportReport = CheckoutReport;

/// Derive the default destination directory leaf name for 1-arg `cfs checkout <IMAGE>`.
pub fn default_checkout_app_name(image: &str) -> Result<String> {
    let leaf = Path::new(image)
        .file_name()
        .and_then(|n| n.to_str())
        .context("cannot derive app name from image spec")?;
    let stem = leaf
        .strip_suffix(".cfs")
        .or_else(|| leaf.strip_suffix(".erofs"))
        .unwrap_or(leaf);
    let base = match stem.rsplit_once('-') {
        Some((b, ver))
            if !b.is_empty() && !ver.is_empty() && ver.bytes().all(|c| c.is_ascii_digit()) =>
        {
            b
        }
        _ => stem,
    };
    validate_opt_entry_name(base)?;
    Ok(base.to_owned())
}

fn resolve_default_opt_base_inner(
    euid: u32,
    opt_writable: bool,
    home: Option<&Path>,
) -> Result<PathBuf> {
    if euid == 0 || opt_writable {
        return Ok(PathBuf::from("/opt"));
    }
    home.filter(|h| !h.as_os_str().is_empty())
        .map(|h| h.join("opt"))
        .context("HOME is not set; pass explicit DEST directory to `cfs checkout`")
}

/// Check out an image into `<cas>/checkouts/<app_name>-<digest8>` and atomically
/// point `<opt_base>/<app_name>` at it. Existing non-symlink entries at
/// `<opt_base>/<app_name>` are refused. Older versioned directories stay intact
/// until removed and collected by `cfs gc`.
pub fn checkout_versioned(
    cas: &Path,
    image: &str,
    opt_base: &Path,
    app_name: &str,
    skip_verity: bool,
) -> Result<VersionedCheckoutReport> {
    validate_opt_entry_name(app_name)?;
    let link = opt_base.join(app_name);
    match std::fs::symlink_metadata(&link) {
        Ok(meta) if !meta.file_type().is_symlink() => {
            bail!(
                "refusing to replace existing non-symlink {:?} with symlink",
                link
            );
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("inspecting {:?}", link)),
    }
    let previous_target = std::fs::read_link(&link).ok();

    let cas_abs = cas
        .canonicalize()
        .with_context(|| format!("resolving CAS directory {:?}", cas))?;
    let image_path = resolve_image_path(&cas_abs, image)?;
    let image_abs = image_path.canonicalize().unwrap_or(image_path);
    let image_bytes = std::fs::read(&image_abs)
        .with_context(|| format!("reading EROFS image {:?}", image_abs))?;
    let digest = fs_verity::compute_verity_sha256(&image_bytes);
    let digest8 = hex::encode(&digest[..4]);

    let checkouts_dir = cas_abs.join("checkouts");
    let dest = checkouts_dir.join(format!("{app_name}-{digest8}"));
    let (reused, checkout_report) = if dest.is_dir() {
        (true, CheckoutReport::default())
    } else {
        std::fs::create_dir_all(&checkouts_dir)
            .with_context(|| format!("creating checkouts directory {:?}", checkouts_dir))?;
        let seq = EXPORT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_dest = checkouts_dir.join(format!(
            ".{app_name}-{digest8}.tmp.{}.{}",
            std::process::id(),
            seq
        ));
        if tmp_dest.exists() {
            let _ = std::fs::remove_dir_all(&tmp_dest);
        }
        let image_spec = image_abs
            .to_str()
            .context("resolved image path is not valid UTF-8")?
            .to_owned();
        let report = match checkout(&CheckoutOptions {
            cas: cas_abs.clone(),
            image: image_spec,
            dest: tmp_dest.clone(),
            require_verity: false,
            skip_verity,
            register_nix_db: false,
            force: false,
            print_nix_db: false,
            nix_store_prefix: String::new(),
        }) {
            Ok(report) => report,
            Err(err) => {
                let _ = std::fs::remove_dir_all(&tmp_dest);
                return Err(err);
            }
        };
        if let Err(err) = std::fs::rename(&tmp_dest, &dest) {
            let _ = std::fs::remove_dir_all(&tmp_dest);
            if dest.is_dir() {
                (true, CheckoutReport::default())
            } else {
                return Err(err).with_context(|| format!("renaming {:?} to {:?}", tmp_dest, dest));
            }
        } else {
            (false, report)
        }
    };

    std::fs::create_dir_all(opt_base)
        .with_context(|| format!("creating opt directory {:?}", opt_base))?;
    let opt_fd = open(
        opt_base,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening opt directory {:?}", opt_base))?;
    match statat(&opt_fd, app_name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) if FileType::from_raw_mode(st.st_mode) != FileType::Symlink => {
            bail!(
                "refusing to replace existing non-symlink {:?} with symlink to {:?}",
                link,
                dest
            );
        }
        Ok(_) | Err(Errno::NOENT) => {
            replace_symlinkat(&dest, &opt_fd, Path::new(app_name))
                .with_context(|| format!("updating symlink {:?} -> {:?}", link, dest))?;
        }
        Err(e) => return Err(e).with_context(|| format!("inspecting {:?}", link)),
    }

    Ok(VersionedCheckoutReport {
        dest,
        link,
        digest8,
        previous_target,
        reused,
        checkout: checkout_report,
    })
}

/// Extract `<digest8>` from a `<cas>/checkouts/<app>-<digest8>` path.
pub fn checkout_dir_digest8(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    let (prefix, suffix) = name.rsplit_once('-')?;
    if !prefix.is_empty()
        && suffix.len() == 8
        && suffix.bytes().all(|b| b.is_ascii_hexdigit())
    {
        Some(suffix.to_owned())
    } else {
        None
    }
}

/// Discover symlinks in `opt_base` that point to `<cas>/checkouts/<app>-<digest8>`.
pub fn list_tracked_checkouts(cas: &Path, opt_base: &Path) -> Result<Vec<(String, PathBuf)>> {
    let entries = match std::fs::read_dir(opt_base) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("reading directory {:?}", opt_base)),
    };
    let checkouts_abs = cas
        .canonicalize()
        .unwrap_or_else(|_| cas.to_path_buf())
        .join("checkouts");
    let checkouts_raw = cas.join("checkouts");

    let mut tracked = Vec::new();
    for entry in entries {
        let entry = entry?;
        if !entry.file_type()?.is_symlink() {
            continue;
        }
        let target = std::fs::read_link(entry.path())?;
        let parent = target.parent();
        if parent != Some(checkouts_abs.as_path()) && parent != Some(checkouts_raw.as_path()) {
            continue;
        }
        if checkout_dir_digest8(&target).is_none() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if validate_opt_entry_name(&name).is_err() {
            continue;
        }
        tracked.push((name, target));
    }
    tracked.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(tracked)
}

/// Resolve the default parent directory for 1-arg `cfs checkout <IMAGE>`:
/// `/opt` when running as root or when `/opt` is writable by the current user,
/// otherwise `$HOME/opt`.
pub fn default_opt_base() -> Result<PathBuf> {
    let euid = geteuid().as_raw();
    let opt_writable = euid == 0 || access("/opt", Access::WRITE_OK).is_ok();
    let home = std::env::var_os("HOME").map(PathBuf::from);
    resolve_default_opt_base_inner(euid, opt_writable, home.as_deref())
}

/// True if `err` (or any source in its chain) represents `EXDEV` (cross-device link).
pub fn is_cross_device_err(err: &anyhow::Error) -> bool {
    let xdev_raw = Errno::XDEV.raw_os_error();
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|e| e.raw_os_error() == Some(xdev_raw))
            || cause
                .downcast_ref::<Errno>()
                .is_some_and(|e| *e == Errno::XDEV)
    })
}

#[derive(Clone, Copy)]
struct VerifiedObj {
    dev: u64,
    ino: u64,
    verity_enabled: bool,
}

fn open_and_parse_image(
    cas: &Path,
    image: &str,
) -> Result<(OwnedFd, FileSystem<Sha256HashValue>)> {
    let cas_fd = open(
        cas,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening repository root {:?}", cas))?;

    let objects_fd = openat(
        &cas_fd,
        "objects",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening objects directory {:?}", cas.join("objects")))?;

    let image_path = resolve_image_path(cas, image)?;
    let image_bytes = std::fs::read(&image_path)
        .with_context(|| format!("reading EROFS image {:?}", image_path))?;
    let fs: FileSystem<Sha256HashValue> = erofs_to_filesystem::<Sha256HashValue>(&image_bytes)
        .with_context(|| format!("parsing EROFS image {:?}", image_path))?;

    Ok((objects_fd, fs))
}

/// Materialize a composefs EROFS image into `opts.dest` by hardlinking
/// external files from `<cas>/objects/xx/<62-hex>` and verifying / enabling
/// `fs-verity` on each backing object.
pub fn checkout(opts: &CheckoutOptions) -> Result<CheckoutReport> {
    let (objects_fd, fs) = open_and_parse_image(&opts.cas, &opts.image)?;

    let mut report = CheckoutReport::default();

    let container_store_dir = resolve_store_dir(&fs.root);
    let extract_store_only = opts.register_nix_db
        || opts.print_nix_db
        || (!opts.nix_store_prefix.is_empty()
            && (opts.dest == Path::new(&opts.nix_store_prefix)
                || opts
                    .dest
                    .ends_with(opts.nix_store_prefix.trim_start_matches('/'))));
    let checkout_dir = if extract_store_only {
        container_store_dir.unwrap_or(&fs.root)
    } else {
        &fs.root
    };
    let reg_store_dir = container_store_dir.unwrap_or(&fs.root);

    let mut skip_top_entries = HashSet::new();
    if opts.register_nix_db && !opts.print_nix_db && !opts.force {
        let prefix = opts.nix_store_prefix.trim_end_matches('/');
        let mut present_entries: Vec<(OsString, String)> = Vec::new();
        for (name_os, _) in checkout_dir.entries() {
            let Some(name_str) = name_os.to_str() else {
                continue;
            };
            if let Ok(sp) = StorePath::parse(name_str) {
                if opts.dest.join(name_os).symlink_metadata().is_ok() {
                    present_entries.push((name_os.to_owned(), format!("{prefix}/{}", sp.entry())));
                }
            }
        }
        if !present_entries.is_empty() {
            let candidates: Vec<String> =
                present_entries.iter().map(|(_, full)| full.clone()).collect();
            let valid = query_valid_store_paths(&candidates);
            for (name_os, full) in present_entries {
                if valid.contains(&full) {
                    skip_top_entries.insert(name_os);
                }
            }
            report.skipped_valid_paths = skip_top_entries.len();
        }
    }

    let mut verified_objects: HashMap<Sha256HashValue, VerifiedObj> = HashMap::new();

    if let Err(err) = materialize_directory_root(
        checkout_dir,
        &fs.leaves,
        &objects_fd,
        &opts.dest,
        CheckoutMode::Hardlink,
        opts.require_verity,
        opts.skip_verity,
        &skip_top_entries,
        &mut verified_objects,
        &mut report,
    ) {
        if is_cross_device_err(&err) {
            return Err(err).context(format!(
                "hardlink checkout requires {:?} and {:?} on the same filesystem (use `cfs export` across filesystems)",
                opts.dest, opts.cas
            ));
        }
        return Err(err);
    }

    if opts.register_nix_db || opts.print_nix_db {
        let registration = build_nix_registration(
            reg_store_dir,
            &fs.leaves,
            &objects_fd,
            &opts.nix_store_prefix,
            &skip_top_entries,
        )?;
        report.nix_registered_paths = registration.count;
        report.registration = registration.text;

        if opts.register_nix_db && report.nix_registered_paths > 0 {
            load_nix_db(&report.registration)?;
        }
    }

    if extract_store_only {
        let opt_dir = derive_store_opt_dir(&opts.dest);
        let gcroots_dir = derive_store_gcroots_dir(&opts.dest);
        if opt_dir.is_some() || gcroots_dir.is_some() {
            let links = collect_opt_store_links(
                &fs.root,
                &fs.leaves,
                container_store_dir,
                &opts.nix_store_prefix,
            );
            if !links.is_empty() {
                if let Some(opt_dir) = opt_dir {
                    report.opt_links = materialize_symlink_map(&links, &opt_dir, "opt")?;
                }
                if let Some(gcroots_dir) = gcroots_dir {
                    report.gc_roots = materialize_symlink_map(&links, &gcroots_dir, "gcroots")?;
                }
            }
        }
    }

    Ok(report)
}

/// Export a composefs EROFS image into `opts.dest` as independent writable
/// files (`FICLONE` CoW reflink with streaming copy fallback), verifying
/// backing CAS objects without mutating `<cas>`.
pub fn export(opts: &ExportOptions) -> Result<ExportReport> {
    let (objects_fd, fs) = open_and_parse_image(&opts.cas, &opts.image)?;
    let mut report = CheckoutReport::default();

    let skip_top_entries = HashSet::new();
    let mut verified_objects: HashMap<Sha256HashValue, VerifiedObj> = HashMap::new();

    materialize_directory_root(
        &fs.root,
        &fs.leaves,
        &objects_fd,
        &opts.dest,
        CheckoutMode::CopyRw,
        opts.require_verity,
        opts.skip_verity,
        &skip_top_entries,
        &mut verified_objects,
        &mut report,
    )?;

    Ok(report)
}

fn resolve_store_dir(
    root: &Directory<RegularFile<Sha256HashValue>>,
) -> Option<&Directory<RegularFile<Sha256HashValue>>> {
    let nix = match root.entries().find(|(n, _)| *n == OsStr::new("nix")) {
        Some((_, Inode::Directory(d))) => d,
        _ => return None,
    };
    match nix.entries().find(|(n, _)| *n == OsStr::new("store")) {
        Some((_, Inode::Directory(d))) => Some(d),
        _ => None,
    }
}

fn derive_store_opt_dir(dest: &Path) -> Option<PathBuf> {
    if dest.file_name() != Some(OsStr::new("store")) {
        return None;
    }
    let nix_dir = dest.parent()?;
    if nix_dir.file_name() != Some(OsStr::new("nix")) {
        return None;
    }
    Some(nix_dir.parent()?.join("opt"))
}

fn derive_store_gcroots_dir(dest: &Path) -> Option<PathBuf> {
    if dest.file_name() != Some(OsStr::new("store")) {
        return None;
    }
    let nix_dir = dest.parent()?;
    if nix_dir.file_name() != Some(OsStr::new("nix")) {
        return None;
    }
    Some(nix_dir.join("var/nix/gcroots"))
}

fn collect_opt_store_links(
    root: &Directory<RegularFile<Sha256HashValue>>,
    leaves: &[Leaf<RegularFile<Sha256HashValue>>],
    container_store_dir: Option<&Directory<RegularFile<Sha256HashValue>>>,
    nix_store_prefix: &str,
) -> Vec<(String, PathBuf)> {
    let Some(store_dir) = container_store_dir else {
        return Vec::new();
    };
    let prefix = nix_store_prefix.trim_end_matches('/');
    if prefix.is_empty() {
        return Vec::new();
    }
    let Some((_, Inode::Directory(opt_dir))) = root.entries().find(|(n, _)| *n == OsStr::new("opt"))
    else {
        return Vec::new();
    };

    let mut links = Vec::new();
    for (name_os, inode) in opt_dir.sorted_entries() {
        let Some(name) = name_os.to_str() else {
            continue;
        };
        if validate_opt_entry_name(name).is_err() {
            continue;
        }
        let Inode::Leaf(leaf_id, _) = inode else {
            continue;
        };
        let Some(leaf) = leaves.get(leaf_id.0) else {
            continue;
        };
        let LeafContent::Symlink(raw_target) = &leaf.content else {
            continue;
        };
        let Some(target_str) = raw_target.to_str() else {
            continue;
        };
        let Some(entry) = target_str.strip_prefix("/nix/store/") else {
            continue;
        };
        if StorePath::parse(entry).is_err() {
            continue;
        }
        if !store_dir.entries().any(|(n, _)| n == OsStr::new(entry)) {
            continue;
        }
        links.push((name.to_owned(), PathBuf::from(format!("{prefix}/{entry}"))));
    }
    links
}

fn materialize_symlink_map(
    links: &[(String, PathBuf)],
    dir: &Path,
    label: &str,
) -> Result<Vec<PathBuf>> {
    if links.is_empty() {
        return Ok(Vec::new());
    }
    std::fs::create_dir_all(dir)
        .with_context(|| format!("creating {label} link directory {:?}", dir))?;
    let dir_fd = open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening {label} link directory {:?}", dir))?;

    let mut created = Vec::with_capacity(links.len());
    for (name, target) in links {
        let link_path = dir.join(name);
        match statat(&dir_fd, name.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) if FileType::from_raw_mode(st.st_mode) != FileType::Symlink => {
                bail!(
                    "refusing to replace existing non-symlink {:?} with symlink to {:?}",
                    link_path,
                    target
                );
            }
            Ok(_) | Err(Errno::NOENT) => {
                replace_symlinkat(target, &dir_fd, Path::new(name)).with_context(|| {
                    format!("updating {label} symlink {:?} -> {:?}", link_path, target)
                })?;
                created.push(link_path);
            }
            Err(e) => {
                return Err(e).with_context(|| format!("inspecting {label} entry {:?}", link_path));
            }
        }
    }
    Ok(created)
}

pub fn resolve_image_path(cas: &Path, image: &str) -> Result<PathBuf> {
    ensure!(!image.is_empty(), "image specifier cannot be empty");

    let has_parent_dir = Path::new(image)
        .components()
        .any(|c| matches!(c, Component::ParentDir));

    if !has_parent_dir && !image.starts_with('/') {
        let mut ref_candidates = vec![image.to_owned()];
        if !image.ends_with(".cfs") && !image.ends_with(".erofs") {
            ref_candidates.push(format!("{image}.cfs"));
        }
        for candidate in ref_candidates {
            let ref_candidate = cas.join("images/refs").join(&candidate);
            if ref_candidate.exists() {
                return Ok(ref_candidate);
            }
        }

        let digest_candidate = cas.join("images").join(image);
        if digest_candidate.exists() {
            return Ok(digest_candidate);
        }
    }

    let direct = PathBuf::from(image);
    if direct.exists() {
        return Ok(direct);
    }

    bail!(
        "image {:?} not found in {:?}/images/refs, {:?}/images, or filesystem path",
        image,
        cas,
        cas
    );
}

#[allow(clippy::too_many_arguments)]
fn materialize_directory_root(
    dir: &Directory<RegularFile<Sha256HashValue>>,
    leaves: &[Leaf<RegularFile<Sha256HashValue>>],
    objects_fd: &OwnedFd,
    dest: &Path,
    mode: CheckoutMode,
    require_verity: bool,
    skip_verity: bool,
    skip_top_entries: &HashSet<OsString>,
    verified_objects: &mut HashMap<Sha256HashValue, VerifiedObj>,
    report: &mut CheckoutReport,
) -> Result<()> {
    // Preserve permissions on pre-existing destination roots such as `/nix/store` (`1775`).
    let existed = dest.exists();
    std::fs::create_dir_all(dest)
        .with_context(|| format!("creating destination directory {:?}", dest))?;
    let dest_fd = open(
        dest,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening destination directory {:?}", dest))?;
    report.directories += 1;
    let skip_opt = (!skip_top_entries.is_empty()).then_some(skip_top_entries);
    materialize_dir_contents(
        dir,
        leaves,
        objects_fd,
        &dest_fd,
        mode,
        require_verity,
        skip_verity,
        skip_opt,
        verified_objects,
        report,
    )?;
    if !existed {
        apply_dir_mode(&dest_fd, dir.stat.st_mode)?;
    }
    Ok(())
}

fn validate_checkout_entry_name(name: &OsStr) -> Result<()> {
    let bytes = name.as_bytes();
    anyhow::ensure!(
        !bytes.is_empty(),
        "refusing checkout of empty directory entry name"
    );
    anyhow::ensure!(
        bytes.len() <= 255,
        "refusing checkout of overlong directory entry name ({} bytes)",
        bytes.len()
    );
    anyhow::ensure!(
        bytes != b"." && bytes != b"..",
        "refusing checkout of special directory entry {:?}",
        name
    );
    anyhow::ensure!(
        !bytes.contains(&b'/') && !bytes.contains(&0),
        "refusing checkout of unsafe directory entry name {:?}",
        name
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn materialize_dir_contents(
    dir: &Directory<RegularFile<Sha256HashValue>>,
    leaves: &[Leaf<RegularFile<Sha256HashValue>>],
    objects_fd: &OwnedFd,
    dir_fd: &OwnedFd,
    mode: CheckoutMode,
    require_verity: bool,
    skip_verity: bool,
    skip_names: Option<&HashSet<OsString>>,
    verified_objects: &mut HashMap<Sha256HashValue, VerifiedObj>,
    report: &mut CheckoutReport,
) -> Result<()> {
    for (name, inode) in dir.sorted_entries() {
        validate_checkout_entry_name(name)?;
        if skip_names.is_some_and(|skip| skip.contains(name)) {
            continue;
        }
        match inode {
            Inode::Directory(sub) => {
                let initial_mode = Mode::from_raw_mode((sub.stat.st_mode & 0o7777) | 0o700);
                match mkdirat(dir_fd, name, initial_mode) {
                    Ok(()) => {}
                    Err(Errno::EXIST) => {}
                    Err(e) => {
                        return Err(e)
                            .with_context(|| format!("creating directory {:?}", name));
                    }
                }
                let sub_fd = openat(
                    dir_fd,
                    name,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .with_context(|| format!("opening subdirectory {:?}", name))?;
                // Ensure owner write/exec bits while populating existing directories
                // (ignore EPERM/EROFS if owned by someone else and already traversable).
                let _ = fchmod(&sub_fd, initial_mode);
                report.directories += 1;
                materialize_dir_contents(
                    sub,
                    leaves,
                    objects_fd,
                    &sub_fd,
                    mode,
                    require_verity,
                    skip_verity,
                    None,
                    verified_objects,
                    report,
                )?;
                apply_dir_mode(&sub_fd, sub.stat.st_mode)?;
            }
            Inode::Leaf(leaf_id, _) => {
                let leaf = leaves
                    .get(leaf_id.0)
                    .with_context(|| format!("missing leaf {}", leaf_id.0))?;
                materialize_leaf(
                    leaf,
                    objects_fd,
                    dir_fd,
                    name,
                    mode,
                    require_verity,
                    skip_verity,
                    verified_objects,
                    report,
                )?;
            }
        }
    }
    Ok(())
}

fn apply_dir_mode(dir_fd: &OwnedFd, st_mode: u32) -> Result<()> {
    // Preserve group/other read/exec bits while keeping owner u+rwx so
    // non-root checkouts/overwrites/cleanups never fail with EACCES.
    let target_mode = ((st_mode & 0o7777) | 0o700) & 0o7777;
    if let Err(e) = fchmod(dir_fd, Mode::from_raw_mode(target_mode)) {
        if !matches!(e, Errno::PERM | Errno::ACCESS | Errno::ROFS) {
            return Err(e).context("setting checked-out directory mode");
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn materialize_leaf(
    leaf: &Leaf<RegularFile<Sha256HashValue>>,
    objects_fd: &OwnedFd,
    dir_fd: &OwnedFd,
    name: &OsStr,
    mode: CheckoutMode,
    require_verity: bool,
    skip_verity: bool,
    verified_objects: &mut HashMap<Sha256HashValue, VerifiedObj>,
    report: &mut CheckoutReport,
) -> Result<()> {
    match &leaf.content {
        LeafContent::Symlink(target) => {
            replace_symlinkat(Path::new(&**target), dir_fd, Path::new(name))
                .with_context(|| format!("creating symlink {:?}", name))?;
            report.symlinks += 1;
        }
        LeafContent::Regular(RegularFile::Inline(data)) => {
            materialize_inline_file(dir_fd, name, leaf.stat.st_mode, data, mode)?;
            report.inlined_files += 1;
        }
        LeafContent::Regular(
            RegularFile::External(id, expected_size)
            | RegularFile::ExternalNoVerity(id, expected_size),
        ) => match mode {
            CheckoutMode::Hardlink => {
                materialize_external_file(
                    objects_fd,
                    dir_fd,
                    name,
                    leaf.stat.st_mode,
                    id,
                    *expected_size,
                    require_verity,
                    skip_verity,
                    verified_objects,
                    report,
                )?;
                report.hardlinked_files += 1;
            }
            CheckoutMode::CopyRw => {
                let reflinked = export_external_file(
                    objects_fd,
                    dir_fd,
                    name,
                    leaf.stat.st_mode,
                    id,
                    *expected_size,
                    require_verity,
                    skip_verity,
                    verified_objects,
                    report,
                )?;
                report.copied_files += 1;
                if reflinked {
                    report.reflinked_files += 1;
                }
            }
        },
        LeafContent::Regular(RegularFile::Sparse(_)) => {
            bail!("unsupported sparse regular file entry in image: {:?}", name);
        }
        LeafContent::Fifo => bail!("unsupported FIFO entry in image: {:?}", name),
        LeafContent::Socket => bail!("unsupported socket entry in image: {:?}", name),
        LeafContent::CharacterDevice(_) => {
            bail!("unsupported character device entry in image: {:?}", name)
        }
        LeafContent::BlockDevice(_) => {
            bail!("unsupported block device entry in image: {:?}", name)
        }
    }
    Ok(())
}

fn materialize_inline_file(
    dir_fd: &OwnedFd,
    name: &OsStr,
    st_mode: u32,
    data: &[u8],
    mode: CheckoutMode,
) -> Result<()> {
    let target_mode = match mode {
        CheckoutMode::Hardlink => (st_mode & 0o7777) & !0o222,
        CheckoutMode::CopyRw => (st_mode & 0o0777) | 0o600,
    };
    let seq = EXPORT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".nix-cfs-inline.{}.{}", std::process::id(), seq);
    let _ = unlinkat(dir_fd, &tmp_name, AtFlags::empty());

    let fd = openat(
        dir_fd,
        &tmp_name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .with_context(|| format!("creating temp file for inline entry {:?}", name))?;

    let write_res = {
        let mut file = File::from(fd);
        let res = file.write_all(data);
        if res.is_ok() {
            fchmod(&file, Mode::from_raw_mode(target_mode))
                .context("setting mode on inline file")?;
        }
        res
    };
    if let Err(e) = write_res {
        let _ = unlinkat(dir_fd, &tmp_name, AtFlags::empty());
        return Err(e).with_context(|| format!("writing inline file {:?}", name));
    }

    if let Err(e) = renameat(dir_fd, &tmp_name, dir_fd, name) {
        let _ = unlinkat(dir_fd, &tmp_name, AtFlags::empty());
        return Err(e).with_context(|| format!("renaming inline file {:?}", name));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn export_external_file(
    objects_fd: &OwnedFd,
    dir_fd: &OwnedFd,
    name: &OsStr,
    st_mode: u32,
    id: &Sha256HashValue,
    expected_size: u64,
    require_verity: bool,
    skip_verity: bool,
    verified_objects: &mut HashMap<Sha256HashValue, VerifiedObj>,
    report: &mut CheckoutReport,
) -> Result<bool> {
    let obj_rel = id.to_object_pathname();
    let obj_fd = openat(
        objects_fd,
        &obj_rel,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening CAS object {}", obj_rel))?;

    let st = fstat(&obj_fd).with_context(|| format!("stat CAS object {}", obj_rel))?;
    ensure!(
        FileType::from_raw_mode(st.st_mode) == FileType::RegularFile,
        "CAS object {} is not a regular file",
        obj_rel
    );
    let actual_size = u64::try_from(st.st_size).context("negative object file size")?;
    ensure!(
        actual_size == expected_size,
        "CAS object {} size mismatch: expected {}, found {}",
        obj_rel,
        expected_size,
        actual_size
    );

    if let Some(&cached) = verified_objects.get(id) {
        if cached.verity_enabled {
            report.verity_enabled += 1;
        }
    } else {
        let verity_enabled =
            verify_cas_object_readonly(&obj_fd, &obj_rel, id, require_verity, skip_verity)?;
        if verity_enabled {
            report.verity_enabled += 1;
        }
        verified_objects.insert(
            id.clone(),
            VerifiedObj {
                dev: st.st_dev as u64,
                ino: st.st_ino as u64,
                verity_enabled,
            },
        );
    }

    let target_mode = (st_mode & 0o0777) | 0o600;
    let seq = EXPORT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".nix-cfs-export.{}.{}", std::process::id(), seq);
    let _ = unlinkat(dir_fd, &tmp_name, AtFlags::empty());

    let tmp_fd = openat(
        dir_fd,
        &tmp_name,
        OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .with_context(|| format!("creating temp file for exported entry {:?}", name))?;

    let copy_res = (|| -> Result<bool> {
        let reflinked = clone_or_copy_export(&obj_fd, &tmp_fd, &obj_rel, expected_size, name)?;
        fchmod(&tmp_fd, Mode::from_raw_mode(target_mode))
            .with_context(|| format!("setting mode on exported file {:?}", name))?;
        Ok(reflinked)
    })();
    drop(tmp_fd);

    let reflinked = match copy_res {
        Ok(r) => r,
        Err(e) => {
            let _ = unlinkat(dir_fd, &tmp_name, AtFlags::empty());
            return Err(e);
        }
    };

    if let Err(e) = renameat(dir_fd, &tmp_name, dir_fd, name) {
        let _ = unlinkat(dir_fd, &tmp_name, AtFlags::empty());
        return Err(e).with_context(|| format!("renaming exported file {:?}", name));
    }

    Ok(reflinked)
}

fn clone_or_copy_export(
    obj_fd: &OwnedFd,
    tmp_fd: &OwnedFd,
    obj_rel: &str,
    expected_size: u64,
    name: &OsStr,
) -> Result<bool> {
    if ioctl_ficlone(tmp_fd, obj_fd).is_ok() {
        let st = fstat(tmp_fd)
            .with_context(|| format!("statting reflinked exported file {:?}", name))?;
        let actual_size = u64::try_from(st.st_size).context("negative exported file size")?;
        ensure!(
            actual_size == expected_size,
            "reflinked exported file {:?} size mismatch: expected {}, got {}",
            name,
            expected_size,
            actual_size
        );
        return Ok(true);
    }

    let mut src_file = File::from(
        obj_fd
            .try_clone()
            .with_context(|| format!("cloning CAS object fd {}", obj_rel))?,
    );
    // Rewind because userspace verity verification reads a cloned fd to EOF.
    src_file
        .seek(SeekFrom::Start(0))
        .with_context(|| format!("rewinding CAS object fd {}", obj_rel))?;
    let mut src = BufReader::with_capacity(IO_BUF_SIZE, src_file);
    let mut dst = File::from(
        tmp_fd
            .try_clone()
            .with_context(|| format!("cloning export temp fd for {:?}", name))?,
    );
    let copied = std::io::copy(&mut src, &mut dst)
        .with_context(|| format!("copying CAS object {} -> {:?}", obj_rel, name))?;
    ensure!(
        copied == expected_size,
        "exported file {:?} size mismatch: expected {}, copied {}",
        name,
        expected_size,
        copied
    );
    Ok(false)
}

fn verify_cas_object_readonly(
    obj_fd: &OwnedFd,
    obj_rel: &str,
    expected_id: &Sha256HashValue,
    require_verity: bool,
    skip_verity: bool,
) -> Result<bool> {
    if skip_verity && !require_verity {
        return Ok(false);
    }
    match measure_verity::<Sha256HashValue>(obj_fd) {
        Ok(measured) => {
            ensure!(
                measured == *expected_id,
                "kernel fs-verity mismatch for {}: expected {}, got {}",
                obj_rel,
                expected_id.to_hex(),
                measured.to_hex()
            );
            Ok(true)
        }
        Err(MeasureVerityError::VerityMissing) => {
            if require_verity {
                bail!(
                    "kernel fs-verity is not enabled on CAS object {} (--require-verity set)",
                    obj_rel
                );
            }
            verify_userspace_verity(obj_fd, obj_rel, expected_id)?;
            Ok(false)
        }
        Err(ref e) if is_verity_unsupported_measure(e) => {
            if require_verity {
                bail!(
                    "filesystem does not support fs-verity for {} (--require-verity set)",
                    obj_rel
                );
            }
            verify_userspace_verity(obj_fd, obj_rel, expected_id)?;
            Ok(false)
        }
        Err(e) => Err(anyhow::anyhow!(e))
            .with_context(|| format!("measuring fs-verity on {}", obj_rel)),
    }
}

#[allow(clippy::too_many_arguments)]
fn materialize_external_file(
    objects_fd: &OwnedFd,
    dir_fd: &OwnedFd,
    name: &OsStr,
    st_mode: u32,
    id: &Sha256HashValue,
    expected_size: u64,
    require_verity: bool,
    skip_verity: bool,
    verified_objects: &mut HashMap<Sha256HashValue, VerifiedObj>,
    report: &mut CheckoutReport,
) -> Result<()> {
    let obj_rel = id.to_object_pathname();
    let obj_info = if let Some(&cached) = verified_objects.get(id) {
        if cached.verity_enabled {
            report.verity_enabled += 1;
        }
        cached
    } else {
        let obj_fd = openat(
            objects_fd,
            &obj_rel,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| format!("opening CAS object {}", obj_rel))?;

        let st = fstat(&obj_fd).with_context(|| format!("stat CAS object {}", obj_rel))?;
        ensure!(
            FileType::from_raw_mode(st.st_mode) == FileType::RegularFile,
            "CAS object {} is not a regular file",
            obj_rel
        );
        let actual_size = u64::try_from(st.st_size).context("negative object file size")?;
        ensure!(
            actual_size == expected_size,
            "CAS object {} size mismatch: expected {}, found {}",
            obj_rel,
            expected_size,
            actual_size
        );

        // Strip write bits (e.g., 0644 -> 0444, 0755 -> 0555) before enabling verity.
        let target_mode = (st_mode & 0o7777) & !0o222;
        if (st.st_mode & 0o7777) != target_mode {
            if let Err(e) = fchmod(&obj_fd, Mode::from_raw_mode(target_mode)) {
                // Allow read-only CAS or immutable existing objects if not writable and exec bit matches.
                let compatible = matches!(e, Errno::PERM | Errno::ACCESS | Errno::ROFS)
                    && (st.st_mode & 0o222) == 0
                    && (st.st_mode & 0o111) == (target_mode & 0o111);
                if !compatible {
                    return Err(e).with_context(|| format!("chmod CAS object {}", obj_rel));
                }
            }
        }

        let verity_enabled =
            ensure_object_verity(&obj_fd, target_mode, &obj_rel, id, require_verity, skip_verity)?;
        if verity_enabled {
            report.verity_enabled += 1;
        }
        let info = VerifiedObj {
            dev: st.st_dev as u64,
            ino: st.st_ino as u64,
            verity_enabled,
        };
        verified_objects.insert(id.clone(), info);
        info
    };

    if let Ok(dest_st) = statat(dir_fd, name, AtFlags::SYMLINK_NOFOLLOW) {
        if dest_st.st_dev as u64 == obj_info.dev && dest_st.st_ino as u64 == obj_info.ino {
            return Ok(());
        }
    }

    match unlinkat(dir_fd, name, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => {}
        Err(e) => {
            return Err(e).with_context(|| format!("unlinking existing target {:?}", name));
        }
    }

    linkat(objects_fd, &obj_rel, dir_fd, name, AtFlags::empty()).with_context(|| {
        format!(
            "hardlinking CAS object {} -> {:?}",
            obj_rel, name
        )
    })?;

    Ok(())
}

fn ensure_object_verity(
    obj_fd: &OwnedFd,
    target_mode: u32,
    obj_rel: &str,
    expected_id: &Sha256HashValue,
    require_verity: bool,
    skip_verity: bool,
) -> Result<bool> {
    if skip_verity && !require_verity {
        return Ok(false);
    }
    match measure_verity::<Sha256HashValue>(obj_fd) {
        Ok(measured) => {
            ensure!(
                measured == *expected_id,
                "kernel fs-verity mismatch for {}: expected {}, got {}",
                obj_rel,
                expected_id.to_hex(),
                measured.to_hex()
            );
            Ok(true)
        }
        Err(MeasureVerityError::VerityMissing) => {
            let enable_res =
                enable_verity_with_temp_write::<Sha256HashValue>(obj_fd, Some(target_mode));
            match enable_res {
                Ok(()) | Err(EnableVerityError::AlreadyEnabled) => {
                    let measured = measure_verity::<Sha256HashValue>(obj_fd)
                        .with_context(|| format!("measuring verity after enable on {}", obj_rel))?;
                    ensure!(
                        measured == *expected_id,
                        "kernel fs-verity mismatch after enable on {}: expected {}, got {}",
                        obj_rel,
                        expected_id.to_hex(),
                        measured.to_hex()
                    );
                    Ok(true)
                }
                Err(EnableVerityError::FilesystemNotSupported) => {
                    if require_verity {
                        bail!(
                            "filesystem does not support fs-verity for {} (--require-verity set)",
                            obj_rel
                        );
                    }
                    verify_userspace_verity(obj_fd, obj_rel, expected_id)?;
                    Ok(false)
                }
                Err(e) => {
                    if require_verity {
                        return Err(anyhow::anyhow!(e))
                            .with_context(|| format!("enabling fs-verity on {}", obj_rel));
                    }
                    verify_userspace_verity(obj_fd, obj_rel, expected_id)?;
                    Ok(false)
                }
            }
        }
        Err(MeasureVerityError::FilesystemNotSupported) => {
            if require_verity {
                bail!(
                    "filesystem does not support fs-verity for {} (--require-verity set)",
                    obj_rel
                );
            }
            verify_userspace_verity(obj_fd, obj_rel, expected_id)?;
            Ok(false)
        }
        Err(e) => Err(anyhow::anyhow!(e))
            .with_context(|| format!("measuring fs-verity on {}", obj_rel)),
    }
}

fn verify_userspace_verity(
    obj_fd: &OwnedFd,
    obj_rel: &str,
    expected_id: &Sha256HashValue,
) -> Result<()> {
    let cloned = obj_fd
        .try_clone()
        .context("cloning CAS object fd for verity verification")?;
    let mut file = File::from(cloned);
    let actual = measure_verity_with_fallback::<Sha256HashValue>(&mut file)
        .with_context(|| format!("computing userspace fs-verity digest for {}", obj_rel))?;
    ensure!(
        actual == *expected_id,
        "fs-verity digest mismatch for {}: expected {}, got {}",
        obj_rel,
        expected_id.to_hex(),
        actual.to_hex()
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Nix store DB registration (`nix-store --load-db`)
// ---------------------------------------------------------------------------

struct RegistrationBatch {
    count: usize,
    text: String,
}

#[derive(Clone)]
struct StoreRecord {
    path: String,
    nar_hash_hex: String,
    nar_size: u64,
    references: BTreeSet<String>,
}

fn build_nix_registration(
    store_root: &Directory<RegularFile<Sha256HashValue>>,
    leaves: &[Leaf<RegularFile<Sha256HashValue>>],
    objects_fd: &OwnedFd,
    nix_store_prefix: &str,
    skip_top_entries: &HashSet<OsString>,
) -> Result<RegistrationBatch> {
    let prefix = nix_store_prefix.trim_end_matches('/');
    ensure!(!prefix.is_empty(), "nix store prefix cannot be empty");

    // Map every Nix32 hash present at top-level of `store_root` to its full store path
    // so reference scanning still records dependencies that were already valid and skipped.
    let mut known_hashes: HashMap<[u8; NIX32_HASH_LEN], String> = HashMap::new();
    let mut register_entries: BTreeMap<String, &Inode<RegularFile<Sha256HashValue>>> =
        BTreeMap::new();

    for (name_os, inode) in store_root.entries() {
        let Some(name_str) = name_os.to_str() else {
            continue;
        };
        if let Ok(sp) = StorePath::parse(name_str) {
            let full_path = format!("{}/{}", prefix, sp.entry());
            let mut key = [0u8; NIX32_HASH_LEN];
            key.copy_from_slice(sp.hash.as_bytes());
            known_hashes.insert(key, full_path.clone());
            if !skip_top_entries.contains(name_os) {
                register_entries.insert(full_path, inode);
            }
        }
    }

    let selected: Vec<(String, &Inode<RegularFile<Sha256HashValue>>)> =
        register_entries.into_iter().collect();

    if selected.is_empty() {
        return Ok(RegistrationBatch {
            count: 0,
            text: String::new(),
        });
    }

    let ref_prefix = format!("{prefix}/");
    let mut records = Vec::with_capacity(selected.len());
    for (full_path, inode) in selected {
        let mut nar = NarHasher::new(ref_prefix.as_bytes(), &known_hashes);
        nar.write_archive(inode, leaves, objects_fd)
            .with_context(|| format!("computing NAR hash for {}", full_path))?;
        let (nar_hash_hex, nar_size, references) = nar.finish();
        records.push(StoreRecord {
            path: full_path,
            nar_hash_hex,
            nar_size,
            references,
        });
    }

    let sorted = topo_sort_records(records)?;
    let count = sorted.len();
    let mut text = String::new();
    for rec in sorted {
        text.push_str(&rec.path);
        text.push('\n');
        text.push_str(&rec.nar_hash_hex);
        text.push('\n');
        text.push_str(&rec.nar_size.to_string());
        text.push('\n');
        // Empty deriver line.
        text.push('\n');
        text.push_str(&rec.references.len().to_string());
        text.push('\n');
        for r in &rec.references {
            text.push_str(r);
            text.push('\n');
        }
    }

    Ok(RegistrationBatch { count, text })
}

fn topo_sort_records(records: Vec<StoreRecord>) -> Result<Vec<StoreRecord>> {
    let n = records.len();
    let mut path_to_idx: HashMap<String, usize> = HashMap::with_capacity(n);
    for (i, rec) in records.iter().enumerate() {
        path_to_idx.insert(rec.path.clone(), i);
    }

    // Edge: dep_idx -> user_idx when `records[user_idx]` references `records[dep_idx]`.
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut indegree: Vec<usize> = vec![0; n];

    for (user_idx, rec) in records.iter().enumerate() {
        for r in &rec.references {
            if let Some(&dep_idx) = path_to_idx.get(r) {
                if dep_idx != user_idx {
                    dependents[dep_idx].push(user_idx);
                    indegree[user_idx] += 1;
                }
            }
        }
    }

    let mut ready = VecDeque::new();
    for (idx, &deg) in indegree.iter().enumerate() {
        if deg == 0 {
            ready.push_back(idx);
        }
    }

    let mut order = Vec::with_capacity(n);
    let mut seen = HashSet::with_capacity(n);
    while let Some(idx) = ready.pop_front() {
        order.push(idx);
        seen.insert(idx);
        for &user_idx in &dependents[idx] {
            indegree[user_idx] -= 1;
            if indegree[user_idx] == 0 {
                ready.push_back(user_idx);
            }
        }
    }

    // If there is a mutual reference cycle between two store paths, append
    // any remaining paths deterministically.
    if order.len() < n {
        for idx in 0..n {
            if !seen.contains(&idx) {
                order.push(idx);
            }
        }
    }

    let mut opt_records: Vec<Option<StoreRecord>> = records.into_iter().map(Some).collect();
    Ok(order
        .into_iter()
        .map(|idx| opt_records[idx].take().expect("unique index"))
        .collect())
}

fn nix_config_sets_store() -> bool {
    let Ok(cfg) = std::env::var("NIX_CONFIG") else {
        return false;
    };
    cfg.lines().any(|line| {
        let stripped = line.split('#').next().unwrap_or("").trim();
        stripped
            .split_once('=')
            .is_some_and(|(key, _)| key.trim() == "store")
    })
}

fn nix_store_base_args() -> Vec<String> {
    if nix_config_sets_store() {
        return Vec::new();
    }
    let env_remote = std::env::var("NIX_REMOTE").ok();
    // Modern Nix (`nix-store --load-db` / `--check-validity`) rejects daemon/auto stores
    // when `/nix/var/nix/daemon-socket/socket` exists even with `NIX_REMOTE=local`.
    let store = env_remote
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "daemon" && *s != "auto")
        .unwrap_or("local");
    vec!["--store".to_owned(), store.to_owned()]
}

fn spawn_nix_store(args: &[String], piped: bool) -> std::io::Result<std::process::Child> {
    let spawn_with = |bin: &str| {
        let mut cmd = Command::new(bin);
        cmd.args(args);
        if piped {
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
        }
        cmd.spawn()
    };
    match spawn_with("nix-store") {
        Ok(child) => Ok(child),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            spawn_with("/nix/var/nix/profiles/default/bin/nix-store")
        }
        Err(e) => Err(e),
    }
}

fn check_validity_recursive(
    base_args: &[String],
    slice: &[String],
    valid: &mut HashSet<String>,
) {
    if slice.is_empty() {
        return;
    }
    let mut args = Vec::with_capacity(base_args.len() + 1 + slice.len());
    args.extend(base_args.iter().cloned());
    args.push("--check-validity".to_owned());
    args.extend(slice.iter().cloned());
    let Ok(mut child) = spawn_nix_store(&args, false) else {
        return;
    };
    let Ok(status) = child.wait() else {
        return;
    };
    if status.success() {
        valid.extend(slice.iter().cloned());
    } else if slice.len() > 1 {
        let mid = slice.len() / 2;
        check_validity_recursive(base_args, &slice[..mid], valid);
        check_validity_recursive(base_args, &slice[mid..], valid);
    }
}

fn query_valid_store_paths(candidates: &[String]) -> HashSet<String> {
    let base_args = nix_store_base_args();
    let mut valid = HashSet::new();
    for chunk in candidates.chunks(512) {
        check_validity_recursive(&base_args, chunk, &mut valid);
    }
    valid
}

fn load_nix_db(registration: &str) -> Result<()> {
    let mut args = nix_store_base_args();
    args.push("--load-db".to_owned());

    let mut child = spawn_nix_store(&args, true).context(
        "spawning `nix-store --load-db` (`nix-store` not found in PATH or /nix/var/nix/profiles/default/bin)",
    )?;

    let write_res = {
        let mut stdin = child
            .stdin
            .take()
            .context("opening stdin of `nix-store --load-db`")?;
        stdin.write_all(registration.as_bytes())
    };

    let output = child
        .wait_with_output()
        .context("waiting for `nix-store --load-db`")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "`nix-store {}` exited with {}: {}",
            args.join(" "),
            output.status,
            stderr.trim()
        );
    }
    write_res.context("writing registration records to `nix-store --load-db`")?;
    Ok(())
}

struct NarHasher<'a> {
    hasher: Sha256,
    nar_size: u64,
    ref_prefix: &'a [u8],
    known_hashes: &'a HashMap<[u8; NIX32_HASH_LEN], String>,
    references: BTreeSet<String>,
    tail: Vec<u8>,
}

impl<'a> NarHasher<'a> {
    fn new(
        ref_prefix: &'a [u8],
        known_hashes: &'a HashMap<[u8; NIX32_HASH_LEN], String>,
    ) -> Self {
        Self {
            hasher: Sha256::new(),
            nar_size: 0,
            ref_prefix,
            known_hashes,
            references: BTreeSet::new(),
            tail: Vec::new(),
        }
    }

    fn feed_raw(&mut self, bytes: &[u8]) {
        self.hasher.update(bytes);
        self.nar_size += bytes.len() as u64;
    }

    fn scan_payload_for_refs(&mut self, data: &[u8]) {
        if data.is_empty() || self.known_hashes.is_empty() {
            return;
        }
        let pat = self.ref_prefix;
        let plen = pat.len();
        let needle_len = plen + NIX32_HASH_LEN;

        let mut buf = Vec::with_capacity(self.tail.len() + data.len());
        buf.extend_from_slice(&self.tail);
        buf.extend_from_slice(data);

        if buf.len() >= needle_len {
            let limit = buf.len() - needle_len;
            let mut i = 0;
            while i <= limit {
                if &buf[i..i + plen] == pat {
                    let candidate = &buf[i + plen..i + needle_len];
                    if candidate.iter().all(|b| is_nix32_byte(*b)) {
                        let mut key = [0u8; NIX32_HASH_LEN];
                        key.copy_from_slice(candidate);
                        if let Some(full_path) = self.known_hashes.get(&key) {
                            self.references.insert(full_path.clone());
                        }
                    }
                    i += plen;
                } else {
                    i += 1;
                }
            }
        }

        let keep = (needle_len - 1).min(buf.len());
        self.tail.clear();
        self.tail.extend_from_slice(&buf[buf.len() - keep..]);
    }

    fn write_padding(&mut self, len: u64) {
        let rem = (len % 8) as usize;
        if rem != 0 {
            const ZEROS: [u8; 8] = [0u8; 8];
            self.feed_raw(&ZEROS[..8 - rem]);
        }
    }

    fn write_str(&mut self, bytes: &[u8]) {
        let len = bytes.len() as u64;
        self.feed_raw(&len.to_le_bytes());
        self.feed_raw(bytes);
        self.write_padding(len);
    }

    fn write_archive(
        &mut self,
        root: &Inode<RegularFile<Sha256HashValue>>,
        leaves: &[Leaf<RegularFile<Sha256HashValue>>],
        objects_fd: &OwnedFd,
    ) -> Result<()> {
        self.write_str(b"nix-archive-1");
        self.write_node(root, leaves, objects_fd)
    }

    fn write_node(
        &mut self,
        inode: &Inode<RegularFile<Sha256HashValue>>,
        leaves: &[Leaf<RegularFile<Sha256HashValue>>],
        objects_fd: &OwnedFd,
    ) -> Result<()> {
        self.write_str(b"(");
        match inode {
            Inode::Directory(dir) => {
                self.write_str(b"type");
                self.write_str(b"directory");
                for (name, child) in dir.sorted_entries() {
                    self.write_str(b"entry");
                    self.write_str(b"(");
                    self.write_str(b"name");
                    self.write_str(name.as_bytes());
                    self.write_str(b"node");
                    self.write_node(child, leaves, objects_fd)?;
                    self.write_str(b")");
                }
            }
            Inode::Leaf(leaf_id, _) => {
                let leaf = leaves
                    .get(leaf_id.0)
                    .with_context(|| format!("missing leaf {}", leaf_id.0))?;
                match &leaf.content {
                    LeafContent::Regular(reg) => {
                        self.write_str(b"type");
                        self.write_str(b"regular");
                        if (leaf.stat.st_mode & 0o111) != 0 {
                            self.write_str(b"executable");
                            self.write_str(b"");
                        }
                        self.write_str(b"contents");
                        match reg {
                            RegularFile::Inline(data) => {
                                self.tail.clear();
                                self.scan_payload_for_refs(data);
                                self.write_str(data);
                            }
                            RegularFile::External(id, size)
                            | RegularFile::ExternalNoVerity(id, size) => {
                                self.feed_raw(&size.to_le_bytes());
                                self.tail.clear();
                                let obj_rel = id.to_object_pathname();
                                let obj_fd = openat(
                                    objects_fd,
                                    &obj_rel,
                                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                                    Mode::empty(),
                                )
                                .with_context(|| format!("opening CAS object {} for NAR hash", obj_rel))?;
                                let mut reader = BufReader::with_capacity(IO_BUF_SIZE, File::from(obj_fd));
                                let mut buf = [0u8; IO_BUF_SIZE];
                                let mut total_read = 0u64;
                                loop {
                                    let n = reader.read(&mut buf)?;
                                    if n == 0 {
                                        break;
                                    }
                                    total_read += n as u64;
                                    self.feed_raw(&buf[..n]);
                                    self.scan_payload_for_refs(&buf[..n]);
                                }
                                ensure!(
                                    total_read == *size,
                                    "CAS object {} size mismatch during NAR hash: expected {}, read {}",
                                    obj_rel,
                                    size,
                                    total_read
                                );
                                self.write_padding(*size);
                            }
                            RegularFile::Sparse(_) => {
                                bail!("unsupported sparse regular file in NAR hash");
                            }
                        }
                    }
                    LeafContent::Symlink(target) => {
                        let target_bytes = target.as_bytes();
                        self.tail.clear();
                        self.scan_payload_for_refs(target_bytes);
                        self.write_str(b"type");
                        self.write_str(b"symlink");
                        self.write_str(b"target");
                        self.write_str(target_bytes);
                    }
                    other => {
                        bail!("unsupported NAR leaf type: {:?}", other);
                    }
                }
            }
        }
        self.write_str(b")");
        Ok(())
    }

    fn finish(self) -> (String, u64, BTreeSet<String>) {
        let digest = self.hasher.finalize();
        let hex = encode_hex(&digest);
        (hex, self.nar_size, self.references)
    }
}

fn is_nix32_byte(b: u8) -> bool {
    matches!(
        b,
        b'0'..=b'9' | b'a'..=b'd' | b'f'..=b'n' | b'p'..=b's' | b'v'..=b'z'
    )
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_default_opt_base_checks_root_writable_opt_and_home() {
        let home = Path::new("/home/alice");
        assert_eq!(
            resolve_default_opt_base_inner(0, false, Some(home)).unwrap(),
            PathBuf::from("/opt")
        );
        assert_eq!(
            resolve_default_opt_base_inner(1000, true, Some(home)).unwrap(),
            PathBuf::from("/opt")
        );
        assert_eq!(
            resolve_default_opt_base_inner(1000, false, Some(home)).unwrap(),
            PathBuf::from("/home/alice/opt")
        );
        assert!(resolve_default_opt_base_inner(1000, false, None).is_err());
    }

    #[test]
    fn default_checkout_app_name_strips_suffix_and_version() {
        assert_eq!(default_checkout_app_name("myapp").unwrap(), "myapp");
        assert_eq!(default_checkout_app_name("owner/proj/myapp.cfs").unwrap(), "myapp");
        assert_eq!(default_checkout_app_name("myapp-2.cfs").unwrap(), "myapp");
        assert_eq!(default_checkout_app_name("my-tool.erofs").unwrap(), "my-tool");
    }

    #[test]
    fn derive_store_opt_dir_maps_nix_store_to_sibling_opt() {
        assert_eq!(
            derive_store_opt_dir(Path::new("/nix/store")),
            Some(PathBuf::from("/opt"))
        );
        assert_eq!(
            derive_store_opt_dir(Path::new("/tmp/nix-root/nix/store")),
            Some(PathBuf::from("/tmp/nix-root/opt"))
        );
        assert_eq!(derive_store_opt_dir(Path::new("/tmp/custom-store")), None);
        assert_eq!(derive_store_opt_dir(Path::new("/tmp/other/store")), None);
    }

    #[test]
    fn derive_store_gcroots_dir_maps_nix_store_to_gcroots() {
        assert_eq!(
            derive_store_gcroots_dir(Path::new("/nix/store")),
            Some(PathBuf::from("/nix/var/nix/gcroots"))
        );
        assert_eq!(
            derive_store_gcroots_dir(Path::new("/tmp/nix-root/nix/store")),
            Some(PathBuf::from("/tmp/nix-root/nix/var/nix/gcroots"))
        );
        assert_eq!(
            derive_store_gcroots_dir(Path::new("/tmp/custom-store")),
            None
        );
    }
}
