//! Garbage collection for composefs repositories and object stores.
//!
//! Collects unreferenced objects in `objects/xx/<digest>` while preserving:
//! - Objects reachable from EROFS images anchored in `images/refs/**`
//!   or actively mounted/locked images (`flock`).
//! - Any individual object in `objects/xx/<digest>` with `st_nlink > 1`
//!   (files checked out externally via hardlinks, consistent with OSTree
//!   bare hardlink checkouts) or an active `flock`.
//!
//! `meta.json` is strictly optional; defaults match `fsverity-sha256-12` and
//! V1 EROFS images. Refuses to run if a non-empty `streams/refs/` exists.

use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::File;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use composefs::erofs::reader::collect_objects;
use composefs::fsverity::{FsVerityHashValue, Sha256HashValue};
use rustix::fs::{
    accessat, flock, open, openat, readlinkat, statat, unlinkat, Access, AtFlags, Dir, FileType,
    FlockOperation, Mode, OFlags,
};
use rustix::io::Errno;

/// Garbage collection options.
#[derive(Debug, Clone)]
pub struct GcOptions {
    /// Repository root (e.g. `/nix/var/cfs`) or bare `objects` directory.
    pub cas: PathBuf,
    /// If true, only report what would be removed without unlinking anything.
    pub dry_run: bool,
}

/// Garbage collection summary statistics.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GcReport {
    /// Objects reachable from EROFS image anchors.
    pub objects_reachable: u64,
    /// Unreferenced objects kept solely because `st_nlink > 1` (checked out via hardlinks).
    pub objects_hardlinked_kept: u64,
    /// Total bytes of objects kept via `st_nlink > 1`.
    pub hardlinked_bytes: u64,
    /// Unreferenced objects kept because of an active flock.
    pub objects_locked_kept: u64,
    /// Objects removed (or that would be removed in `dry_run`).
    pub objects_removed: u64,
    /// Total bytes of removed objects.
    pub bytes_removed: u64,
    /// Broken or unanchored symlinks pruned from `images/` and `images/refs/`.
    pub images_pruned: u64,
}

/// Run garbage collection against `opts.cas`.
pub fn gc(opts: &GcOptions) -> Result<GcReport> {
    let repo_fd = open(
        &opts.cas,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening repository directory {:?}", opts.cas))?;

    if !opts.dry_run {
        accessat(&repo_fd, ".", Access::WRITE_OK, AtFlags::empty())
            .with_context(|| format!("repository {:?} is not writable", opts.cas))?;
    }

    let lock_op = if opts.dry_run {
        FlockOperation::LockShared
    } else {
        FlockOperation::LockExclusive
    };
    flock(&repo_fd, lock_op).with_context(|| format!("locking repository {:?}", opts.cas))?;

    let has_objects_subdir = opts.cas.join("objects").is_dir();
    let has_repo_layout = has_objects_subdir
        || opts.cas.join("images").is_dir()
        || opts.cas.join("streams").is_dir();

    let (has_repo_root, objects_fd) = if has_objects_subdir {
        let fd = openat(
            &repo_fd,
            "objects",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| format!("opening {:?}/objects", opts.cas))?;
        (true, Some(fd))
    } else if has_repo_layout {
        (true, None)
    } else {
        (
            false,
            Some(repo_fd.try_clone().context("cloning store directory fd")?),
        )
    };

    let mut report = GcReport::default();
    let mut live_objects = HashSet::new();
    let mut parsed_erofs_ids = HashSet::new();

    let mut all_images: HashMap<String, Sha256HashValue> = HashMap::new();
    let mut direct_images: HashSet<String> = HashSet::new();

    if has_repo_root {
        if let Some(streams_fd) = open_optional_dir(&repo_fd, "streams")? {
            if let Some(refs_fd) = open_optional_dir(&streams_fd, "refs")? {
                for item in Dir::read_from(&refs_fd).context("reading streams/refs directory")? {
                    let entry = item.context("reading streams/refs entry")?;
                    let filename = entry.file_name();
                    if filename != c"." && filename != c".." {
                        bail!(
                            "refusing to GC repository {:?} containing non-empty streams/refs/ (splitstreams are not supported)",
                            opts.cas
                        );
                    }
                }
            }
        }

        // 1. Collect images/ and images/refs/
        if let Some(images_fd) = open_optional_dir(&repo_fd, "images")? {
            let mut root_image_names = HashSet::new();

            for item in Dir::read_from(&images_fd).context("reading images/ directory")? {
                let entry = item.context("reading images/ entry")?;
                let filename = entry.file_name();
                if filename == c"." || filename == c".." || filename == c"refs" {
                    continue;
                }
                let ftype = entry_file_type(&images_fd, filename, entry.file_type())?;
                match ftype {
                    FileType::Symlink => {
                        let target = readlinkat(&images_fd, filename, [])
                            .with_context(|| format!("reading symlink images/{filename:?}"))?;
                        let name = OsStr::from_bytes(filename.to_bytes())
                            .to_string_lossy()
                            .into_owned();
                        if let Ok(id) = Sha256HashValue::from_object_pathname(target.as_bytes())
                            .or_else(|_| Sha256HashValue::from_hex(filename.to_bytes()))
                        {
                            all_images.insert(name, id);
                        }
                    }
                    FileType::RegularFile => {
                        if !is_sidecar_bytes(filename.to_bytes()) {
                            let name = OsStr::from_bytes(filename.to_bytes())
                                .to_string_lossy()
                                .into_owned();
                            if let Ok(id) = Sha256HashValue::from_hex(filename.to_bytes()) {
                                all_images.insert(name.clone(), id);
                                direct_images.insert(name);
                            } else {
                                let data = read_fd_bytes(
                                    openat(
                                        &images_fd,
                                        filename,
                                        OFlags::RDONLY | OFlags::CLOEXEC,
                                        Mode::empty(),
                                    )
                                    .with_context(|| format!("opening images/{filename:?}"))?,
                                )?;
                                collect_erofs_bytes(&data, &mut live_objects).with_context(|| {
                                    format!("reading EROFS image images/{filename:?}")
                                })?;
                            }
                        }
                    }
                    _ => {}
                }
            }

            if let Some(refs_fd) = open_optional_dir(&images_fd, "refs")? {
                walk_image_refs(
                    &refs_fd,
                    &refs_fd,
                    "",
                    &all_images,
                    &mut root_image_names,
                    &mut live_objects,
                    &mut parsed_erofs_ids,
                )?;
            }

            for (name, id) in &all_images {
                let is_direct = direct_images.contains(name);
                let is_locked = if is_direct {
                    let c_name = CString::new(name.as_bytes()).context("building image name")?;
                    is_file_locked(&images_fd, &c_name)?
                } else {
                    match objects_fd.as_ref() {
                        Some(obj_dir) => is_object_locked(obj_dir, id)?,
                        None => false,
                    }
                };

                if root_image_names.contains(name) || is_locked {
                    live_objects.insert(id.clone());
                    if !parsed_erofs_ids.contains(id) {
                        if is_direct {
                            if let Ok(fd) = openat(
                                &images_fd,
                                name.as_str(),
                                OFlags::RDONLY | OFlags::CLOEXEC,
                                Mode::empty(),
                            ) {
                                let data = read_fd_bytes(fd)?;
                                collect_erofs_bytes(&data, &mut live_objects).with_context(
                                    || format!("collecting objects for direct image {name}"),
                                )?;
                                parsed_erofs_ids.insert(id.clone());
                            }
                        } else if let Some(obj_dir) = objects_fd.as_ref() {
                            if let Some(fd) = open_object_optional(obj_dir, id)? {
                                let data = read_fd_bytes(fd)?;
                                collect_erofs_bytes(&data, &mut live_objects).with_context(
                                    || format!("collecting objects for image {name}"),
                                )?;
                                parsed_erofs_ids.insert(id.clone());
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Sweep objects/00..ff/<62-hex>
    let mut removed_objects = HashSet::new();
    if let Some(obj_dir) = objects_fd.as_ref() {
        for first_byte in 0x00..=0xffu8 {
            let subdir_name = format!("{first_byte:02x}");
            let Some(dirfd) = open_optional_dir(obj_dir, &subdir_name)? else {
                continue;
            };
            for item in Dir::read_from(&dirfd)
                .with_context(|| format!("reading objects/{subdir_name} directory"))?
            {
                let entry = item.context("reading object directory entry")?;
                let filename = entry.file_name();
                if filename == c"." || filename == c".." {
                    continue;
                }
                let Ok(id) =
                    Sha256HashValue::from_object_dir_and_basename(first_byte, filename.to_bytes())
                else {
                    // Ignore staging tmpfiles or unrelated entries.
                    continue;
                };
                let stat = statat(&dirfd, filename, AtFlags::SYMLINK_NOFOLLOW).with_context(|| {
                    format!("statting objects/{subdir_name}/{filename:?}")
                })?;
                if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
                    continue;
                }
                let size = stat.st_size.max(0) as u64;

                if live_objects.contains(&id) {
                    report.objects_reachable += 1;
                    continue;
                }

                // Preserve externally hardlinked objects (checked-out files).
                if stat.st_nlink > 1 {
                    report.objects_hardlinked_kept += 1;
                    report.hardlinked_bytes += size;
                    continue;
                }

                if is_file_locked(&dirfd, filename)? {
                    report.objects_locked_kept += 1;
                    continue;
                }

                report.objects_removed += 1;
                report.bytes_removed += size;
                removed_objects.insert(id);

                if !opts.dry_run {
                    unlinkat(&dirfd, filename, AtFlags::empty()).with_context(|| {
                        format!("unlinking objects/{subdir_name}/{filename:?}")
                    })?;
                }
            }
        }
    }

    // 3. Clean up broken or unanchored symlinks in images/
    if has_repo_root {
        report.images_pruned =
            cleanup_category(&repo_fd, "images", &live_objects, &removed_objects, opts.dry_run)?;
    }

    Ok(report)
}

fn collect_erofs_bytes(data: &[u8], live: &mut HashSet<Sha256HashValue>) -> Result<()> {
    let objs = collect_objects::<Sha256HashValue>(data).context("parsing EROFS image")?;
    live.extend(objs);
    Ok(())
}

fn is_sidecar_bytes(name: &[u8]) -> bool {
    name.ends_with(b".sig")
}

fn open_optional_dir(dirfd: &OwnedFd, name: &str) -> Result<Option<OwnedFd>> {
    match openat(
        dirfd,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => Ok(Some(fd)),
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(e).with_context(|| format!("opening directory {name}")),
    }
}

fn open_object_optional(objects_fd: &OwnedFd, id: &Sha256HashValue) -> Result<Option<OwnedFd>> {
    let rel = id.to_object_pathname();
    match openat(objects_fd, &rel, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()) {
        Ok(fd) => Ok(Some(fd)),
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(e).with_context(|| format!("opening object {rel}")),
    }
}

fn read_fd_bytes(fd: OwnedFd) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    File::from(fd)
        .read_to_end(&mut data)
        .context("reading file data")?;
    Ok(data)
}

fn entry_file_type(dirfd: &OwnedFd, name: &CStr, d_type: FileType) -> Result<FileType> {
    if d_type != FileType::Unknown {
        return Ok(d_type);
    }
    let st = statat(dirfd, name, AtFlags::SYMLINK_NOFOLLOW)
        .with_context(|| format!("statting {name:?}"))?;
    Ok(FileType::from_raw_mode(st.st_mode))
}

fn is_object_locked(objects_fd: &OwnedFd, id: &Sha256HashValue) -> Result<bool> {
    let rel = id.to_object_pathname();
    let rel_c = CString::new(rel.as_bytes()).context("building object pathname")?;
    is_file_locked(objects_fd, &rel_c)
}

fn is_file_locked(dirfd: &OwnedFd, filename: &CStr) -> Result<bool> {
    let fd = match openat(
        dirfd,
        filename,
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(false),
        Err(e) => return Err(e).with_context(|| format!("opening {filename:?} for lock check")),
    };
    match flock(&fd, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(false),
        Err(Errno::WOULDBLOCK) => Ok(true),
        Err(e) => Err(e).with_context(|| format!("probing flock on {filename:?}")),
    }
}

/// Resolve relative symlink chains inside `images/refs` (e.g. `app.cfs -> app-2.cfs -> ../<hex>`)
/// to obtain the final target pathname leaving `refs/` (`../<hex>` or `../../objects/xx/...`).
fn resolve_ref_symlink_target(refs_root: &OwnedFd, rel_path: &str) -> Result<Option<String>> {
    use std::path::Component;

    let mut cur_rel = PathBuf::from(rel_path);
    for _ in 0..8 {
        let c_cur = CString::new(cur_rel.as_os_str().as_bytes()).context("building ref path")?;
        let st = match statat(refs_root, &c_cur, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            Err(Errno::NOENT | Errno::NOTDIR) => return Ok(None),
            Err(e) => {
                return Err(e).with_context(|| format!("statting images/refs/{}", cur_rel.display()));
            }
        };
        if FileType::from_raw_mode(st.st_mode) != FileType::Symlink {
            return Ok(None);
        }
        let target = readlinkat(refs_root, &c_cur, [])
            .with_context(|| format!("reading symlink images/refs/{}", cur_rel.display()))?;
        let target_bytes = target.as_bytes();
        let target_path = Path::new(OsStr::from_bytes(target_bytes));
        if target_path.is_absolute() {
            return Ok(Some(OsStr::from_bytes(target_bytes).to_string_lossy().into_owned()));
        }
        let joined = cur_rel
            .parent()
            .unwrap_or_else(|| Path::new(""))
            .join(target_path);
        let mut inside: Vec<OsString> = Vec::new();
        let mut parents = 0usize;
        for comp in joined.components() {
            match comp {
                Component::Normal(c) => inside.push(c.to_os_string()),
                Component::CurDir => {}
                Component::ParentDir => {
                    if inside.pop().is_none() {
                        parents += 1;
                    }
                }
                Component::RootDir | Component::Prefix(_) => return Ok(None),
            }
        }
        if parents > 0 || inside.is_empty() {
            return Ok(Some(OsStr::from_bytes(target_bytes).to_string_lossy().into_owned()));
        }
        let next_rel: PathBuf = inside.into_iter().collect();
        if next_rel == cur_rel {
            return Ok(None);
        }
        cur_rel = next_rel;
    }
    Ok(None)
}

fn walk_image_refs(
    refs_root: &OwnedFd,
    dirfd: &OwnedFd,
    rel_prefix: &str,
    all_images: &HashMap<String, Sha256HashValue>,
    root_image_names: &mut HashSet<String>,
    live_objects: &mut HashSet<Sha256HashValue>,
    parsed_erofs_ids: &mut HashSet<Sha256HashValue>,
) -> Result<()> {
    for item in Dir::read_from(dirfd).context("reading images/refs directory")? {
        let entry = item.context("reading images/refs entry")?;
        let filename = entry.file_name();
        if filename == c"." || filename == c".." {
            continue;
        }
        let name_str = OsStr::from_bytes(filename.to_bytes())
            .to_string_lossy()
            .into_owned();
        let rel_path = if rel_prefix.is_empty() {
            name_str
        } else {
            format!("{rel_prefix}/{name_str}")
        };
        let ftype = entry_file_type(dirfd, filename, entry.file_type())?;
        match ftype {
            FileType::Directory => {
                let subfd = openat(
                    dirfd,
                    filename,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .with_context(|| format!("opening images/refs/{rel_path}"))?;
                walk_image_refs(
                    refs_root,
                    &subfd,
                    &rel_path,
                    all_images,
                    root_image_names,
                    live_objects,
                    parsed_erofs_ids,
                )?;
            }
            FileType::Symlink => {
                let target = resolve_ref_symlink_target(refs_root, &rel_path)?;
                let mut resolved_id = target
                    .as_deref()
                    .and_then(|t| Sha256HashValue::from_object_pathname(t.as_bytes()).ok());

                if let Some(base) = target.as_deref().and_then(|t| Path::new(t).file_name()) {
                    let base_str = base.to_string_lossy();
                    if let Some(id) = all_images.get(base_str.as_ref()) {
                        root_image_names.insert(base_str.into_owned());
                        resolved_id = Some(id.clone());
                    }
                }

                match openat(
                    dirfd,
                    filename,
                    OFlags::RDONLY | OFlags::CLOEXEC,
                    Mode::empty(),
                ) {
                    Ok(fd) => {
                        if let Some(id) = &resolved_id {
                            live_objects.insert(id.clone());
                            if parsed_erofs_ids.contains(id) {
                                continue;
                            }
                        }
                        let data = read_fd_bytes(fd)?;
                        collect_erofs_bytes(&data, live_objects)
                            .with_context(|| format!("parsing EROFS image images/refs/{rel_path}"))?;
                        if let Some(id) = resolved_id {
                            parsed_erofs_ids.insert(id);
                        }
                    }
                    Err(Errno::NOENT) => {
                        // Dangling ref symlink; left to cleanup_category.
                    }
                    Err(e) => {
                        return Err(e)
                            .with_context(|| format!("opening EROFS image images/refs/{rel_path}"));
                    }
                }
            }
            FileType::RegularFile => {
                if is_sidecar_bytes(filename.to_bytes()) {
                    continue;
                }
                let fd = openat(
                    dirfd,
                    filename,
                    OFlags::RDONLY | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .with_context(|| format!("opening images/refs/{rel_path}"))?;
                let data = read_fd_bytes(fd)?;
                collect_erofs_bytes(&data, live_objects)
                    .with_context(|| format!("parsing EROFS image images/refs/{rel_path}"))?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn cleanup_category(
    repo_fd: &OwnedFd,
    category: &str,
    live_objects: &HashSet<Sha256HashValue>,
    removed_objects: &HashSet<Sha256HashValue>,
    dry_run: bool,
) -> Result<u64> {
    let Some(category_fd) = open_optional_dir(repo_fd, category)? else {
        return Ok(0);
    };

    let mut pruned_first_level_names = HashSet::new();
    let mut count = cleanup_dir_links(
        &category_fd,
        false,
        live_objects,
        removed_objects,
        &mut pruned_first_level_names,
        None,
        dry_run,
    )
    .with_context(|| format!("cleaning broken links in {category}/"))?;

    if let Some(refs_fd) = open_optional_dir(&category_fd, "refs")? {
        let mut dummy = HashSet::new();
        count += cleanup_dir_links(
            &refs_fd,
            true,
            live_objects,
            removed_objects,
            &mut dummy,
            Some(&pruned_first_level_names),
            dry_run,
        )
        .with_context(|| format!("cleaning broken links in {category}/refs"))?;
    }

    Ok(count)
}

fn cleanup_dir_links(
    dirfd: &OwnedFd,
    recursive: bool,
    live_objects: &HashSet<Sha256HashValue>,
    removed_objects: &HashSet<Sha256HashValue>,
    pruned_names: &mut HashSet<OsString>,
    first_level_pruned: Option<&HashSet<OsString>>,
    dry_run: bool,
) -> Result<u64> {
    let mut count = 0;
    for item in Dir::read_from(dirfd).context("reading directory for symlink cleanup")? {
        let entry = item.context("reading directory entry for symlink cleanup")?;
        let filename = entry.file_name();
        if filename == c"." || filename == c".." || (!recursive && filename == c"refs") {
            continue;
        }
        let ftype = entry_file_type(dirfd, filename, entry.file_type())?;
        match ftype {
            FileType::Directory => {
                if !recursive {
                    continue;
                }
                let subfd = openat(
                    dirfd,
                    filename,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .with_context(|| format!("opening subdirectory {filename:?}"))?;
                count += cleanup_dir_links(
                    &subfd,
                    recursive,
                    live_objects,
                    removed_objects,
                    pruned_names,
                    first_level_pruned,
                    dry_run,
                )?;
            }
            FileType::Symlink => {
                let is_broken = match statat(dirfd, filename, AtFlags::empty()) {
                    Ok(_) => false,
                    Err(Errno::NOENT) => true,
                    Err(e) => {
                        return Err(e).with_context(|| format!("statting symlink {filename:?}"));
                    }
                };

                let target = readlinkat(dirfd, filename, [])
                    .with_context(|| format!("reading symlink {filename:?}"))?;
                let target_id = Sha256HashValue::from_object_pathname(target.as_bytes()).ok();

                let unanchored_first_level = !recursive
                    && target_id
                        .as_ref()
                        .map(|id| !live_objects.contains(id))
                        .unwrap_or(false);

                let would_break = if is_broken || unanchored_first_level {
                    true
                } else if dry_run {
                    let points_to_removed_obj = target_id
                        .as_ref()
                        .map(|id| removed_objects.contains(id))
                        .unwrap_or(false);
                    let points_to_pruned_entry = first_level_pruned
                        .and_then(|set| {
                            Path::new(OsStr::from_bytes(target.as_bytes()))
                                .file_name()
                                .map(|base| set.contains(base))
                        })
                        .unwrap_or(false);
                    points_to_removed_obj || points_to_pruned_entry
                } else {
                    false
                };

                if is_broken || would_break {
                    count += 1;
                    pruned_names.insert(OsStr::from_bytes(filename.to_bytes()).to_os_string());
                    if !dry_run {
                        unlinkat(dirfd, filename, AtFlags::empty())
                            .with_context(|| format!("unlinking broken symlink {filename:?}"))?;
                    }
                }
            }
            FileType::RegularFile => {
                if !recursive && !is_sidecar_bytes(filename.to_bytes()) {
                    if let Ok(id) = Sha256HashValue::from_hex(filename.to_bytes()) {
                        if !live_objects.contains(&id) {
                            count += 1;
                            pruned_names
                                .insert(OsStr::from_bytes(filename.to_bytes()).to_os_string());
                            if !dry_run {
                                unlinkat(dirfd, filename, AtFlags::empty()).with_context(|| {
                                    format!("unlinking unanchored image {filename:?}")
                                })?;
                            }
                        }
                    }
                }
                // Leave regular detached signature files (e.g. .<key-id>.sig) intact.
            }
            _ => {}
        }
    }
    Ok(count)
}
