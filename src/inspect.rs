//! Operator inspection and diff commands (`nix-cfs ls`, `info`, `diff`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use anyhow::{Context, Result};
use cfs_cas::erofs::{detect_opt_links, OptLinkTarget};
use cfs_cas::slots::parse_versioned_ref;
use cfs_cas::store::{is_valid_sidecar_suffix, CasStore};
use composefs::erofs::reader::{
    collect_external_files, collect_objects, erofs_to_filesystem, Image,
};
use composefs::generic_tree::{Directory, Inode, LeafContent};
use composefs::tree::{FileSystem, RegularFile};
use fs_verity::{
    compute_verity, digest_to_object_pathname, parse_object_pathname, FsVerityHashValue,
    Sha256HashValue,
};

use crate::checkout::resolve_image_path;

/// Summary row returned by [`list_cas_refs`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasRefListItem {
    pub ref_name: String,
    pub slot: String,
    pub leaf_ref: String,
    pub digest: Option<String>,
    pub size: Option<u64>,
    pub sidecars: Vec<String>,
    pub broken: bool,
}

/// Detailed inspection summary returned by [`inspect_image`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageInfo {
    pub spec: String,
    pub image_path: String,
    pub ref_name: Option<String>,
    pub leaf_ref: Option<String>,
    pub slot: Option<String>,
    pub stem: Option<String>,
    pub container_opt_stem: Option<String>,
    pub opt_links: Vec<String>,
    pub digest: String,
    pub image_size: u64,
    pub block_size: u32,
    pub inodes: u64,
    pub composefs_version: Option<u32>,
    pub composefs_flags: Option<u32>,
    pub uuid: String,
    pub redirect_mode: String,
    pub sidecars: Vec<String>,
    pub directories: u64,
    pub regular_external: u64,
    pub regular_inline: u64,
    pub regular_sparse: u64,
    pub symlinks: u64,
    pub other_inodes: u64,
    pub logical_bytes: u64,
    pub unique_object_count: usize,
    pub unique_object_bytes: u64,
    pub missing_objects: Vec<String>,
}

/// One tree node snapshot used for stats (`info`) and structural comparison (`diff`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryKind {
    Directory,
    RegularExternal { digest: [u8; 32], size: u64, verity: bool },
    RegularInline { bytes: Vec<u8> },
    RegularSparse { size: u64 },
    Symlink { target: Vec<u8> },
    BlockDevice(u64),
    CharacterDevice(u64),
    Fifo,
    Socket,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TreeEntry {
    mode: u32,
    uid: u32,
    gid: u32,
    kind: EntryKind,
}

impl TreeEntry {
    fn logical_size(&self) -> u64 {
        match &self.kind {
            EntryKind::RegularExternal { size, .. } | EntryKind::RegularSparse { size } => *size,
            EntryKind::RegularInline { bytes } => bytes.len() as u64,
            EntryKind::Symlink { target } => target.len() as u64,
            _ => 0,
        }
    }

    fn kind_label(&self) -> &'static str {
        match self.kind {
            EntryKind::Directory => "dir",
            EntryKind::RegularExternal { .. }
            | EntryKind::RegularInline { .. }
            | EntryKind::RegularSparse { .. } => "file",
            EntryKind::Symlink { .. } => "symlink",
            EntryKind::BlockDevice(_) => "blk",
            EntryKind::CharacterDevice(_) => "chr",
            EntryKind::Fifo => "fifo",
            EntryKind::Socket => "sock",
        }
    }
}

struct WalkSummary {
    entries: BTreeMap<String, TreeEntry>,
    directories: u64,
    regular_external: u64,
    regular_inline: u64,
    regular_sparse: u64,
    symlinks: u64,
    other_inodes: u64,
    logical_bytes: u64,
    unique_objects: BTreeMap<[u8; 32], u64>,
}

/// Added or removed path entry in [`ImageDiff`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffPathItem {
    pub path: String,
    pub kind: String,
    pub size: u64,
}

/// Modified path entry in [`ImageDiff`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffChangeItem {
    pub path: String,
    pub detail: String,
    pub old_size: u64,
    pub new_size: u64,
}

/// Tree and object size comparison returned by [`diff_images`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageDiff {
    pub ref_a: String,
    pub ref_b: String,
    pub digest_a: String,
    pub digest_b: String,
    pub image_size_a: u64,
    pub image_size_b: u64,
    pub image_size_delta: i128,
    pub logical_bytes_a: u64,
    pub logical_bytes_b: u64,
    pub logical_bytes_delta: i128,
    pub object_count_a: usize,
    pub object_count_b: usize,
    pub objects_added: usize,
    pub objects_removed: usize,
    pub object_bytes_a: u64,
    pub object_bytes_b: u64,
    pub object_bytes_delta: i128,
    pub added: Vec<DiffPathItem>,
    pub removed: Vec<DiffPathItem>,
    pub changed: Vec<DiffChangeItem>,
}

fn slot_roles_map(entries: &[cfs_cas::store::StoredRefEntry]) -> HashMap<String, Vec<String>> {
    let mut target_roles: HashMap<String, Vec<String>> = HashMap::new();
    for entry in entries {
        let Some(leaf) = entry.ref_name.rsplit('/').next() else {
            continue;
        };
        let parent = entry.ref_name.rsplit_once('/').map(|(p, _)| p);
        let role = if let Some(app_base) = leaf.strip_suffix("-stable.cfs") {
            let _ = (app_base, parent);
            Some("stable")
        } else if leaf.strip_suffix("-next.cfs").is_some() {
            Some("next")
        } else if entry.symlink_target.is_some() && entry.leaf_ref != entry.ref_name {
            Some("active")
        } else {
            None
        };
        if let Some(r) = role {
            let roles = target_roles.entry(entry.leaf_ref.clone()).or_default();
            if !roles.iter().any(|existing| existing == r) {
                roles.push(r.to_owned());
            }
        }
    }
    target_roles
}

fn format_ref_slot(
    entry: &cfs_cas::store::StoredRefEntry,
    target_roles: &HashMap<String, Vec<String>>,
) -> Result<String> {
    let leaf = entry.ref_name.rsplit('/').next().unwrap_or(&entry.ref_name);
    if leaf.ends_with("-stable.cfs") {
        return Ok("stable".to_owned());
    }
    if leaf.ends_with("-next.cfs") {
        return Ok("next".to_owned());
    }
    if entry.symlink_target.is_some() && entry.leaf_ref != entry.ref_name {
        return Ok("active".to_owned());
    }
    if let Some(vr) = parse_versioned_ref(&entry.ref_name)? {
        if let Some(roles) = target_roles.get(&entry.ref_name) {
            return Ok(format!("v{} [{}]", vr.version, roles.join(",")));
        }
        return Ok(format!("v{}", vr.version));
    }
    if let Some(roles) = target_roles.get(&entry.ref_name) {
        return Ok(roles.join(","));
    }
    Ok("-".to_owned())
}

/// List composefs image refs under `<cas>/images/refs` with digests, sizes, signatures, and slot state.
pub fn list_cas_refs(cas: &Path, prefix: Option<&str>) -> Result<Vec<CasRefListItem>> {
    let store = CasStore::open_existing(cas)?;
    let _lock = store.lock_shared()?;
    let entries = store.list_refs(prefix)?;
    let target_roles = slot_roles_map(&entries);
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let slot = format_ref_slot(&entry, &target_roles)?;
        let broken = entry.erofs_digest.is_none();
        out.push(CasRefListItem {
            ref_name: entry.ref_name,
            slot,
            leaf_ref: entry.leaf_ref,
            digest: entry.erofs_digest.map(hex::encode),
            size: entry.erofs_size,
            sidecars: entry.sidecars,
            broken,
        });
    }
    Ok(out)
}

fn walk_dir_recursive(
    fs: &FileSystem<Sha256HashValue>,
    dir: &Directory<RegularFile<Sha256HashValue>>,
    prefix: &str,
    summary: &mut WalkSummary,
) {
    for (name_os, inode) in dir.entries() {
        let name = String::from_utf8_lossy(name_os.as_bytes());
        let path = if prefix.is_empty() {
            format!("/{name}")
        } else {
            format!("{prefix}/{name}")
        };
        match inode {
            Inode::Directory(sub) => {
                summary.directories += 1;
                summary.entries.insert(
                    path.clone(),
                    TreeEntry {
                        mode: sub.stat.st_mode,
                        uid: sub.stat.st_uid,
                        gid: sub.stat.st_gid,
                        kind: EntryKind::Directory,
                    },
                );
                walk_dir_recursive(fs, sub, &path, summary);
            }
            Inode::Leaf(leaf_id, _) => {
                let leaf = fs.leaf(*leaf_id);
                let kind = match &leaf.content {
                    LeafContent::Regular(RegularFile::External(digest, size)) => {
                        summary.regular_external += 1;
                        summary.logical_bytes += *size;
                        let raw: [u8; 32] = digest.clone().into();
                        summary.unique_objects.entry(raw).or_insert(*size);
                        EntryKind::RegularExternal {
                            digest: raw,
                            size: *size,
                            verity: true,
                        }
                    }
                    LeafContent::Regular(RegularFile::ExternalNoVerity(digest, size)) => {
                        summary.regular_external += 1;
                        summary.logical_bytes += *size;
                        let raw: [u8; 32] = digest.clone().into();
                        summary.unique_objects.entry(raw).or_insert(*size);
                        EntryKind::RegularExternal {
                            digest: raw,
                            size: *size,
                            verity: false,
                        }
                    }
                    LeafContent::Regular(RegularFile::Inline(data)) => {
                        summary.regular_inline += 1;
                        summary.logical_bytes += data.len() as u64;
                        EntryKind::RegularInline {
                            bytes: data.to_vec(),
                        }
                    }
                    LeafContent::Regular(RegularFile::Sparse(size)) => {
                        summary.regular_sparse += 1;
                        summary.logical_bytes += *size;
                        EntryKind::RegularSparse { size: *size }
                    }
                    LeafContent::Symlink(target) => {
                        summary.symlinks += 1;
                        EntryKind::Symlink {
                            target: target.as_bytes().to_vec(),
                        }
                    }
                    LeafContent::BlockDevice(rdev) => {
                        summary.other_inodes += 1;
                        EntryKind::BlockDevice(*rdev)
                    }
                    LeafContent::CharacterDevice(rdev) => {
                        summary.other_inodes += 1;
                        EntryKind::CharacterDevice(*rdev)
                    }
                    LeafContent::Fifo => {
                        summary.other_inodes += 1;
                        EntryKind::Fifo
                    }
                    LeafContent::Socket => {
                        summary.other_inodes += 1;
                        EntryKind::Socket
                    }
                };
                summary.entries.insert(
                    path,
                    TreeEntry {
                        mode: leaf.stat.st_mode,
                        uid: leaf.stat.st_uid,
                        gid: leaf.stat.st_gid,
                        kind,
                    },
                );
            }
        }
    }
}

fn summarize_filesystem(fs: &FileSystem<Sha256HashValue>) -> WalkSummary {
    let mut summary = WalkSummary {
        entries: BTreeMap::new(),
        directories: 1, // root directory
        regular_external: 0,
        regular_inline: 0,
        regular_sparse: 0,
        symlinks: 0,
        other_inodes: 0,
        logical_bytes: 0,
        unique_objects: BTreeMap::new(),
    };
    walk_dir_recursive(fs, &fs.root, "", &mut summary);
    summary
}

fn extract_container_opt_stem(fs: &FileSystem<Sha256HashValue>) -> Option<String> {
    let opt_dir = match fs
        .root
        .entries()
        .find(|(n, _)| *n == std::ffi::OsStr::new("opt"))
    {
        Some((_, Inode::Directory(d))) => d,
        _ => return None,
    };
    for (name_os, inode) in opt_dir.entries() {
        if let Inode::Leaf(id, _) = inode {
            if matches!(fs.leaf(*id).content, LeafContent::Symlink(_)) {
                return Some(name_os.to_string_lossy().into_owned());
            }
        }
    }
    None
}

fn derive_stem_from_spec(spec: &str) -> Option<String> {
    let leaf = Path::new(spec).file_name()?.to_str()?;
    let without_ext = leaf
        .strip_suffix(".cfs")
        .or_else(|| leaf.strip_suffix(".erofs"))
        .unwrap_or(leaf);
    let stem = match without_ext.rsplit_once('-') {
        Some((base, ver))
            if !base.is_empty() && !ver.is_empty() && ver.bytes().all(|b| b.is_ascii_digit()) =>
        {
            base
        }
        _ => without_ext,
    };
    (!stem.is_empty()).then(|| stem.to_owned())
}

fn collect_direct_sidecars(image_path: &Path) -> Vec<String> {
    let Some(parent) = image_path.parent() else {
        return Vec::new();
    };
    let Some(file_name) = image_path.file_name().and_then(|n| n.to_str()) else {
        return Vec::new();
    };
    let Ok(entries) = fs::read_dir(parent) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(suffix) = name_str.strip_prefix(file_name) else {
            continue;
        };
        if is_valid_sidecar_suffix(suffix) && entry.path().is_file() {
            out.push(suffix.to_owned());
        }
    }
    out.sort();
    out
}

/// Inspect a composefs image by ref name, digest, or path: metadata, signatures, stem,
/// object counts, and any missing backing objects in `<cas>/objects` or native dirs.
pub fn inspect_image(cas: &Path, image_spec: &str) -> Result<ImageInfo> {
    let image_path = resolve_image_path(cas, image_spec)?;
    let bytes =
        fs::read(&image_path).with_context(|| format!("reading EROFS image {:?}", image_path))?;
    let image_size = bytes.len() as u64;
    let digest: Sha256HashValue = compute_verity(&bytes);
    let digest_hex = digest.to_hex();

    let img = Image::open(&bytes)
        .with_context(|| format!("parsing EROFS image {:?}", image_path))?;
    let sb = img.superblock();
    let block_size = 1u32.checked_shl(sb.blkszbits as u32).unwrap_or(4096);
    let inodes = sb.inos.get();
    let composefs_hdr = img.composefs_header();
    let composefs_version = composefs_hdr.map(|h| h.composefs_version.get());
    let composefs_flags = composefs_hdr.map(|h| h.flags.get());
    let uuid = hex::encode(img.uuid());

    let fs = erofs_to_filesystem::<Sha256HashValue>(&bytes)
        .with_context(|| format!("reading filesystem tree from {:?}", image_path))?;
    let summary = summarize_filesystem(&fs);
    let external = collect_external_files(&bytes)?;
    let is_native = external.iter().any(|entry| {
        entry
            .redirect
            .as_deref()
            .is_some_and(|r| parse_object_pathname(r.strip_prefix(b"/").unwrap_or(r)).is_none())
    });
    let redirect_mode = if is_native {
        "native"
    } else if external.is_empty() {
        "inline"
    } else {
        "cas"
    }
    .to_owned();

    let container_opt_stem = extract_container_opt_stem(&fs);
    let opt_links = detect_opt_links(&bytes)?
        .into_iter()
        .map(|spec| match spec.target {
            OptLinkTarget::MountRoot => format!("{} (-> /)", spec.name),
            OptLinkTarget::OptSubdir(sub) => format!("{} (-> /opt/{})", spec.name, sub),
        })
        .collect();

    let (ref_name, leaf_ref, slot, sidecars) = if let Ok(store) = CasStore::open_existing(cas) {
        if let Ok(Some(resolved)) = store.resolve_ref_name(image_spec) {
            let entries = list_cas_refs(cas, Some(&resolved)).unwrap_or_default();
            if let Some(found) = entries.into_iter().find(|e| e.ref_name == resolved) {
                (
                    Some(found.ref_name),
                    Some(found.leaf_ref),
                    Some(found.slot),
                    found.sidecars,
                )
            } else {
                let leaf = store.resolve_leaf_ref(&resolved).unwrap_or_else(|_| resolved.clone());
                (
                    Some(resolved),
                    Some(leaf),
                    None,
                    collect_direct_sidecars(&image_path),
                )
            }
        } else {
            (None, None, None, collect_direct_sidecars(&image_path))
        }
    } else {
        (None, None, None, collect_direct_sidecars(&image_path))
    };

    let stem = container_opt_stem
        .clone()
        .or_else(|| ref_name.as_deref().and_then(derive_stem_from_spec))
        .or_else(|| derive_stem_from_spec(image_spec));

    let missing_objects = if is_native {
        let mut candidates = Vec::new();
        for s in [
            leaf_ref.as_deref().and_then(derive_stem_from_spec),
            ref_name.as_deref().and_then(derive_stem_from_spec),
            stem.clone(),
        ]
        .into_iter()
        .flatten()
        {
            candidates.push(cas.join("native").join(&s));
            candidates.push(Path::new("/var/lib/cfs/native").join(&s));
        }
        if let Some(native_dir) = candidates.into_iter().find(|p| p.is_dir()) {
            let mut missing = Vec::new();
            let mut checked = HashSet::new();
            for entry in &external {
                if let Some(r) = entry.redirect.as_deref() {
                    let rel = std::str::from_utf8(r.strip_prefix(b"/").unwrap_or(r))
                        .unwrap_or("<non-utf8>")
                        .to_owned();
                    if checked.insert(rel.clone()) && !native_dir.join(&rel).is_file() {
                        missing.push(rel);
                    }
                }
            }
            missing
        } else {
            summary
                .unique_objects
                .keys()
                .map(hex::encode)
                .collect()
        }
    } else {
        let objects_dir = cas.join("objects");
        let mut missing = Vec::new();
        for d in summary.unique_objects.keys() {
            if !objects_dir.join(digest_to_object_pathname(d)).is_file() {
                missing.push(hex::encode(d));
            }
        }
        missing
    };

    let unique_object_bytes = summary.unique_objects.values().sum();
    Ok(ImageInfo {
        spec: image_spec.to_owned(),
        image_path: image_path.display().to_string(),
        ref_name,
        leaf_ref,
        slot,
        stem,
        container_opt_stem,
        opt_links,
        digest: digest_hex,
        image_size,
        block_size,
        inodes,
        composefs_version,
        composefs_flags,
        uuid,
        redirect_mode,
        sidecars,
        directories: summary.directories,
        regular_external: summary.regular_external,
        regular_inline: summary.regular_inline,
        regular_sparse: summary.regular_sparse,
        symlinks: summary.symlinks,
        other_inodes: summary.other_inodes,
        logical_bytes: summary.logical_bytes,
        unique_object_count: summary.unique_objects.len(),
        unique_object_bytes,
        missing_objects,
    })
}

fn describe_change(a: &TreeEntry, b: &TreeEntry) -> String {
    let mut diffs = Vec::new();
    if a.kind_label() != b.kind_label() {
        diffs.push(format!("type {}->{}", a.kind_label(), b.kind_label()));
    } else {
        match (&a.kind, &b.kind) {
            (
                EntryKind::RegularExternal { digest: da, size: sa, .. },
                EntryKind::RegularExternal { digest: db, size: sb, .. },
            ) => {
                if da != db {
                    diffs.push("content".to_owned());
                } else if sa != sb {
                    diffs.push("size".to_owned());
                }
            }
            (EntryKind::RegularInline { bytes: ba }, EntryKind::RegularInline { bytes: bb }) => {
                if ba != bb {
                    diffs.push("inline".to_owned());
                }
            }
            (EntryKind::Symlink { target: ta }, EntryKind::Symlink { target: tb }) => {
                if ta != tb {
                    diffs.push(format!(
                        "target {}->{}",
                        String::from_utf8_lossy(ta),
                        String::from_utf8_lossy(tb)
                    ));
                }
            }
            _ if a.kind != b.kind => diffs.push("content".to_owned()),
            _ => {}
        }
    }
    if a.mode != b.mode {
        diffs.push(format!("mode {:o}->{:o}", a.mode & 0o7777, b.mode & 0o7777));
    }
    if (a.uid, a.gid) != (b.uid, b.gid) {
        diffs.push(format!("owner {}:{}->{}:{}", a.uid, a.gid, b.uid, b.gid));
    }
    diffs.join(", ")
}

/// Compare two composefs EROFS images path-by-path and report object/tree size deltas.
pub fn diff_images(cas: &Path, spec_a: &str, spec_b: &str) -> Result<ImageDiff> {
    let path_a = resolve_image_path(cas, spec_a)?;
    let path_b = resolve_image_path(cas, spec_b)?;
    let bytes_a = fs::read(&path_a).with_context(|| format!("reading EROFS image {:?}", path_a))?;
    let bytes_b = fs::read(&path_b).with_context(|| format!("reading EROFS image {:?}", path_b))?;

    let digest_a = compute_verity::<Sha256HashValue>(&bytes_a).to_hex();
    let digest_b = compute_verity::<Sha256HashValue>(&bytes_b).to_hex();
    let image_size_a = bytes_a.len() as u64;
    let image_size_b = bytes_b.len() as u64;

    let fs_a = erofs_to_filesystem::<Sha256HashValue>(&bytes_a)
        .with_context(|| format!("parsing EROFS filesystem {:?}", path_a))?;
    let fs_b = erofs_to_filesystem::<Sha256HashValue>(&bytes_b)
        .with_context(|| format!("parsing EROFS filesystem {:?}", path_b))?;

    let sum_a = summarize_filesystem(&fs_a);
    let sum_b = summarize_filesystem(&fs_b);

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();

    for (path, entry_a) in &sum_a.entries {
        match sum_b.entries.get(path) {
            None => removed.push(DiffPathItem {
                path: path.clone(),
                kind: entry_a.kind_label().to_owned(),
                size: entry_a.logical_size(),
            }),
            Some(entry_b) if entry_a != entry_b => {
                changed.push(DiffChangeItem {
                    path: path.clone(),
                    detail: describe_change(entry_a, entry_b),
                    old_size: entry_a.logical_size(),
                    new_size: entry_b.logical_size(),
                });
            }
            Some(_) => {}
        }
    }
    for (path, entry_b) in &sum_b.entries {
        if !sum_a.entries.contains_key(path) {
            added.push(DiffPathItem {
                path: path.clone(),
                kind: entry_b.kind_label().to_owned(),
                size: entry_b.logical_size(),
            });
        }
    }

    let object_bytes_a: u64 = sum_a.unique_objects.values().sum();
    let object_bytes_b: u64 = sum_b.unique_objects.values().sum();
    let objects_added = sum_b
        .unique_objects
        .keys()
        .filter(|d| !sum_a.unique_objects.contains_key(*d))
        .count();
    let objects_removed = sum_a
        .unique_objects
        .keys()
        .filter(|d| !sum_b.unique_objects.contains_key(*d))
        .count();

    Ok(ImageDiff {
        ref_a: spec_a.to_owned(),
        ref_b: spec_b.to_owned(),
        digest_a,
        digest_b,
        image_size_a,
        image_size_b,
        image_size_delta: image_size_b as i128 - image_size_a as i128,
        logical_bytes_a: sum_a.logical_bytes,
        logical_bytes_b: sum_b.logical_bytes,
        logical_bytes_delta: sum_b.logical_bytes as i128 - sum_a.logical_bytes as i128,
        object_count_a: sum_a.unique_objects.len(),
        object_count_b: sum_b.unique_objects.len(),
        objects_added,
        objects_removed,
        object_bytes_a,
        object_bytes_b,
        object_bytes_delta: object_bytes_b as i128 - object_bytes_a as i128,
        added,
        removed,
        changed,
    })
}

/// List all unique external CAS object relative paths (`xx/<62-hex>`, sorted)
/// referenced by a composefs EROFS image file.
pub fn list_image_objects(image_path: &Path) -> Result<Vec<String>> {
    let bytes =
        fs::read(image_path).with_context(|| format!("reading EROFS image {:?}", image_path))?;
    let ids = collect_objects::<Sha256HashValue>(&bytes)
        .with_context(|| format!("parsing EROFS image {:?}", image_path))?;
    let mut paths: Vec<String> = ids.into_iter().map(|id| id.to_object_pathname()).collect();
    paths.sort();
    Ok(paths)
}
