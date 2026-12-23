//! Versioned ref naming (`OWNER/PROJECT/NAME-N.cfs`) and atomic A/B slot
//! management (`<name>.cfs`, `<name>-stable.cfs`, `<name>-next.cfs`).

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{bail, ensure, Context, Result};
use rustix::fs::{open, OFlags, Mode};

#[cfg(feature = "mount")]
use crate::mount::{is_composefs_mounted_at, mount_image, umount_image, MountOptions};
use crate::config::normalize_ref_name;
use crate::erofs::{detect_opt_links, OptLinkTarget};
use crate::sign::{remove_existing_sigs, sign_digest_sidecars, SignOptions, SignReport};
use crate::store::{is_valid_sidecar_suffix, replace_symlinkat, validate_ref_name, CasStore};
use crate::verify::{verify_bundle, VerifyConfig};

/// Parsed versioned ref (`[dir/]app_name-N.ext`, e.g. `costinm/ssh-mesh/ssh-mesh-1.cfs`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionedRef {
    pub dir: Option<String>,
    pub app_name: String,
    pub version: u64,
    pub ext: String,
    pub full_ref: String,
}

/// Logical application ref without version or `-stable`/`-next` slot suffix.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct AppRef {
    pub dir: Option<String>,
    pub app_name: String,
}

/// Resolved target of a slot symlink inside `<cas>/images/refs`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SlotTarget {
    pub leaf: Option<String>,
    pub version: Option<u64>,
    pub erofs_digest: Option<String>,
    pub mountpoint: Option<PathBuf>,
    pub mounted: bool,
}

/// Summary of an app's `active`, `stable`, and `next` slots plus retained versions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotStatus {
    pub app: AppRef,
    pub active: SlotTarget,
    pub stable: SlotTarget,
    pub next: SlotTarget,
    pub versions: Vec<(u64, String)>,
}

/// Options controlling `switch_to_next` and `rollback_to_stable`.
#[derive(Debug, Clone)]
pub struct SlotActionOptions {
    pub cas: PathBuf,
    pub app: AppRef,
    pub verify: VerifyConfig,
    pub mount: bool,
    pub link_mnt: bool,
    pub link_opt: bool,
    pub restricted: bool,
    pub require_verity: bool,
}

/// Result returned by `switch_to_next`, `rollback_to_stable`, or `mount_all_slots`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotActionReport {
    pub app: AppRef,
    pub target_leaf: String,
    pub target_version: Option<u64>,
    pub erofs_digest: String,
    pub mounted_paths: Vec<PathBuf>,
    pub active_mount: Option<PathBuf>,
    pub opt_links: Vec<PathBuf>,
}

/// Options controlling `promote_active`.
#[derive(Debug, Clone)]
pub struct SlotPromoteOptions {
    pub cas: PathBuf,
    pub app: AppRef,
    pub verify: VerifyConfig,
    pub mount: bool,
    pub link_mnt: bool,
    pub link_opt: bool,
    pub keep_old: bool,
    pub restricted: bool,
    pub require_verity: bool,
}

/// Result returned by `promote_active`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotPromoteReport {
    pub app: AppRef,
    pub active_leaf: String,
    pub active_version: Option<u64>,
    pub erofs_digest: String,
    pub cleared_next: bool,
    pub pruned_refs: Vec<String>,
    pub unmounted_paths: Vec<PathBuf>,
    pub opt_links: Vec<PathBuf>,
}

/// Options controlling startup/reconcile `mount_all_slots`.
#[derive(Debug, Clone)]
pub struct MountAllOptions {
    pub cas: PathBuf,
    pub verify: VerifyConfig,
    pub link_mnt: bool,
    pub link_opt: bool,
    pub restricted: bool,
    pub require_verity: bool,
}

impl AppRef {
    fn join_rel(&self, leaf: &str) -> String {
        match &self.dir {
            Some(d) => format!("{d}/{leaf}"),
            None => leaf.to_owned(),
        }
    }

    /// Logical stem (`<dir>/<app_name>` or `<app_name>`).
    pub fn stem(&self) -> String {
        self.join_rel(&self.app_name)
    }

    /// Active CAS ref path relative to `images/refs/`.
    pub fn active_ref(&self) -> String {
        self.join_rel(&format!("{}.cfs", self.app_name))
    }

    /// Stable CAS ref path relative to `images/refs/`.
    pub fn stable_ref(&self) -> String {
        self.join_rel(&format!("{}-stable.cfs", self.app_name))
    }

    /// Next/canary CAS ref path relative to `images/refs/`.
    pub fn next_ref(&self) -> String {
        self.join_rel(&format!("{}-next.cfs", self.app_name))
    }

    /// Concrete versioned CAS ref path (`[<dir>/]<app_name>-<version>.cfs`).
    pub fn version_ref(&self, version: u64) -> String {
        self.join_rel(&format!("{}-{}.cfs", self.app_name, version))
    }

    /// Parent directory for runtime mounts (`/mnt/cfs/<dir>` for nested refs, `/mnt` for flat refs).
    pub fn mount_dir(&self) -> PathBuf {
        match &self.dir {
            Some(d) => PathBuf::from("/mnt/cfs").join(d),
            None => PathBuf::from("/mnt"),
        }
    }

    /// Runtime mount/symlink path for the active slot.
    pub fn active_mountpoint(&self) -> PathBuf {
        self.mount_dir().join(&self.app_name)
    }

    /// Runtime symlink path for the stable slot.
    pub fn stable_mountpoint(&self) -> PathBuf {
        self.mount_dir().join(format!("{}-stable", self.app_name))
    }

    /// Runtime symlink path for the next/canary slot.
    pub fn next_mountpoint(&self) -> PathBuf {
        self.mount_dir().join(format!("{}-next", self.app_name))
    }

    /// Concrete versioned mountpoint (`/mnt/cfs/<dir>/<app>-<v>` or `/mnt/<app>-<v>`).
    pub fn version_mountpoint(&self, version: u64) -> PathBuf {
        self.mount_dir()
            .join(format!("{}-{}", self.app_name, version))
    }
}

fn split_ext(name: &str) -> (&str, &str) {
    for ext in [".cfs", ".erofs"] {
        if let Some(stem) = name.strip_suffix(ext) {
            return (stem, ext);
        }
    }
    (name, ".cfs")
}

fn validate_ref_segments(raw: &str, max_segments: usize) -> Result<Vec<String>> {
    ensure!(!raw.is_empty(), "ref name cannot be empty");
    ensure!(
        !raw.starts_with('/') && !raw.ends_with('/'),
        "invalid ref name: {:?}",
        raw
    );
    let segments: Vec<&str> = raw.split('/').collect();
    ensure!(
        (1..=max_segments).contains(&segments.len()),
        "ref name {:?} must have 1..={} segments",
        raw,
        max_segments
    );
    let mut out = Vec::with_capacity(segments.len());
    for seg in segments {
        ensure!(
            !seg.is_empty() && seg != "." && seg != ".." && !seg.contains(".."),
            "invalid ref segment {:?} in {:?}",
            seg,
            raw
        );
        let mut bytes = seg.bytes();
        ensure!(
            bytes.next().is_some_and(|b| b.is_ascii_alphanumeric()),
            "invalid ref segment {:?} in {:?}",
            seg,
            raw
        );
        ensure!(
            bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')),
            "invalid ref segment {:?} in {:?}",
            seg,
            raw
        );
        out.push(seg.to_owned());
    }
    Ok(out)
}

fn join_dir_parts(parts: &[String]) -> Option<String> {
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn split_version_suffix(leaf_stem: &str) -> Option<(&str, u64)> {
    let (base, ver_str) = leaf_stem.rsplit_once('-')?;
    if base.is_empty() || ver_str.is_empty() || !ver_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let version = ver_str.parse::<u64>().ok()?;
    Some((base, version))
}

/// Parse a ref into a [`VersionedRef`] when its leaf ends with `-<u64>[.<ext>]`.
pub fn parse_versioned_ref(ref_name: &str) -> Result<Option<VersionedRef>> {
    let (stem, ext) = split_ext(ref_name);
    let parts = validate_ref_segments(stem, 4)?;
    let (leaf, parent) = parts.split_last().expect("validated non-empty segments");
    let Some((app_name, version)) = split_version_suffix(leaf) else {
        return Ok(None);
    };
    ensure!(
        !app_name.ends_with("-stable") && !app_name.ends_with("-next"),
        "versioned ref {:?} cannot use reserved slot suffix before -{version}",
        ref_name
    );
    let dir = join_dir_parts(parent);
    let normalized = match &dir {
        Some(d) => format!("{d}/{leaf}{ext}"),
        None => format!("{leaf}{ext}"),
    };
    Ok(Some(VersionedRef {
        dir,
        app_name: app_name.to_owned(),
        version,
        ext: ext.to_owned(),
        full_ref: normalized,
    }))
}

/// Parse an application ref name (`app`, `app.cfs`, `costinm/ssh-mesh/ssh-mesh`).
/// Rejects explicit `-stable` or `-next` slot suffixes.
pub fn parse_app_ref(raw: &str) -> Result<AppRef> {
    let (stem, _) = split_ext(raw);
    let parts = validate_ref_segments(stem, 4)?;
    let (leaf, parent) = parts.split_last().expect("validated non-empty segments");
    ensure!(
        !leaf.ends_with("-stable") && !leaf.ends_with("-next"),
        "expected base app ref without -stable/-next suffix, got {:?}",
        raw
    );
    Ok(AppRef {
        dir: join_dir_parts(parent),
        app_name: leaf.to_owned(),
    })
}

fn dir_in_refs(store: &CasStore, app: &AppRef) -> PathBuf {
    let refs = store.root().join("images/refs");
    match &app.dir {
        Some(d) => refs.join(d),
        None => refs,
    }
}

fn write_ref_symlink(dir_path: &Path, link_name: &str, target: &str) -> Result<()> {
    fs::create_dir_all(dir_path)
        .with_context(|| format!("creating directory {:?}", dir_path))?;
    let dirfd = open(
        dir_path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening directory {:?}", dir_path))?;
    replace_symlinkat(Path::new(target), &dirfd, Path::new(link_name))
        .with_context(|| format!("linking {:?}/{} -> {}", dir_path, link_name, target))?;
    let _ = File::from(dirfd).sync_all();
    Ok(())
}

fn read_slot_leaf(store: &CasStore, slot_ref: &str) -> Result<Option<String>> {
    let Some(resolved) = store.resolve_ref_name(slot_ref)? else {
        return Ok(None);
    };
    let leaf_ref = store.resolve_leaf_ref(&resolved)?;
    let leaf_name = Path::new(&leaf_ref)
        .file_name()
        .and_then(|n| n.to_str())
        .context("slot target filename is not UTF-8")?
        .to_owned();
    Ok(Some(leaf_name))
}

fn read_slot_target_raw(dir_path: &Path, link_name: &str) -> Result<Option<String>> {
    let path = dir_path.join(link_name);
    match fs::read_link(&path) {
        Ok(target) => Ok(Some(target.to_string_lossy().into_owned())),
        Err(e) if e.kind() == ErrorKind::NotFound || e.kind() == ErrorKind::InvalidInput => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading symlink {:?}", path)),
    }
}

fn list_app_versions(store: &CasStore, app: &AppRef) -> Result<Vec<(u64, String)>> {
    let dir_path = dir_in_refs(store, app);
    let entries = match fs::read_dir(&dir_path) {
        Ok(it) => it,
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return Ok(Vec::new());
        }
        Err(e) => return Err(e).with_context(|| format!("reading {:?}", dir_path)),
    };
    let mut versions = Vec::new();
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !matches!(split_ext(name_str), (_, ext) if name_str.ends_with(ext)) {
            continue;
        }
        let rel = app.join_rel(name_str);
        if let Ok(Some(vr)) = parse_versioned_ref(&rel) {
            if vr.app_name == app.app_name {
                versions.push((vr.version, name_str.to_owned()));
            }
        }
    }
    versions.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    Ok(versions)
}

fn max_version_for_app(store: &CasStore, app: &AppRef) -> Result<u64> {
    let mut max_ver = 0u64;
    for (ver, _) in list_app_versions(store, app)? {
        max_ver = max_ver.max(ver);
    }
    for slot_ref in [app.active_ref(), app.stable_ref(), app.next_ref()] {
        if let Some(leaf) = read_slot_leaf(store, &slot_ref)? {
            if let Some(vr) = parse_versioned_ref(&app.join_rel(&leaf))? {
                if vr.app_name == app.app_name {
                    max_ver = max_ver.max(vr.version);
                }
            }
        }
    }
    Ok(max_ver)
}

/// Return the next version number (`max(existing) + 1`, starting at `1`) for `app` in `cas`.
pub fn next_version_for_app(cas: &Path, app: &AppRef) -> Result<u64> {
    if !cas.join("images/refs").is_dir() {
        return Ok(1);
    }
    let store = CasStore::open_existing(cas)?;
    let _lock = store.lock_shared()?;
    max_version_for_app(&store, app)?
        .checked_add(1)
        .context("version number overflow")
}

/// Resolve an unversioned base ref into the next auto-incremented `[<dir>/]<name>-<N>.cfs`.
pub fn next_version_ref(cas: &Path, base_ref: &str) -> Result<String> {
    let normalized = normalize_ref_name(base_ref);
    if let Some(vr) = parse_versioned_ref(&normalized)? {
        bail!(
            "ref {:?} already includes version -{} (pass an unversioned base ref)",
            base_ref,
            vr.version
        );
    }
    let app = parse_app_ref(&normalized)?;
    let ver = next_version_for_app(cas, &app)?;
    Ok(app.version_ref(ver))
}

/// Choose the destination ref for `pull --next`, auto-incrementing `<name>-<N>.cfs` when
/// the target ref does not already end in `-<N>`.
pub fn resolve_next_pull_dest(
    cas: &Path,
    dest_image: Option<String>,
    default_source_ref: &str,
) -> Result<Option<String>> {
    let base_ref = match &dest_image {
        Some(d) => normalize_ref_name(d),
        None => normalize_ref_name(default_source_ref),
    };
    if parse_versioned_ref(&base_ref)?.is_some() {
        return Ok(dest_image.map(|_| base_ref));
    }
    Ok(Some(next_version_ref(cas, &base_ref)?))
}

fn set_active_ref_alias_locked(store: &CasStore, app: &AppRef, version_leaf: &str) -> Result<()> {
    let dir_path = dir_in_refs(store, app);
    let active_link = format!("{}.cfs", app.app_name);
    write_ref_symlink(&dir_path, &active_link, version_leaf)?;
    remove_existing_sigs(&dir_path.join(&active_link))?;
    Ok(())
}

/// Point the active `<name>.cfs` alias at a concrete `version_leaf` (`<name>-<N>.cfs`) and
/// remove stale sidecars directly attached to the alias link name.
pub fn set_active_ref_alias(cas: &Path, app: &AppRef, version_leaf: &str) -> Result<()> {
    let store = CasStore::open_existing(cas)?;
    let _lock = store.lock_exclusive()?;
    set_active_ref_alias_locked(&store, app, version_leaf)
}

/// Snapshot an unversioned CAS ref as an auto-incremented `<name>-<N>.cfs`, sign it,
/// and point `<name>.cfs` at `<name>-<N>.cfs` (clearing stale sidecars on `<name>.cfs`).
pub fn publish_versioned_signed_ref(
    cas: &Path,
    target: &str,
    opts: &SignOptions,
) -> Result<SignReport> {
    let store = CasStore::open_existing(cas)?;
    let _lock = store.lock_exclusive()?;
    let resolved = store.resolve_ref_name(target)?.with_context(|| {
        format!(
            "composefs ref {:?} not found under {:?}/images/refs (expected a CAS ref with `--versioned`)",
            target, cas
        )
    })?;
    if let Some(vr) = parse_versioned_ref(&resolved)? {
        bail!(
            "ref {:?} already includes version -{} (omit `--versioned` to sign it directly)",
            resolved,
            vr.version
        );
    }
    let app = parse_app_ref(&resolved)?;
    let opened = store
        .open_ref_bundle(&resolved)?
        .with_context(|| format!("composefs ref {:?} not found in CAS", resolved))?;
    let digest_hex = hex::encode(opened.bundle.digest);
    ensure!(
        store.root().join("images").join(&digest_hex).exists(),
        "backing image images/{digest_hex} missing for ref {:?}",
        resolved
    );

    let next_ver = max_version_for_app(&store, &app)?
        .checked_add(1)
        .context("version number overflow")?;
    let ver_ref = app.version_ref(next_ver);
    let ver_leaf = format!("{}-{}.cfs", app.app_name, next_ver);
    let segments = validate_ref_name(&ver_ref)?.len();
    let rel_image_target = format!("{}{}", "../".repeat(segments), digest_hex);

    let dir_path = dir_in_refs(&store, &app);
    write_ref_symlink(&dir_path, &ver_leaf, &rel_image_target)?;
    let ver_path = dir_path.join(&ver_leaf);
    let report = match sign_digest_sidecars(&ver_path, &opened.bundle.digest, opts) {
        Ok(rep) => rep,
        Err(err) => {
            let _ = fs::remove_file(&ver_path);
            return Err(err);
        }
    };
    set_active_ref_alias_locked(&store, &app, &ver_leaf)?;
    Ok(report)
}

fn leaf_component(ref_name: &str) -> Result<String> {
    let leaf = Path::new(ref_name)
        .file_name()
        .and_then(|n| n.to_str())
        .with_context(|| format!("resolved ref leaf is not UTF-8: {:?}", ref_name))?;
    Ok(leaf.to_owned())
}

fn check_monotonic_against_slot(
    candidate_ver: u64,
    slot_label: &str,
    slot_leaf: Option<&str>,
    app: &AppRef,
) -> Result<()> {
    let Some(cur_leaf) = slot_leaf else {
        return Ok(());
    };
    if let Some(cur) = parse_versioned_ref(&app.join_rel(cur_leaf))? {
        ensure!(
            candidate_ver >= cur.version,
            "refusing downgrade for {} ({}): current ref {} is v{}, candidate is v{}",
            app.stem(),
            slot_label,
            cur_leaf,
            cur.version,
            candidate_ver
        );
    }
    Ok(())
}

fn resolve_target_info(store: &CasStore, app: &AppRef, slot_ref: &str) -> Result<SlotTarget> {
    let Some(opened) = store.open_ref_bundle(slot_ref)? else {
        return Ok(SlotTarget::default());
    };
    let leaf = leaf_component(&opened.leaf_ref)?;
    let rel = app.join_rel(&leaf);
    let version = parse_versioned_ref(&rel)?.map(|v| v.version);
    let erofs_digest = Some(hex::encode(opened.bundle.digest));
    let mountpoint = version.map(|v| app.version_mountpoint(v));
    #[cfg(feature = "mount")]
    let mounted = match &mountpoint {
        Some(mp) => is_composefs_mounted_at(mp).unwrap_or(false),
        None => is_composefs_mounted_at(&app.active_mountpoint()).unwrap_or(false),
    };
    #[cfg(not(feature = "mount"))]
    let mounted = false;

    Ok(SlotTarget {
        leaf: Some(leaf),
        version,
        erofs_digest,
        mountpoint,
        mounted,
    })
}

/// Atomically point `<name>-next.cfs` at a pulled versioned ref `<name>-<N>.cfs`,
/// enforcing non-decreasing `-<N>` against the current active and staged refs.
pub fn stage_next_slot(cas: &Path, ref_name: &str) -> Result<SlotStatus> {
    let parsed = parse_versioned_ref(ref_name)?.with_context(|| {
        format!(
            "cannot stage --next: ref {:?} is not versioned (`[<dir>/]<name>-<N>.cfs`)",
            ref_name
        )
    })?;
    let store = CasStore::open_existing(cas)?;
    let _lock = store.lock_exclusive()?;
    let resolved = store
        .resolve_ref_name(&parsed.full_ref)?
        .with_context(|| format!("versioned ref {:?} not found in CAS", parsed.full_ref))?;
    let app = AppRef {
        dir: parsed.dir.clone(),
        app_name: parsed.app_name.clone(),
    };
    let active_leaf = read_slot_leaf(&store, &app.active_ref())?;
    check_monotonic_against_slot(parsed.version, "active", active_leaf.as_deref(), &app)?;
    let next_leaf = read_slot_leaf(&store, &app.next_ref())?;
    check_monotonic_against_slot(parsed.version, "next", next_leaf.as_deref(), &app)?;

    let dir_path = dir_in_refs(&store, &app);
    let target_leaf = leaf_component(&resolved)?;
    let next_link = format!("{}-next.cfs", app.app_name);
    write_ref_symlink(&dir_path, &next_link, &target_leaf)?;
    drop(_lock);
    slot_status(cas, &app)
}

/// Inspect active, stable, and next slot pointers and retained versions for an app.
pub fn slot_status(cas: &Path, app: &AppRef) -> Result<SlotStatus> {
    let store = CasStore::open_existing(cas)?;
    let _lock = store.lock_shared()?;
    Ok(SlotStatus {
        app: app.clone(),
        active: resolve_target_info(&store, app, &app.active_ref())?,
        stable: resolve_target_info(&store, app, &app.stable_ref())?,
        next: resolve_target_info(&store, app, &app.next_ref())?,
        versions: list_app_versions(&store, app)?,
    })
}

/// Discover all applications with versioned or slotted refs under `<cas>/images/refs`.
pub fn list_slot_apps(cas: &Path) -> Result<Vec<AppRef>> {
    let store = CasStore::open_existing(cas)?;
    let _lock = store.lock_shared()?;
    let refs_dir = store.root().join("images/refs");
    let mut apps = BTreeSet::new();
    collect_apps_recursive(&store, &refs_dir, "", &mut apps)?;
    Ok(apps.into_iter().collect())
}

fn collect_apps_recursive(
    store: &CasStore,
    dir: &Path,
    prefix: &str,
    apps: &mut BTreeSet<AppRef>,
) -> Result<()> {
    let entries = match fs::read_dir(dir) {
        Ok(it) => it,
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return Ok(());
        }
        Err(e) => return Err(e).with_context(|| format!("reading {:?}", dir)),
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        let rel = if prefix.is_empty() {
            name_str.to_owned()
        } else {
            format!("{prefix}/{name_str}")
        };
        if meta.is_dir() {
            collect_apps_recursive(store, &path, &rel, apps)?;
            continue;
        }
        if !name_str.ends_with(".cfs") && !name_str.ends_with(".erofs") {
            continue;
        }
        let dir_opt = (!prefix.is_empty()).then(|| prefix.to_owned());
        let (stem, _) = split_ext(name_str);
        if let Some(base) = stem.strip_suffix("-stable").or_else(|| stem.strip_suffix("-next")) {
            if !base.is_empty() {
                apps.insert(AppRef {
                    dir: dir_opt,
                    app_name: base.to_owned(),
                });
            }
            continue;
        }
        if let Ok(Some(vr)) = parse_versioned_ref(&rel) {
            apps.insert(AppRef {
                dir: vr.dir,
                app_name: vr.app_name,
            });
            continue;
        }
        if meta.file_type().is_symlink() {
            if let Ok(leaf_ref) = store.resolve_leaf_ref(&rel) {
                if let Ok(Some(vr)) = parse_versioned_ref(&leaf_ref) {
                    apps.insert(AppRef {
                        dir: vr.dir,
                        app_name: vr.app_name,
                    });
                }
            }
        }
    }
    Ok(())
}

#[cfg(feature = "mount")]
fn replace_mount_symlink(dir: &Path, name: &str, target: &str) -> Result<()> {
    replace_abs_or_rel_symlink(dir, name, Path::new(target))
}

fn replace_abs_or_rel_symlink(dir: &Path, name: &str, target: &Path) -> Result<()> {
    fs::create_dir_all(dir).with_context(|| format!("creating mount dir {:?}", dir))?;
    let link_path = dir.join(name);
    if let Ok(meta) = fs::symlink_metadata(&link_path) {
        if !meta.file_type().is_symlink() {
            bail!(
                "refusing to replace non-symlink path {:?} with slot symlink",
                link_path
            );
        }
    }
    let dirfd = open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening mount dir {:?}", dir))?;
    replace_symlinkat(target, &dirfd, Path::new(name))
        .with_context(|| format!("updating mount symlink {:?} -> {:?}", link_path, target))
}

/// Apply Option B host `/opt/<name>` symlinks declared under top-level `opt/` of `erofs`,
/// pointing into `active_mount` (for `opt/<name> -> ..`) or `active_mount/opt/<name>`.
///
/// Never replaces existing non-symlink paths: skips them with a warning when `skip_non_symlink`
/// is true (used by `slot mount-all`), or returns an error when false.
pub fn apply_opt_links_in(
    opt_root: &Path,
    active_mount: &Path,
    erofs: &[u8],
    skip_non_symlink: bool,
) -> Result<Vec<PathBuf>> {
    let specs = detect_opt_links(erofs)?;
    if specs.is_empty() {
        return Ok(Vec::new());
    }
    let mut created = Vec::with_capacity(specs.len());
    for spec in specs {
        let target = match spec.target {
            OptLinkTarget::MountRoot => active_mount.to_path_buf(),
            OptLinkTarget::OptSubdir(sub) => active_mount.join("opt").join(sub),
        };
        let link_path = opt_root.join(&spec.name);
        if let Ok(meta) = fs::symlink_metadata(&link_path) {
            if !meta.file_type().is_symlink() {
                if skip_non_symlink {
                    eprintln!(
                        "cfs-sync: warning: skipping /opt link {:?} (existing path is not a symlink)",
                        link_path
                    );
                    continue;
                }
                bail!(
                    "refusing to replace non-symlink path {:?} with /opt symlink",
                    link_path
                );
            }
        }
        replace_abs_or_rel_symlink(opt_root, &spec.name, &target)?;
        created.push(link_path);
    }
    Ok(created)
}

#[cfg(feature = "mount")]
fn remove_symlink_if_exists(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                fs::remove_file(path)
                    .with_context(|| format!("removing symlink {:?}", path))?;
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("statting {:?}", path)),
    }
    Ok(())
}

#[cfg(feature = "mount")]
fn ensure_version_mounted(
    cas: &Path,
    app: &AppRef,
    leaf: &str,
    opts_restricted: bool,
    require_verity: bool,
    verify: &VerifyConfig,
    mounted_paths: &mut Vec<PathBuf>,
) -> Result<Option<(String, PathBuf)>> {
    let rel_ref = app.join_rel(leaf);
    let Some(vr) = parse_versioned_ref(&rel_ref)? else {
        return Ok(None);
    };
    let mp = app.version_mountpoint(vr.version);
    if !is_composefs_mounted_at(&mp)? {
        let rep = mount_image(&MountOptions {
            cas: cas.to_path_buf(),
            name: rel_ref,
            mountpoint: Some(mp.clone()),
            restricted: opts_restricted,
            require_verity,
            verify: verify.clone(),
        })?;
        mounted_paths.push(rep.mountpoint);
    }
    let leaf_stem = format!("{}-{}", vr.app_name, vr.version);
    Ok(Some((leaf_stem, mp)))
}

#[cfg(feature = "mount")]
fn update_optional_mnt_shortcut(app: &AppRef, active_mp: &Path, link_mnt: bool) -> Result<()> {
    if !link_mnt || app.dir.is_none() {
        return Ok(());
    }
    let mnt_root = Path::new("/mnt");
    let rel_target = active_mp.strip_prefix(mnt_root).unwrap_or(active_mp);
    replace_abs_or_rel_symlink(mnt_root, &app.app_name, rel_target)
}

#[cfg(feature = "mount")]
#[allow(clippy::too_many_arguments)]
fn reconcile_slot_mounts(
    store: &CasStore,
    app: &AppRef,
    restricted: bool,
    require_verity: bool,
    verify: &VerifyConfig,
    link_mnt: bool,
    opt_link_policy: Option<(&[u8], bool)>,
    active_override_leaf: Option<&str>,
    stable_override_leaf: Option<&str>,
) -> Result<(Vec<PathBuf>, Option<PathBuf>, Vec<PathBuf>)> {
    let mut mounted_paths = Vec::new();
    let dir_path = dir_in_refs(store, app);

    let active_leaf = match active_override_leaf {
        Some(l) => Some(l.to_owned()),
        None => read_slot_leaf(store, &app.active_ref())?,
    };
    let stable_leaf = match stable_override_leaf {
        Some(l) => Some(l.to_owned()),
        None => read_slot_leaf(store, &app.stable_ref())?,
    };
    let next_leaf = read_slot_leaf(store, &app.next_ref())?;
    let mount_dir = app.mount_dir();
    let _ = fs::create_dir_all(&mount_dir);

    if let Some(stable) = &stable_leaf {
        if let Some((stem, _)) = ensure_version_mounted(
            store.root(),
            app,
            stable,
            restricted,
            require_verity,
            verify,
            &mut mounted_paths,
        )? {
            replace_mount_symlink(&mount_dir, &format!("{}-stable", app.app_name), &stem)?;
        }
    } else if read_slot_target_raw(&dir_path, &format!("{}-stable.cfs", app.app_name))?.is_none() {
        remove_symlink_if_exists(&app.stable_mountpoint())?;
    }

    if let Some(next) = &next_leaf {
        if let Some((stem, _)) = ensure_version_mounted(
            store.root(),
            app,
            next,
            restricted,
            require_verity,
            verify,
            &mut mounted_paths,
        )? {
            replace_mount_symlink(&mount_dir, &format!("{}-next", app.app_name), &stem)?;
        }
    } else {
        remove_symlink_if_exists(&app.next_mountpoint())?;
    }

    let mut active_mp = None;
    let mut opt_links = Vec::new();
    if let Some(active) = &active_leaf {
        if let Some((stem, mp)) = ensure_version_mounted(
            store.root(),
            app,
            active,
            restricted,
            require_verity,
            verify,
            &mut mounted_paths,
        )? {
            replace_mount_symlink(&mount_dir, &app.app_name, &stem)?;
            let symlink_active = app.active_mountpoint();
            update_optional_mnt_shortcut(app, &symlink_active, link_mnt)?;
            if let Some((erofs, skip_non_symlink)) = opt_link_policy {
                opt_links = apply_opt_links_in(
                    Path::new("/opt"),
                    &symlink_active,
                    erofs,
                    skip_non_symlink,
                )?;
            }
            let _ = mp;
            active_mp = Some(symlink_active);
        }
    }

    Ok((mounted_paths, active_mp, opt_links))
}

#[cfg(not(feature = "mount"))]
#[allow(clippy::too_many_arguments)]
fn reconcile_slot_mounts(
    _store: &CasStore,
    _app: &AppRef,
    _restricted: bool,
    _require_verity: bool,
    _verify: &VerifyConfig,
    _link_mnt: bool,
    _opt_link_policy: Option<(&[u8], bool)>,
    _active_override_leaf: Option<&str>,
    _stable_override_leaf: Option<&str>,
) -> Result<(Vec<PathBuf>, Option<PathBuf>, Vec<PathBuf>)> {
    bail!("mount operations require `cfs-cas` built with the `mount` feature")
}

/// Verify `<name>-next.cfs` and atomically switch active `<name>.cfs` to `next`,
/// preserving the previous active ref in `<name>-stable.cfs`.
///
/// Acquires an exclusive lock across read/verify/write, resolves the target leaf
/// once without re-reading symlinks after verification, and enforces non-decreasing
/// `-<N>` versions relative to the current active ref.
pub fn switch_to_next(opts: &SlotActionOptions) -> Result<SlotActionReport> {
    let store = CasStore::open_existing(&opts.cas)?;
    let _lock = store.lock_exclusive()?;
    let next_ref = opts.app.next_ref();
    let opened = store
        .open_ref_bundle(&next_ref)?
        .with_context(|| format!("staged next ref {:?} not found", next_ref))?;
    if opts.verify.is_enabled() {
        verify_bundle(&opts.verify, &opened.bundle)?;
    }

    let next_leaf = leaf_component(&opened.leaf_ref)?;
    let target_version = parse_versioned_ref(&opts.app.join_rel(&next_leaf))?.map(|v| v.version);

    let dir_path = dir_in_refs(&store, &opts.app);
    let active_link = format!("{}.cfs", opts.app.app_name);
    let stable_link = format!("{}-stable.cfs", opts.app.app_name);
    let cur_active_leaf = read_slot_target_raw(&dir_path, &active_link)?
        .filter(|t| !t.starts_with("../"));
    if let Some(next_ver) = target_version {
        check_monotonic_against_slot(next_ver, "active", cur_active_leaf.as_deref(), &opts.app)?;
    }

    // Compute what stable should point to if -stable.cfs does not exist yet.
    let prior_stable_target = if read_slot_leaf(&store, &opts.app.stable_ref())?.is_none() {
        cur_active_leaf.filter(|t| t != &next_leaf)
    } else {
        None
    };

    let (mounted_paths, active_mount, opt_links) = if opts.mount {
        let opt_policy = opts.link_opt.then_some((opened.bundle.erofs.as_slice(), false));
        reconcile_slot_mounts(
            &store,
            &opts.app,
            opts.restricted,
            opts.require_verity,
            &opts.verify,
            opts.link_mnt,
            opt_policy,
            Some(&next_leaf),
            prior_stable_target.as_deref(),
        )?
    } else {
        (Vec::new(), None, Vec::new())
    };

    if let Some(stable_target) = &prior_stable_target {
        write_ref_symlink(&dir_path, &stable_link, stable_target)?;
    }
    write_ref_symlink(&dir_path, &active_link, &next_leaf)?;

    Ok(SlotActionReport {
        app: opts.app.clone(),
        target_leaf: next_leaf,
        target_version,
        erofs_digest: hex::encode(opened.bundle.digest),
        mounted_paths,
        active_mount,
        opt_links,
    })
}

/// Verify `<name>-stable.cfs` and atomically roll active `<name>.cfs` back to `stable`
/// (keeping `<name>-next.cfs` intact for inspection; allows downgrades back to `-stable`).
pub fn rollback_to_stable(opts: &SlotActionOptions) -> Result<SlotActionReport> {
    let store = CasStore::open_existing(&opts.cas)?;
    let _lock = store.lock_exclusive()?;
    let stable_ref = opts.app.stable_ref();
    let opened = store
        .open_ref_bundle(&stable_ref)?
        .with_context(|| format!("stable ref {:?} not found for rollback", stable_ref))?;
    if opts.verify.is_enabled() {
        verify_bundle(&opts.verify, &opened.bundle)?;
    }

    let stable_leaf = leaf_component(&opened.leaf_ref)?;
    let target_version = parse_versioned_ref(&opts.app.join_rel(&stable_leaf))?.map(|v| v.version);

    let (mounted_paths, active_mount, opt_links) = if opts.mount {
        let opt_policy = opts.link_opt.then_some((opened.bundle.erofs.as_slice(), false));
        reconcile_slot_mounts(
            &store,
            &opts.app,
            opts.restricted,
            opts.require_verity,
            &opts.verify,
            opts.link_mnt,
            opt_policy,
            Some(&stable_leaf),
            Some(&stable_leaf),
        )?
    } else {
        (Vec::new(), None, Vec::new())
    };

    let dir_path = dir_in_refs(&store, &opts.app);
    let active_link = format!("{}.cfs", opts.app.app_name);
    write_ref_symlink(&dir_path, &active_link, &stable_leaf)?;

    Ok(SlotActionReport {
        app: opts.app.clone(),
        target_leaf: stable_leaf,
        target_version,
        erofs_digest: hex::encode(opened.bundle.digest),
        mounted_paths,
        active_mount,
        opt_links,
    })
}

/// Verify `<name>.cfs` (active), promote it into `<name>-stable.cfs`, clear `<name>-next.cfs`
/// if it matches active, and prune superseded `<name>-<old>.cfs` refs + sidecars unless `--keep-old`.
pub fn promote_active(opts: &SlotPromoteOptions) -> Result<SlotPromoteReport> {
    let store = CasStore::open_existing(&opts.cas)?;
    let _lock = store.lock_exclusive()?;
    let active_ref = opts.app.active_ref();
    let opened = store
        .open_ref_bundle(&active_ref)?
        .with_context(|| format!("active ref {:?} not found", active_ref))?;
    if opts.verify.is_enabled() {
        verify_bundle(&opts.verify, &opened.bundle)?;
    }

    let active_leaf = leaf_component(&opened.leaf_ref)?;
    let active_version = parse_versioned_ref(&opts.app.join_rel(&active_leaf))?.map(|v| v.version);

    let dir_path = dir_in_refs(&store, &opts.app);
    let stable_link = format!("{}-stable.cfs", opts.app.app_name);
    write_ref_symlink(&dir_path, &stable_link, &active_leaf)?;

    let next_leaf_existing = read_slot_leaf(&store, &opts.app.next_ref())?;
    let mut cleared_next = false;
    let remaining_next_leaf = match &next_leaf_existing {
        Some(nl) if nl == &active_leaf => {
            let next_path = dir_path.join(format!("{}-next.cfs", opts.app.app_name));
            if next_path.symlink_metadata().is_ok() {
                fs::remove_file(&next_path)
                    .with_context(|| format!("removing {:?}", next_path))?;
            }
            cleared_next = true;
            None
        }
        other => other.clone(),
    };

    let all_versions = list_app_versions(&store, &opts.app)?;
    let mut superseded = Vec::new();
    for (ver, leaf) in &all_versions {
        if leaf != &active_leaf && remaining_next_leaf.as_deref() != Some(leaf.as_str()) {
            superseded.push((*ver, leaf.clone()));
        }
    }

    let unmounted_paths = Vec::new();
    #[cfg(feature = "mount")]
    let mut unmounted_paths = unmounted_paths;
    let opt_links = if opts.mount {
        let opt_policy = opts.link_opt.then_some((opened.bundle.erofs.as_slice(), false));
        let (_, _, links) = reconcile_slot_mounts(
            &store,
            &opts.app,
            opts.restricted,
            opts.require_verity,
            &opts.verify,
            opts.link_mnt,
            opt_policy,
            Some(&active_leaf),
            Some(&active_leaf),
        )?;
        #[cfg(feature = "mount")]
        for (old_ver, _) in &superseded {
            let old_mp = opts.app.version_mountpoint(*old_ver);
            if is_composefs_mounted_at(&old_mp)? {
                let target_str = old_mp.to_string_lossy().into_owned();
                umount_image(&target_str, false, true)?;
                unmounted_paths.push(old_mp.clone());
            }
            let _ = fs::remove_dir(&old_mp);
        }
        links
    } else {
        let _ = opts.link_mnt;
        let _ = opts.link_opt;
        let _ = opts.restricted;
        let _ = opts.require_verity;
        Vec::new()
    };

    let mut pruned_refs = Vec::new();
    if !opts.keep_old {
        for (_, old_leaf) in &superseded {
            unlink_ref_and_sidecars(&dir_path, old_leaf)?;
            pruned_refs.push(opts.app.join_rel(old_leaf));
        }
    }

    Ok(SlotPromoteReport {
        app: opts.app.clone(),
        active_leaf,
        active_version,
        erofs_digest: hex::encode(opened.bundle.digest),
        cleared_next,
        pruned_refs,
        unmounted_paths,
        opt_links,
    })
}

fn unlink_ref_and_sidecars(dir_path: &Path, leaf: &str) -> Result<()> {
    let ref_path = dir_path.join(leaf);
    if ref_path.symlink_metadata().is_ok() {
        fs::remove_file(&ref_path)
            .with_context(|| format!("removing superseded ref {:?}", ref_path))?;
    }
    for entry in fs::read_dir(dir_path).with_context(|| format!("reading {:?}", dir_path))? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(suffix) = name_str.strip_prefix(leaf) else {
            continue;
        };
        if is_valid_sidecar_suffix(suffix) {
            let p = entry.path();
            if p.is_file() {
                let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o644));
                fs::remove_file(&p)
                    .with_context(|| format!("removing sidecar {:?}", p))?;
            }
        }
    }
    Ok(())
}

/// Discover every slotted app under `<cas>/images/refs` and idempotently verify &
/// mount its `active`, `stable`, and `next` releases + slot symlinks.
#[cfg(feature = "mount")]
pub fn mount_all_slots(opts: &MountAllOptions) -> Result<Vec<SlotActionReport>> {
    let apps = list_slot_apps(&opts.cas)?;
    let store = CasStore::open_existing(&opts.cas)?;
    let mut reports = Vec::new();
    for app in apps {
        let _lock = store.lock_exclusive()?;
        let Some(opened) = store.open_ref_bundle(&app.active_ref())? else {
            continue;
        };
        if opts.verify.is_enabled() {
            verify_bundle(&opts.verify, &opened.bundle)?;
        }
        let active_leaf = leaf_component(&opened.leaf_ref)?;
        let active_version = parse_versioned_ref(&app.join_rel(&active_leaf))?.map(|v| v.version);
        let stable_leaf = read_slot_leaf(&store, &app.stable_ref())?;
        let opt_policy = opts.link_opt.then_some((opened.bundle.erofs.as_slice(), true));
        let (mounted_paths, active_mount, opt_links) = reconcile_slot_mounts(
            &store,
            &app,
            opts.restricted,
            opts.require_verity,
            &opts.verify,
            opts.link_mnt,
            opt_policy,
            Some(&active_leaf),
            stable_leaf.as_deref(),
        )?;
        reports.push(SlotActionReport {
            app,
            target_leaf: active_leaf,
            target_version: active_version,
            erofs_digest: hex::encode(opened.bundle.digest),
            mounted_paths,
            active_mount,
            opt_links,
        });
    }
    Ok(reports)
}

#[cfg(not(feature = "mount"))]
pub fn mount_all_slots(_opts: &MountAllOptions) -> Result<Vec<SlotActionReport>> {
    bail!("mount_all_slots requires `cfs-cas` built with the `mount` feature")
}

/// Format [`SlotStatus`] list as JSON without requiring `serde_json`.
pub fn format_slot_status_json(statuses: &[SlotStatus]) -> String {
    fn json_escape(s: &str) -> String {
        let mut out = String::with_capacity(s.len() + 2);
        out.push('"');
        for ch in s.chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    out.push_str(&format!("\\u{:04x}", c as u32));
                }
                c => out.push(c),
            }
        }
        out.push('"');
        out
    }
    fn opt_str(v: Option<&str>) -> String {
        match v {
            Some(s) => json_escape(s),
            None => "null".to_owned(),
        }
    }
    fn opt_u64(v: Option<u64>) -> String {
        match v {
            Some(n) => n.to_string(),
            None => "null".to_owned(),
        }
    }
    fn target_json(t: &SlotTarget) -> String {
        let mp = t.mountpoint.as_ref().map(|p| p.to_string_lossy().into_owned());
        format!(
            "{{\"leaf\":{},\"version\":{},\"digest\":{},\"mountpoint\":{},\"mounted\":{}}}",
            opt_str(t.leaf.as_deref()),
            opt_u64(t.version),
            opt_str(t.erofs_digest.as_deref()),
            opt_str(mp.as_deref()),
            t.mounted
        )
    }

    let mut out = String::from("[\n");
    for (idx, st) in statuses.iter().enumerate() {
        let vers: Vec<String> = st
            .versions
            .iter()
            .map(|(v, leaf)| format!("{{\"version\":{v},\"leaf\":{}}}", json_escape(leaf)))
            .collect();
        out.push_str(&format!(
            "  {{\"app\":{},\"dir\":{},\"name\":{},\"active\":{},\"stable\":{},\"next\":{},\"versions\":[{}]}}",
            json_escape(&st.app.stem()),
            opt_str(st.app.dir.as_deref()),
            json_escape(&st.app.app_name),
            target_json(&st.active),
            target_json(&st.stable),
            target_json(&st.next),
            vers.join(",")
        ));
        if idx + 1 < statuses.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push(']');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sign::{sign_ref_in_cas, SignOptions};
    use ed25519_dalek::SigningKey;
    use fs_verity::compute_verity_sha256 as compute_verity;
    use rand::rngs::OsRng;
    use std::os::unix::fs::symlink;

    fn add_signed_version(
        cas: &Path,
        ref_name: &str,
        payload: &[u8],
        key_path: &Path,
    ) -> String {
        let refs_dir = cas.join("images/refs");
        let ref_path = refs_dir.join(ref_name);
        fs::create_dir_all(ref_path.parent().unwrap()).unwrap();
        let digest = compute_verity(payload);
        let hex_digest = hex::encode(digest);
        let images_dir = cas.join("images");
        fs::create_dir_all(&images_dir).unwrap();
        fs::write(images_dir.join(&hex_digest), payload).unwrap();

        let depth = validate_ref_segments(split_ext(ref_name).0, 4).unwrap().len();
        let target = format!("{}{hex_digest}", "../".repeat(depth));
        if ref_path.symlink_metadata().is_ok() {
            fs::remove_file(&ref_path).unwrap();
        }
        symlink(&target, &ref_path).unwrap();
        sign_ref_in_cas(
            cas,
            ref_name,
            &SignOptions {
                ed25519_key: Some(key_path.to_path_buf()),
                ..Default::default()
            },
        )
        .unwrap();
        hex_digest
    }

    #[test]
    fn parses_versioned_and_app_refs() {
        let vr = parse_versioned_ref("costinm/ssh-mesh/ssh-mesh-1.cfs")
            .unwrap()
            .unwrap();
        assert_eq!(vr.dir.as_deref(), Some("costinm/ssh-mesh"));
        assert_eq!(vr.app_name, "ssh-mesh");
        assert_eq!(vr.version, 1);
        assert_eq!(vr.full_ref, "costinm/ssh-mesh/ssh-mesh-1.cfs");

        let kv = parse_versioned_ref("costinm/initos/kernel-vm-42")
            .unwrap()
            .unwrap();
        assert_eq!(kv.app_name, "kernel-vm");
        assert_eq!(kv.version, 42);
        assert_eq!(kv.full_ref, "costinm/initos/kernel-vm-42.cfs");

        assert!(parse_versioned_ref("costinm/ssh-mesh/ssh-mesh.cfs")
            .unwrap()
            .is_none());
        assert!(parse_versioned_ref("costinm/ssh-mesh/ssh-mesh-stable-1.cfs").is_err());
        assert!(parse_versioned_ref("costinm/ssh-mesh/ssh-mesh-next-1.cfs").is_err());

        let app = parse_app_ref("costinm/ssh-mesh/ssh-mesh.cfs").unwrap();
        assert_eq!(app.stem(), "costinm/ssh-mesh/ssh-mesh");
        assert_eq!(app.active_ref(), "costinm/ssh-mesh/ssh-mesh.cfs");
        assert_eq!(app.stable_ref(), "costinm/ssh-mesh/ssh-mesh-stable.cfs");
        assert_eq!(app.next_ref(), "costinm/ssh-mesh/ssh-mesh-next.cfs");
        assert_eq!(
            app.version_mountpoint(3),
            PathBuf::from("/mnt/cfs/costinm/ssh-mesh/ssh-mesh-3")
        );

        let flat = parse_app_ref("app").unwrap();
        assert_eq!(flat.version_mountpoint(2), PathBuf::from("/mnt/app-2"));

        assert!(parse_app_ref("costinm/ssh-mesh/ssh-mesh-stable").is_err());
        assert!(parse_app_ref("costinm/ssh-mesh/ssh-mesh-next.cfs").is_err());
    }

    #[test]
    fn signed_ab_slot_lifecycle_and_tamper_rejection() {
        let tmp = tempfile::tempdir().unwrap();
        let cas = tmp.path().join("cas");
        CasStore::open_or_create(&cas).unwrap();

        let signing = SigningKey::generate(&mut OsRng);
        let key_path = tmp.path().join("signer.key");
        fs::write(&key_path, signing.to_bytes()).unwrap();
        let pub_raw = signing.verifying_key().to_bytes();
        let key_id = cfs_sig::verify::public_key_id(&pub_raw);
        let trust_dir = cas.join("trust");
        fs::create_dir_all(&trust_dir).unwrap();
        fs::write(trust_dir.join(&key_id), pub_raw).unwrap();
        let verify = VerifyConfig::for_dir(&trust_dir);

        let d1 = add_signed_version(
            &cas,
            "costinm/ssh-mesh/ssh-mesh-1.cfs",
            b"erofs-v1-image-bytes",
            &key_path,
        );
        let app = parse_app_ref("costinm/ssh-mesh/ssh-mesh").unwrap();

        let st = stage_next_slot(&cas, "costinm/ssh-mesh/ssh-mesh-1.cfs").unwrap();
        assert_eq!(st.next.version, Some(1));
        assert!(st.active.version.is_none());

        let sw1 = switch_to_next(&SlotActionOptions {
            cas: cas.clone(),
            app: app.clone(),
            verify: verify.clone(),
            mount: false,
            link_mnt: false,
            link_opt: false,
            restricted: false,
            require_verity: false,
        })
        .unwrap();
        assert_eq!(sw1.target_version, Some(1));
        assert_eq!(sw1.erofs_digest, d1);

        let p1 = promote_active(&SlotPromoteOptions {
            cas: cas.clone(),
            app: app.clone(),
            verify: verify.clone(),
            mount: false,
            link_mnt: false,
            link_opt: false,
            keep_old: false,
            restricted: false,
            require_verity: false,
        })
        .unwrap();
        assert!(p1.cleared_next);
        assert!(p1.pruned_refs.is_empty());

        let _d2 = add_signed_version(
            &cas,
            "costinm/ssh-mesh/ssh-mesh-2.cfs",
            b"erofs-v2-image-bytes",
            &key_path,
        );
        stage_next_slot(&cas, "costinm/ssh-mesh/ssh-mesh-2.cfs").unwrap();
        switch_to_next(&SlotActionOptions {
            cas: cas.clone(),
            app: app.clone(),
            verify: verify.clone(),
            mount: false,
            link_mnt: false,
            link_opt: false,
            restricted: false,
            require_verity: false,
        })
        .unwrap();

        // Staging v3 in -next must NOT disturb active v2 or stable v1.
        let _d3 = add_signed_version(
            &cas,
            "costinm/ssh-mesh/ssh-mesh-3.cfs",
            b"erofs-v3-image-bytes",
            &key_path,
        );
        let st_mid = stage_next_slot(&cas, "costinm/ssh-mesh/ssh-mesh-3.cfs").unwrap();
        assert_eq!(st_mid.active.version, Some(2));
        assert_eq!(st_mid.stable.version, Some(1));
        assert_eq!(st_mid.next.version, Some(3));

        // Monotonic -<N> guard: stage_next_slot refuses downgrading below staged next (v3) or active (v1).
        assert!(
            stage_next_slot(&cas, "costinm/ssh-mesh/ssh-mesh-2.cfs").is_err(),
            "stage_next_slot must reject downgrade below current -next v3"
        );
        // Rollback reverts active -> v1 (stable) while leaving v3 staged in next.
        let rb = rollback_to_stable(&SlotActionOptions {
            cas: cas.clone(),
            app: app.clone(),
            verify: verify.clone(),
            mount: false,
            link_mnt: false,
            link_opt: false,
            restricted: false,
            require_verity: false,
        })
        .unwrap();
        assert_eq!(rb.target_version, Some(1));
        let st_rb = slot_status(&cas, &app).unwrap();
        assert_eq!(st_rb.active.version, Some(1));
        assert_eq!(st_rb.stable.version, Some(1));
        assert_eq!(st_rb.next.version, Some(3));

        // Bad/wrong-key v4 staged into next must be rejected BEFORE changing active.
        let bad_key = SigningKey::generate(&mut OsRng);
        let bad_key_path = tmp.path().join("bad.key");
        fs::write(&bad_key_path, bad_key.to_bytes()).unwrap();
        add_signed_version(
            &cas,
            "costinm/ssh-mesh/ssh-mesh-4.cfs",
            b"erofs-v4-untrusted",
            &bad_key_path,
        );
        stage_next_slot(&cas, "costinm/ssh-mesh/ssh-mesh-4.cfs").unwrap();
        assert!(switch_to_next(&SlotActionOptions {
            cas: cas.clone(),
            app: app.clone(),
            verify: verify.clone(),
            mount: false,
            link_mnt: false,
            link_opt: false,
            restricted: false,
            require_verity: false,
        })
        .is_err());
        assert_eq!(slot_status(&cas, &app).unwrap().active.version, Some(1));

        // Re-staging v3 after v4 is rejected by monotonic guard (3 < 4), while valid v5 succeeds.
        assert!(stage_next_slot(&cas, "costinm/ssh-mesh/ssh-mesh-3.cfs").is_err());
        let _d5 = add_signed_version(
            &cas,
            "costinm/ssh-mesh/ssh-mesh-5.cfs",
            b"erofs-v5-image-bytes",
            &key_path,
        );
        stage_next_slot(&cas, "costinm/ssh-mesh/ssh-mesh-5.cfs").unwrap();
        switch_to_next(&SlotActionOptions {
            cas: cas.clone(),
            app: app.clone(),
            verify: verify.clone(),
            mount: false,
            link_mnt: false,
            link_opt: false,
            restricted: false,
            require_verity: false,
        })
        .unwrap();

        // Direct -next symlink rewrite to v2 (< active v5) must be rejected by switch_to_next.
        let dir = cas.join("images/refs/costinm/ssh-mesh");
        write_ref_symlink(&dir, "ssh-mesh-next.cfs", "ssh-mesh-2.cfs").unwrap();
        assert!(
            switch_to_next(&SlotActionOptions {
                cas: cas.clone(),
                app: app.clone(),
                verify: verify.clone(),
                mount: false,
                link_mnt: false,
                link_opt: false,
                restricted: false,
                require_verity: false,
            })
            .is_err(),
            "switch_to_next must reject downgrade below active v5"
        );
        assert!(stage_next_slot(&cas, "costinm/ssh-mesh/ssh-mesh-3.cfs").is_err());

        // Restore -next to active v5, promote, and prune superseded v1..v4 refs + sidecars.
        stage_next_slot(&cas, "costinm/ssh-mesh/ssh-mesh-5.cfs").unwrap();
        let promoted = promote_active(&SlotPromoteOptions {
            cas: cas.clone(),
            app: app.clone(),
            verify,
            mount: false,
            link_mnt: false,
            link_opt: false,
            keep_old: false,
            restricted: false,
            require_verity: false,
        })
        .unwrap();
        assert_eq!(promoted.active_version, Some(5));
        assert!(promoted.cleared_next);
        assert_eq!(
            promoted.pruned_refs,
            vec![
                "costinm/ssh-mesh/ssh-mesh-1.cfs",
                "costinm/ssh-mesh/ssh-mesh-2.cfs",
                "costinm/ssh-mesh/ssh-mesh-3.cfs",
                "costinm/ssh-mesh/ssh-mesh-4.cfs",
            ]
        );
        assert!(!dir.join("ssh-mesh-1.cfs").exists());
        assert!(!dir.join(format!("ssh-mesh-1.cfs.{key_id}.sig")).exists());
        assert!(dir.join(format!("ssh-mesh-5.cfs.{key_id}.sig")).is_file());
        assert_eq!(list_slot_apps(&cas).unwrap(), vec![app.clone()]);
        let json = format_slot_status_json(&[slot_status(&cas, &app).unwrap()]);
        assert!(json.contains("\"version\":5"));
    }

    #[test]
    fn auto_version_increments_and_publishes_signed_refs() {
        let tmp = tempfile::tempdir().unwrap();
        let cas = tmp.path().join("cas");
        assert_eq!(next_version_ref(&cas, "app").unwrap(), "app-1.cfs");
        assert_eq!(
            next_version_ref(&cas, "costinm/ssh-mesh/ssh-mesh").unwrap(),
            "costinm/ssh-mesh/ssh-mesh-1.cfs"
        );

        CasStore::open_or_create(&cas).unwrap();
        let builder_key = tmp.path().join("builder.key");
        let prod_key = tmp.path().join("prod.key");
        let builder_sk = SigningKey::generate(&mut OsRng);
        let prod_sk = SigningKey::generate(&mut OsRng);
        let builder_kid = cfs_sig::verify::public_key_id(&builder_sk.verifying_key().to_bytes());
        let prod_kid = cfs_sig::verify::public_key_id(&prod_sk.verifying_key().to_bytes());
        fs::write(&builder_key, builder_sk.to_bytes()).unwrap();
        fs::write(&prod_key, prod_sk.to_bytes()).unwrap();

        let store = CasStore::open_existing(&cas).unwrap();
        let img1 = b"erofs-unversioned-v1";
        let bundle1 = crate::store::RefBundle {
            digest: compute_verity(img1),
            erofs: img1.to_vec(),
            sidecars: vec![],
        };
        store
            .commit_ref_and_sidecars(
                "app.cfs",
                &bundle1,
                crate::store::ObjectWriteMode::VerifyDigestOnly,
            )
            .unwrap();
        sign_ref_in_cas(
            &cas,
            "app.cfs",
            &SignOptions {
                ed25519_key: Some(builder_key.clone()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(cas.join(format!("images/refs/app.cfs.{builder_kid}.sig")).exists());

        let rep1 = publish_versioned_signed_ref(
            &cas,
            "app",
            &SignOptions {
                ed25519_key: Some(prod_key.clone()),
                replace_sigs: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(rep1.image_path.ends_with("app-1.cfs"));
        assert!(!cas.join(format!("images/refs/app.cfs.{builder_kid}.sig")).exists());
        assert!(cas.join(format!("images/refs/app-1.cfs.{prod_kid}.sig")).is_file());
        assert_eq!(
            fs::read_link(cas.join("images/refs/app.cfs")).unwrap(),
            Path::new("app-1.cfs")
        );

        // Unversioned rebuild overwrites app.cfs symlink, then --versioned sign advances to app-2.cfs.
        let img2 = b"erofs-unversioned-v2";
        let bundle2 = crate::store::RefBundle {
            digest: compute_verity(img2),
            erofs: img2.to_vec(),
            sidecars: vec![],
        };
        store
            .commit_ref_and_sidecars(
                "app.cfs",
                &bundle2,
                crate::store::ObjectWriteMode::VerifyDigestOnly,
            )
            .unwrap();
        assert_eq!(next_version_ref(&cas, "app").unwrap(), "app-2.cfs");

        let rep2 = publish_versioned_signed_ref(
            &cas,
            "app",
            &SignOptions {
                ed25519_key: Some(prod_key),
                replace_sigs: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(rep2.image_path.ends_with("app-2.cfs"));
        assert!(cas.join(format!("images/refs/app-2.cfs.{prod_kid}.sig")).is_file());
        assert_eq!(
            fs::read_link(cas.join("images/refs/app.cfs")).unwrap(),
            Path::new("app-2.cfs")
        );

        // Unversioned active ref transitioning directly to pull --next + slot switch must succeed.
        let direct_app = parse_app_ref("direct-app").unwrap();
        let d_raw = b"erofs-direct-active";
        store
            .commit_ref_and_sidecars(
                "direct-app.cfs",
                &crate::store::RefBundle {
                    digest: compute_verity(d_raw),
                    erofs: d_raw.to_vec(),
                    sidecars: vec![],
                },
                crate::store::ObjectWriteMode::VerifyDigestOnly,
            )
            .unwrap();
        let next_dest = resolve_next_pull_dest(&cas, None, "direct-app.cfs")
            .unwrap()
            .unwrap();
        assert_eq!(next_dest, "direct-app-1.cfs");
        add_signed_version(&cas, &next_dest, b"erofs-slotted-v1", &builder_key);
        stage_next_slot(&cas, &next_dest).unwrap();
        let sw = switch_to_next(&SlotActionOptions {
            cas: cas.clone(),
            app: direct_app,
            verify: VerifyConfig::default(),
            mount: false,
            link_mnt: false,
            link_opt: false,
            restricted: false,
            require_verity: false,
        })
        .unwrap();
        assert_eq!(sw.target_version, Some(1));
        assert!(!cas.join("images/refs/direct-app-stable.cfs").exists());
    }

    #[test]
    fn apply_opt_links_creates_replaces_skips_and_protects_dirs() {
        use composefs::erofs::writer::{
            mkfs_erofs_with_options, ErofsOptions, RedirectMode, ValidatedFileSystem,
        };
        use composefs::fsverity::Sha256HashValue;
        use composefs::generic_tree::{Directory, Inode, Leaf, LeafContent, LeafId, Stat};
        use composefs::tree::FileSystem;
        use std::ffi::OsStr;

        let st = |mode: u32| Stat {
            st_mode: mode,
            st_uid: 0,
            st_gid: 0,
            st_mtim_sec: 0,
            st_mtim_nsec: 0,
            xattrs: Default::default(),
        };
        let pack_erofs = |fs: FileSystem<Sha256HashValue>| {
            let v = ValidatedFileSystem::new(fs).unwrap();
            mkfs_erofs_with_options(&v, &ErofsOptions::composefs(RedirectMode::Cas)).to_vec()
        };

        let tmp = tempfile::tempdir().unwrap();
        let opt_root = tmp.path().join("opt");

        // 1. opt/cfs -> .. creates /opt/cfs -> <active_mount>
        let mut r1 = Directory::new(st(0o755));
        let mut opt1 = Directory::new(st(0o755));
        opt1.insert(OsStr::new("cfs"), Inode::leaf(LeafId(0)));
        r1.insert(OsStr::new("opt"), Inode::Directory(Box::new(opt1)));
        let img_cfs = pack_erofs(FileSystem {
            root: r1,
            leaves: vec![Leaf {
                stat: st(0o777),
                content: LeafContent::Symlink(OsStr::new("..").into()),
            }],
        });

        let mnt_v1 = Path::new("/mnt/cfs/costinm/nix-composefs/nix-composefs");
        let links1 = apply_opt_links_in(&opt_root, mnt_v1, &img_cfs, false).unwrap();
        assert_eq!(links1, vec![opt_root.join("cfs")]);
        assert_eq!(fs::read_link(opt_root.join("cfs")).unwrap(), mnt_v1);

        // Atomic replace of existing symlink works cleanly.
        let mnt_v2 = Path::new("/mnt/nix-composefs-alt");
        apply_opt_links_in(&opt_root, mnt_v2, &img_cfs, false).unwrap();
        assert_eq!(fs::read_link(opt_root.join("cfs")).unwrap(), mnt_v2);

        // 2. opt/dmesh subdir -> /opt/dmesh -> <active_mount>/opt/dmesh
        let mut r2 = Directory::new(st(0o755));
        let mut opt2 = Directory::new(st(0o755));
        opt2.insert(OsStr::new("dmesh"), Inode::Directory(Box::new(Directory::new(st(0o755)))));
        r2.insert(OsStr::new("opt"), Inode::Directory(Box::new(opt2)));
        let img_dmesh = pack_erofs(FileSystem {
            root: r2,
            leaves: vec![],
        });
        let links2 = apply_opt_links_in(&opt_root, Path::new("/mnt/dmesh"), &img_dmesh, false).unwrap();
        assert_eq!(links2, vec![opt_root.join("dmesh")]);
        assert_eq!(
            fs::read_link(opt_root.join("dmesh")).unwrap(),
            Path::new("/mnt/dmesh/opt/dmesh")
        );

        // 3. Nix rootfs stays strictly in /mnt (0 opt links created).
        let mut r3 = Directory::new(st(0o755));
        let mut nix3 = Directory::new(st(0o755));
        nix3.insert(OsStr::new("store"), Inode::Directory(Box::new(Directory::new(st(0o755)))));
        r3.insert(OsStr::new("nix"), Inode::Directory(Box::new(nix3)));
        r3.insert(OsStr::new("proc"), Inode::Directory(Box::new(Directory::new(st(0o755)))));
        let mut opt3 = Directory::new(st(0o755));
        opt3.insert(OsStr::new("app"), Inode::leaf(LeafId(0)));
        r3.insert(OsStr::new("opt"), Inode::Directory(Box::new(opt3)));
        let img_rootfs = pack_erofs(FileSystem {
            root: r3,
            leaves: vec![Leaf {
                stat: st(0o777),
                content: LeafContent::Symlink(OsStr::new("/nix/store/aaaa-app").into()),
            }],
        });
        assert!(apply_opt_links_in(&opt_root, Path::new("/mnt/app"), &img_rootfs, false)
            .unwrap()
            .is_empty());

        // 4. Existing real directory: errors when skip_non_symlink=false, skips when true.
        fs::remove_file(opt_root.join("cfs")).unwrap();
        fs::create_dir_all(opt_root.join("cfs")).unwrap();
        assert!(apply_opt_links_in(&opt_root, mnt_v1, &img_cfs, false).is_err());
        assert!(apply_opt_links_in(&opt_root, mnt_v1, &img_cfs, true)
            .unwrap()
            .is_empty());
        assert!(opt_root.join("cfs").is_dir());
    }
}
