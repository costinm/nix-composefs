//! Configuration, defaults, and environment helpers for `nix-cfs` and `cfs-sync`.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use rustix::process::geteuid;

pub const DEFAULT_CAS_DIR: &str = "/nix/var/cfs";
pub const DEFAULT_STATE_TRUST_DIR: &str = "/z/c/initos/trust";
pub const DEFAULT_RUNTIME_TRUST_DIR: &str = "/run/trust/cfs";
pub const DEFAULT_TRUST_DIR_NAME: &str = "trust";
pub const DEFAULT_IMAGE_SUFFIX: &str = ".cfs";
pub const WORKER_CONFIG_NAME: &str = "worker.conf";
pub const SIGNER_CONFIG_NAME: &str = "signer.conf";

fn dir_has_signing_key(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    const KEY_NAMES: &[&str] = &["rsa.key", "image_key.pem", "image_key.raw"];
    for name in KEY_NAMES {
        if dir.join(name).is_file() {
            return true;
        }
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() && KEY_NAMES.iter().any(|name| path.join(name).is_file()) {
            return true;
        }
    }
    false
}

/// Resolve the per-user configuration directory (`$XDG_CONFIG_HOME/cfs` or `$HOME/.config/cfs`).
pub fn default_user_config_dir() -> Option<PathBuf> {
    if let Some(xdg) = env_path(&["XDG_CONFIG_HOME"]) {
        return Some(xdg.join("cfs"));
    }
    env_path(&["HOME"]).map(|home| home.join(".config/cfs"))
}

/// Resolve the default signing keys directory when no CLI or `signer.conf` override is set.
///
/// Checks `$XDG_CONFIG_HOME/cfs/keys` or `$HOME/.config/cfs/keys` and returns it
/// if it contains recognizable signing keys.
pub fn default_sign_keys_dir() -> Option<PathBuf> {
    let dir = default_user_config_dir()?.join("keys");
    dir_has_signing_key(&dir).then_some(dir)
}

/// Resolve the default per-user trust directory for regular-user mode
/// (`$XDG_CONFIG_HOME/cfs/trust` or `$HOME/.config/cfs/trust`).
pub fn default_user_trust_dir() -> Option<PathBuf> {
    default_user_config_dir().map(|d| d.join(DEFAULT_TRUST_DIR_NAME))
}

/// Resolve the default output directory for `cfs-sync keygen`
/// (`$XDG_CONFIG_HOME/cfs/keys` or `$HOME/.config/cfs/keys`).
pub fn default_keygen_dir() -> Result<PathBuf> {
    default_user_config_dir()
        .map(|d| d.join("keys"))
        .context("cannot determine default key directory: neither XDG_CONFIG_HOME nor HOME is set (pass DIR explicitly)")
}

/// Worker configuration loaded from `<cas>/worker.conf`, `$XDG_CONFIG_HOME/cfs/worker.conf`
/// (`~/.config/cfs/worker.conf`) in regular-user mode, or `$CFS_CONFIG`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CfsConfig {
    pub remote: Option<String>,
    pub unverified: Option<bool>,
}

/// Builder/signer configuration loaded from `$XDG_CONFIG_HOME/cfs/signer.conf`
/// (`~/.config/cfs/signer.conf`). Completely separate from worker config (`worker.conf` / `$CFS_CONFIG`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignerConfig {
    pub sign_keys: Option<PathBuf>,
    pub remote: Option<String>,
}

/// Optional values pre-populated when `nix-cfs init` writes a new worker config file.
#[derive(Debug, Clone, Default)]
pub struct InitConfigOverrides {
    pub remote: Option<String>,
}

/// Resolved CAS root and whether the process is in regular-user mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedCas {
    pub path: PathBuf,
    /// True when `$CFS_CAS` was unset and the current UID is neither `0` nor the
    /// owner of `/nix/var/cfs` (or its nearest existing ancestor), so default
    /// switched to `$XDG_DATA_HOME/cfs` or `$HOME/.local/share/cfs`. In regular-user
    /// mode, mounts are unavailable and kernel `FS_IOC_ENABLE_VERITY` ioctls are
    /// skipped by default while userspace `fsverity-sha256-12` hashing and EROFS
    /// verification remain active.
    pub user_mode: bool,
}

/// Resolve the CAS root from `$CFS_CAS`, `/nix/var/cfs` (when running as root or
/// matching the owner UID of `/nix/var/cfs` or its nearest existing ancestor), else
/// `$XDG_DATA_HOME/cfs` or `$HOME/.local/share/cfs` (regular-user mode).
pub fn resolve_cas() -> ResolvedCas {
    resolve_cas_with_default(Path::new(DEFAULT_CAS_DIR))
}

/// Resolve only the CAS root path.
pub fn resolve_cas_dir() -> PathBuf {
    resolve_cas().path
}

/// Like [`resolve_cas`], allowing callers/tests to supply the system default CAS path.
pub fn resolve_cas_with_default(default_cas: &Path) -> ResolvedCas {
    let default_cas_owner = dir_owner_uid(default_cas);
    let ancestor_owner = if default_cas_owner.is_none() {
        nearest_existing_ancestor_owner(default_cas)
    } else {
        None
    };
    resolve_cas_inner(
        env_path(&["CFS_CAS"]),
        geteuid().as_raw(),
        default_cas,
        default_cas_owner,
        ancestor_owner,
        env_path(&["XDG_DATA_HOME"]),
        env_path(&["HOME"]),
    )
}

fn dir_owner_uid(path: &Path) -> Option<u32> {
    fs::metadata(path)
        .ok()
        .filter(|m| m.is_dir())
        .map(|m| m.uid())
}

fn nearest_existing_ancestor_owner(path: &Path) -> Option<u32> {
    let parent = path.parent()?;
    if let Some(uid) = dir_owner_uid(parent) {
        return Some(uid);
    }
    let grandparent = parent.parent()?;
    dir_owner_uid(grandparent)
}

fn resolve_cas_inner(
    env_cas: Option<PathBuf>,
    current_uid: u32,
    default_cas: &Path,
    default_cas_owner: Option<u32>,
    ancestor_owner: Option<u32>,
    xdg_data_home: Option<PathBuf>,
    home: Option<PathBuf>,
) -> ResolvedCas {
    if let Some(cas) = env_cas {
        return ResolvedCas {
            path: cas,
            user_mode: false,
        };
    }
    let owns_default = current_uid == 0
        || match default_cas_owner {
            Some(owner) => owner == current_uid,
            None => ancestor_owner == Some(current_uid),
        };
    if owns_default {
        return ResolvedCas {
            path: default_cas.to_path_buf(),
            user_mode: false,
        };
    }
    if let Some(path) = xdg_data_home
        .map(|d| d.join("cfs"))
        .or_else(|| home.map(|h| h.join(".local/share/cfs")))
    {
        let user_mode = path != default_cas;
        return ResolvedCas { path, user_mode };
    }
    ResolvedCas {
        path: default_cas.to_path_buf(),
        user_mode: false,
    }
}

/// Append `.cfs` if `name` does not already carry a composefs/EROFS suffix.
pub fn normalize_ref_name(name: &str) -> String {
    if name.ends_with(".cfs") || name.ends_with(".erofs") {
        name.to_owned()
    } else {
        format!("{name}{DEFAULT_IMAGE_SUFFIX}")
    }
}

/// Strip `.cfs` or `.erofs` suffix when deriving a short image name.
pub fn ref_stem(name: &str) -> &str {
    name.strip_suffix(".cfs")
        .or_else(|| name.strip_suffix(".erofs"))
        .unwrap_or(name)
}

/// Return `true` when `spec` starts with an explicit OCI transport scheme.
pub fn has_oci_scheme(spec: &str) -> bool {
    spec.starts_with("ocidir://")
        || spec.starts_with("http://")
        || spec.starts_with("https://")
        || spec.starts_with("oci://")
        || spec.starts_with("oci+http://")
        || spec.starts_with("oci+https://")
        || spec.starts_with("docker://")
}

/// Return `true` when `spec` looks like `<host.domain[:port]>/<path>` or `<host:port>/<path>`.
pub fn is_bare_oci_base(spec: &str) -> bool {
    if spec.starts_with('/')
        || spec.starts_with("./")
        || spec.starts_with("../")
        || spec.contains("://")
    {
        return false;
    }
    let Some((head, tail)) = spec.split_once('/') else {
        return false;
    };
    if head.is_empty() || tail.is_empty() || head.contains('@') || head.ends_with(':') {
        return false;
    }
    let has_port = if let Some(rest) = head
        .strip_prefix('[')
        .and_then(|s| s.split_once(']'))
        .map(|(_, rest)| rest)
    {
        if !rest.is_empty()
            && !rest
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        {
            return false;
        }
        return true;
    } else if let Some((h, p)) = head.split_once(':') {
        if h.is_empty() || p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        true
    } else {
        false
    };
    head.contains('.') || has_port
}

/// Return `true` when `spec` is an OCI remote base (explicit scheme or bare host/prefix).
pub fn is_oci_remote(spec: &str) -> bool {
    has_oci_scheme(spec) || is_bare_oci_base(spec)
}

pub fn env_string(names: &[&str]) -> Option<String> {
    for name in names {
        if let Ok(val) = std::env::var(name) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

pub fn env_path(names: &[&str]) -> Option<PathBuf> {
    for name in names {
        if let Some(val) = std::env::var_os(name) {
            if !val.is_empty() {
                return Some(PathBuf::from(val));
            }
        }
    }
    None
}

pub fn env_bool(names: &[&str]) -> Result<Option<bool>> {
    for name in names {
        if let Ok(val) = std::env::var(name) {
            let trimmed = val.trim();
            if trimmed.is_empty() {
                continue;
            }
            return parse_bool(trimmed)
                .with_context(|| format!("invalid boolean value for {name}={trimmed:?}"))
                .map(Some);
        }
    }
    Ok(None)
}

pub fn parse_bool(s: &str) -> Result<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => bail!("expected boolean (`true`/`false`/`1`/`0`), got {s:?}"),
    }
}

fn resolve_worker_config_path(
    env_config: Option<PathBuf>,
    cas: &Path,
    user_mode: bool,
    user_config_dir: Option<&Path>,
) -> PathBuf {
    if let Some(p) = env_config {
        return p;
    }
    if user_mode {
        if let Some(dir) = user_config_dir {
            return dir.join(WORKER_CONFIG_NAME);
        }
    }
    cas.join(WORKER_CONFIG_NAME)
}

impl CfsConfig {
    /// Resolve the active worker config file path for system or regular-user mode:
    /// - `$CFS_CONFIG` if set
    /// - `$XDG_CONFIG_HOME/cfs/worker.conf` (or `$HOME/.config/cfs/worker.conf`) when `user_mode` is true
    /// - `<cas>/worker.conf` otherwise
    pub fn path_for_mode(cas: &Path, user_mode: bool) -> PathBuf {
        let user_dir = default_user_config_dir();
        resolve_worker_config_path(
            env_path(&["CFS_CONFIG"]),
            cas,
            user_mode,
            user_dir.as_deref(),
        )
    }

    /// Resolve the active worker config file path (`$CFS_CONFIG` or `<cas>/worker.conf`).
    pub fn path_for_cas(cas: &Path) -> PathBuf {
        Self::path_for_mode(cas, false)
    }

    /// Load worker config from an explicit path (returns defaults if missing).
    pub fn load_from_path(path: &Path) -> Result<Self> {
        let text = match fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e).with_context(|| format!("reading worker config {:?}", path)),
        };
        Self::parse(&text, path)
    }

    /// Load worker config for `cas` and `user_mode` (returns defaults if missing).
    pub fn load_for_mode(cas: &Path, user_mode: bool) -> Result<Self> {
        let path = Self::path_for_mode(cas, user_mode);
        Self::load_from_path(&path)
    }

    /// Load worker config from `$CFS_CONFIG` or `<cas>/worker.conf` (returns defaults if missing).
    pub fn load_for_cas(cas: &Path) -> Result<Self> {
        Self::load_for_mode(cas, false)
    }

    pub fn parse(text: &str, path_hint: &Path) -> Result<Self> {
        let mut cfg = Self::default();
        for (idx, raw_line) in text.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            let Some((raw_key, raw_val)) = trimmed.split_once('=') else {
                bail!("{}:{}: expected `key = value`", path_hint.display(), line_no);
            };
            let key = raw_key.trim();
            let val = unquote_value(raw_val);
            match key {
                "remote" => cfg.remote = Some(val),
                "unverified" => {
                    cfg.unverified = Some(parse_bool(&val).with_context(|| {
                        format!("{}:{}: invalid `unverified`", path_hint.display(), line_no)
                    })?);
                }
                other => {
                    bail!(
                        "{}:{}: unknown config key {:?}",
                        path_hint.display(),
                        line_no,
                        other
                    );
                }
            }
        }
        Ok(cfg)
    }
}

impl SignerConfig {
    /// Resolve the builder/signer config file path (`$XDG_CONFIG_HOME/cfs/signer.conf`
    /// or `$HOME/.config/cfs/signer.conf`). Never reads `$CFS_CONFIG` or `<cas>/worker.conf`.
    pub fn default_path() -> Option<PathBuf> {
        default_user_config_dir().map(|d| d.join(SIGNER_CONFIG_NAME))
    }

    /// Load signer config from an explicit path (returns defaults if missing).
    pub fn load_from_path(path: &Path) -> Result<Self> {
        let text = match fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e).with_context(|| format!("reading signer config {:?}", path)),
        };
        Self::parse(&text, path)
    }

    /// Load signer config from [`Self::default_path`] (returns defaults if unset or missing).
    pub fn load() -> Result<Self> {
        let Some(path) = Self::default_path() else {
            return Ok(Self::default());
        };
        Self::load_from_path(&path)
    }

    pub fn parse(text: &str, path_hint: &Path) -> Result<Self> {
        let mut cfg = Self::default();
        for (idx, raw_line) in text.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            let Some((raw_key, raw_val)) = trimmed.split_once('=') else {
                bail!("{}:{}: expected `key = value`", path_hint.display(), line_no);
            };
            let key = raw_key.trim();
            let val = unquote_value(raw_val);
            match key {
                "sign_keys" => cfg.sign_keys = Some(PathBuf::from(val)),
                "remote" => cfg.remote = Some(val),
                other => {
                    bail!(
                        "{}:{}: unknown signer config key {:?}",
                        path_hint.display(),
                        line_no,
                        other
                    );
                }
            }
        }
        Ok(cfg)
    }
}

/// Auto-create the worker config file (`<cas>/worker.conf`, `$XDG_CONFIG_HOME/cfs/worker.conf`
/// in user mode, or `$CFS_CONFIG`) if it does not already exist.
/// Returns `(config_path, created)`.
pub fn ensure_default_config_for_mode(
    cas: &Path,
    user_mode: bool,
    overrides: &InitConfigOverrides,
) -> Result<(PathBuf, bool)> {
    let path = CfsConfig::path_for_mode(cas, user_mode);
    if path.exists() {
        return Ok((path, false));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating config parent directory {:?}", parent))?;
    }

    let mut content = String::from(
        "# cfs worker configuration\n\
         # Values here provide defaults overridden by CFS_* env vars and CLI flags.\n\
         # Trusted public keys (one extensionless file per 16-hex key ID):\n\
         #   - /z/c/initos/trust/<key-id> (preferred encrypted STATE anchor when present)\n\
         #   - /run/trust/cfs/<key-id> (fallback when /z/c/initos/trust is absent)\n",
    );
    if user_mode {
        content.push_str("#   - $XDG_CONFIG_HOME/cfs/trust/<key-id> (or ~/.config/cfs/trust/<key-id>)\n");
    }
    content.push_str(&format!(
        "#   - {}/<key-id>\n\n",
        cas.join(DEFAULT_TRUST_DIR_NAME).display()
    ));
    match &overrides.remote {
        Some(r) => content.push_str(&format!("remote = {r}\n")),
        None => content.push_str(
            "# Default pull remote (ssh host, ssh://, tcp://, unix://, or OCI base)\n\
             # remote = signer\n",
        ),
    }
    content.push_str("# unverified = false\n");

    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&path)
    {
        Ok(mut f) => {
            f.write_all(content.as_bytes())
                .with_context(|| format!("writing default config {:?}", path))?;
            Ok((path, true))
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok((path, false)),
        Err(e) => Err(e).with_context(|| format!("creating default config {:?}", path)),
    }
}

/// Auto-create `<cas>/worker.conf` (or `$CFS_CONFIG`) if it does not already exist.
/// Returns `(config_path, created)`.
pub fn ensure_default_config(
    cas: &Path,
    overrides: &InitConfigOverrides,
) -> Result<(PathBuf, bool)> {
    ensure_default_config_for_mode(cas, false, overrides)
}

fn unquote_value(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        return trimmed[1..trimmed.len() - 1].to_owned();
    }
    // Strip unquoted trailing ` # comment`.
    let mut prev_ws = false;
    for (idx, ch) in trimmed.char_indices() {
        if ch == '#' && prev_ws {
            return trimmed[..idx].trim_end().to_owned();
        }
        prev_ws = ch.is_whitespace();
    }
    trimmed.to_owned()
}

pub fn split_words(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for ch in input.chars() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => cur.push(ch),
            None if ch == '\'' || ch == '"' => quote = Some(ch),
            None if ch.is_whitespace() => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            None => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_cas_checks_env_then_uid_ownership_then_user_data() {
        let default_cas = Path::new("/nix/var/cfs");
        let env_cas = PathBuf::from("/tmp/custom-cas");
        let xdg = PathBuf::from("/home/alice/.local/share");
        let home = PathBuf::from("/home/alice");

        // $CFS_CAS always overrides default and user dirs (user_mode = false).
        assert_eq!(
            resolve_cas_inner(
                Some(env_cas.clone()),
                1000,
                default_cas,
                Some(0),
                Some(0),
                Some(xdg.clone()),
                Some(home.clone()),
            ),
            ResolvedCas {
                path: env_cas,
                user_mode: false,
            }
        );
        // Root always uses default CAS regardless of owner or presence.
        assert_eq!(
            resolve_cas_inner(
                None,
                0,
                default_cas,
                Some(1000),
                None,
                Some(xdg.clone()),
                Some(home.clone()),
            ),
            ResolvedCas {
                path: default_cas.to_path_buf(),
                user_mode: false,
            }
        );
        assert_eq!(
            resolve_cas_inner(
                None,
                0,
                default_cas,
                None,
                None,
                Some(xdg.clone()),
                Some(home.clone()),
            ),
            ResolvedCas {
                path: default_cas.to_path_buf(),
                user_mode: false,
            }
        );
        // Existing default CAS owned by current UID stays in system/owner mode.
        assert_eq!(
            resolve_cas_inner(
                None,
                1000,
                default_cas,
                Some(1000),
                Some(0),
                Some(xdg.clone()),
                Some(home.clone()),
            ),
            ResolvedCas {
                path: default_cas.to_path_buf(),
                user_mode: false,
            }
        );
        // Existing default CAS owned by another UID switches to XDG_DATA_HOME/cfs
        // even if the parent directory is owned by current UID.
        assert_eq!(
            resolve_cas_inner(
                None,
                1000,
                default_cas,
                Some(0),
                Some(1000),
                Some(xdg.clone()),
                Some(home.clone()),
            ),
            ResolvedCas {
                path: xdg.join("cfs"),
                user_mode: true,
            }
        );
        // Absent default CAS with ancestor owned by current UID (e.g. bwrap /nix bind) keeps default.
        assert_eq!(
            resolve_cas_inner(
                None,
                1000,
                default_cas,
                None,
                Some(1000),
                Some(xdg.clone()),
                Some(home.clone()),
            ),
            ResolvedCas {
                path: default_cas.to_path_buf(),
                user_mode: false,
            }
        );
        // Absent default CAS with ancestor owned by 0 or missing falls back to XDG, HOME, then default.
        assert_eq!(
            resolve_cas_inner(
                None,
                1000,
                default_cas,
                None,
                Some(0),
                Some(xdg.clone()),
                Some(home.clone()),
            ),
            ResolvedCas {
                path: xdg.join("cfs"),
                user_mode: true,
            }
        );
        assert_eq!(
            resolve_cas_inner(
                None,
                1000,
                default_cas,
                None,
                None,
                None,
                Some(home.clone()),
            ),
            ResolvedCas {
                path: home.join(".local/share/cfs"),
                user_mode: true,
            }
        );
        // When both XDG_DATA_HOME and HOME are unset, retain system verification policy on default CAS.
        assert_eq!(
            resolve_cas_inner(None, 1000, default_cas, None, Some(0), None, None),
            ResolvedCas {
                path: default_cas.to_path_buf(),
                user_mode: false,
            }
        );
        // If XDG_DATA_HOME/cfs resolves to default_cas itself, do not enable user_mode.
        assert_eq!(
            resolve_cas_inner(
                None,
                1000,
                default_cas,
                Some(0),
                Some(0),
                Some(PathBuf::from("/nix/var")),
                None,
            ),
            ResolvedCas {
                path: default_cas.to_path_buf(),
                user_mode: false,
            }
        );
    }

    #[test]
    fn worker_and_signer_configs_are_strictly_split() {
        let worker_path = Path::new("/tmp/worker.conf");
        let w = CfsConfig::parse("remote = signer\nunverified = true\n", worker_path).unwrap();
        assert_eq!(w.remote.as_deref(), Some("signer"));
        assert_eq!(w.unverified, Some(true));
        for bad in [
            "sign_keys = /k\n",
            "rsa_key = /k\n",
            "rsa_cert = /c\n",
            "builder_key = /b\n",
            "builder_pub = /p\n",
            "ssh_cmd = ssh\n",
            "ssh_opt = -i /k\n",
        ] {
            assert!(
                CfsConfig::parse(bad, worker_path).is_err(),
                "worker.conf must reject {bad:?}"
            );
        }

        let signer_path = Path::new("/tmp/signer.conf");
        let s = SignerConfig::parse("sign_keys = /srv/keys\nremote = worker\n", signer_path)
            .unwrap();
        assert_eq!(s.sign_keys.as_deref(), Some(Path::new("/srv/keys")));
        assert_eq!(s.remote.as_deref(), Some("worker"));
        for bad in [
            "unverified = true\n",
            "rsa_key = /k\n",
            "rsa_cert = /c\n",
            "builder_key = /b\n",
            "builder_pub = /p\n",
            "ssh_cmd = ssh\n",
            "ssh_opt = -i /k\n",
        ] {
            assert!(
                SignerConfig::parse(bad, signer_path).is_err(),
                "signer.conf must reject {bad:?}"
            );
        }

        let cas = Path::new("/cas");
        let env_cfg = PathBuf::from("/override/worker.conf");
        let user_dir = Path::new("/home/alice/.config/cfs");
        assert_eq!(
            resolve_worker_config_path(Some(env_cfg.clone()), cas, true, Some(user_dir)),
            env_cfg
        );
        assert_eq!(
            resolve_worker_config_path(None, cas, false, Some(user_dir)),
            PathBuf::from("/cas/worker.conf")
        );
        assert_eq!(
            resolve_worker_config_path(None, cas, true, Some(user_dir)),
            PathBuf::from("/home/alice/.config/cfs/worker.conf")
        );
        assert_eq!(
            resolve_worker_config_path(None, cas, true, None),
            PathBuf::from("/cas/worker.conf")
        );
    }
}
