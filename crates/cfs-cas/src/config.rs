//! Configuration, defaults, and environment helpers for `nix-cfs` and `cfs-sync`.

use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use base64::Engine;

pub const DEFAULT_CAS_DIR: &str = "/nix/var/cfs";
pub const DEFAULT_IMAGE_SUFFIX: &str = ".cfs";

fn dir_has_signing_key(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    for name in ["db.key", "image_key.pem", "image_key.raw", "builder.key"] {
        if dir.join(name).is_file() {
            return true;
        }
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() && path.join("db.key").is_file() {
            return true;
        }
    }
    false
}

/// Resolve the default signing keys directory when no CLI/env/config override is set.
///
/// Checks in order:
/// 1. `$XDG_CONFIG_HOME/cfs/keys`
/// 2. `$HOME/.config/cfs/keys`
/// 3. `$XDG_CONFIG_HOME/initos/signing`
/// 4. `$HOME/.config/initos/signing`
/// 5. `/var/run/secrets/uefi-keys`
///
/// Returns the first directory that contains recognizable signing keys.
pub fn default_sign_keys_dir() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(xdg) = env_path(&["XDG_CONFIG_HOME"]) {
        candidates.push(xdg.join("cfs/keys"));
    }
    if let Some(home) = env_path(&["HOME"]) {
        candidates.push(home.join(".config/cfs/keys"));
    }
    if let Some(xdg) = env_path(&["XDG_CONFIG_HOME"]) {
        candidates.push(xdg.join("initos/signing"));
    }
    if let Some(home) = env_path(&["HOME"]) {
        candidates.push(home.join(".config/initos/signing"));
    }
    candidates.push(PathBuf::from("/var/run/secrets/uefi-keys"));

    candidates.into_iter().find(|dir| dir_has_signing_key(dir))
}

/// Resolve the default output directory for `cfs-sync keygen`
/// (`$XDG_CONFIG_HOME/cfs/keys` or `$HOME/.config/cfs/keys`).
pub fn default_keygen_dir() -> Result<PathBuf> {
    if let Some(xdg) = env_path(&["XDG_CONFIG_HOME"]) {
        return Ok(xdg.join("cfs/keys"));
    }
    if let Some(home) = env_path(&["HOME"]) {
        return Ok(home.join(".config/cfs/keys"));
    }
    bail!("cannot determine default key directory: neither XDG_CONFIG_HOME nor HOME is set (pass DIR explicitly)");
}

/// Parsed settings from `<cas>/config` (or `$CFS_CONFIG`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CfsConfig {
    pub remote: Option<String>,
    pub verify_db: Option<bool>,
    pub certs: Vec<PathBuf>,
    pub pub_keys: Vec<String>,
    pub efi_path: Option<PathBuf>,
    pub sign_keys: Option<PathBuf>,
    pub db_key: Option<PathBuf>,
    pub db_cert: Option<PathBuf>,
    pub builder_key: Option<PathBuf>,
    pub builder_pub: Option<PathBuf>,
    pub ssh_cmd: Option<String>,
    pub ssh_opts: Vec<String>,
    pub unsigned: Option<bool>,
}

/// Optional values pre-populated when `nix-cfs init` writes a new config file.
#[derive(Debug, Clone, Default)]
pub struct InitConfigOverrides {
    pub remote: Option<String>,
    pub pub_keys: Vec<String>,
    pub certs: Vec<PathBuf>,
    pub sign_keys: Option<PathBuf>,
    pub builder_key: Option<PathBuf>,
    pub builder_pub: Option<PathBuf>,
}

/// Resolve the CAS root from CLI `--cas`, `$CFS_CAS`, or `/nix/var/cfs`.
pub fn resolve_cas_dir(cli_cas: Option<PathBuf>) -> PathBuf {
    cli_cas
        .or_else(|| env_path(&["CFS_CAS"]))
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CAS_DIR))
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

pub fn env_list(names: &[&str], sep: char) -> Vec<String> {
    for name in names {
        if let Ok(val) = std::env::var(name) {
            let items: Vec<String> = val
                .split(sep)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            if !items.is_empty() {
                return items;
            }
        }
    }
    Vec::new()
}

pub fn parse_bool(s: &str) -> Result<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => bail!("expected boolean (`true`/`false`/`1`/`0`), got {s:?}"),
    }
}

/// Resolve an Ed25519 public key specification: either base64 32-byte text or a path
/// to a `.pub`/`.pub.b64`/`.pem`/raw-32-byte key file.
pub fn resolve_pub_key_b64(spec: &str) -> Result<String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        bail!("empty Ed25519 public key specification");
    }
    let path = Path::new(trimmed);
    if path.is_file() {
        let bytes =
            fs::read(path).with_context(|| format!("reading Ed25519 public key {:?}", path))?;
        if bytes.len() == 32 {
            return Ok(base64::engine::general_purpose::STANDARD.encode(bytes));
        }
        let text = String::from_utf8(bytes)
            .with_context(|| format!("Ed25519 public key {:?} is not UTF-8", path))?;
        if let Some(der) = cfs_sig::decode_pem_block(&text, "PUBLIC KEY")? {
            if der.len() < 32 {
                bail!("Ed25519 SPKI PEM {:?} too short: {} bytes", path, der.len());
            }
            return Ok(base64::engine::general_purpose::STANDARD.encode(&der[der.len() - 32..]));
        }
        let b64 = text.trim();
        if b64.is_empty() {
            bail!("Ed25519 public key file {:?} is empty", path);
        }
        return Ok(b64.to_owned());
    }
    Ok(trimmed.to_owned())
}

impl CfsConfig {
    /// Resolve the active config file path (`$CFS_CONFIG` or `<cas>/config`).
    pub fn path_for_cas(cas: &Path) -> PathBuf {
        env_path(&["CFS_CONFIG"]).unwrap_or_else(|| cas.join("config"))
    }

    /// Load config from an explicit path (returns defaults if missing).
    pub fn load_from_path(path: &Path) -> Result<Self> {
        let text = match fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e).with_context(|| format!("reading config {:?}", path)),
        };
        Self::parse(&text, path)
    }

    /// Load config from `$CFS_CONFIG` or `<cas>/config` (returns defaults if missing).
    pub fn load_for_cas(cas: &Path) -> Result<Self> {
        let path = Self::path_for_cas(cas);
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
                "remote" => cfg.remote = Some(val),
                "verify_db" => {
                    cfg.verify_db = Some(parse_bool(&val).with_context(|| {
                        format!("{}:{}: invalid `verify_db`", path_hint.display(), line_no)
                    })?);
                }
                "cert" => cfg.certs.push(PathBuf::from(val)),
                "pub_key" => cfg.pub_keys.push(val),
                "efi_path" => cfg.efi_path = Some(PathBuf::from(val)),
                "sign_keys" => cfg.sign_keys = Some(PathBuf::from(val)),
                "db_key" => cfg.db_key = Some(PathBuf::from(val)),
                "db_cert" => cfg.db_cert = Some(PathBuf::from(val)),
                "builder_key" => cfg.builder_key = Some(PathBuf::from(val)),
                "builder_pub" => cfg.builder_pub = Some(PathBuf::from(val)),
                "ssh_cmd" => cfg.ssh_cmd = Some(val),
                "ssh_opt" => cfg.ssh_opts.extend(split_words(&val)),
                "unsigned" => {
                    cfg.unsigned = Some(parse_bool(&val).with_context(|| {
                        format!("{}:{}: invalid `unsigned`", path_hint.display(), line_no)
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

/// Auto-create `<cas>/config` (or `$CFS_CONFIG`) if it does not already exist.
/// Returns `(config_path, created)`.
pub fn ensure_default_config(
    cas: &Path,
    overrides: &InitConfigOverrides,
) -> Result<(PathBuf, bool)> {
    let path = CfsConfig::path_for_cas(cas);
    if path.exists() {
        return Ok((path, false));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating config parent directory {:?}", parent))?;
    }

    let mut content = String::from(
        "# nix-cfs / cfs-sync configuration\n\
         # Values here provide defaults overridden by CFS_* env vars and CLI flags.\n\n",
    );
    match &overrides.remote {
        Some(r) => content.push_str(&format!("remote = {r}\n")),
        None => content.push_str(
            "# Default pull/push remote (ssh host, ssh://, tcp://, unix://, or OCI base)\n\
             # remote = signer\n",
        ),
    }
    content.push_str("# verify_db = true\n");
    if overrides.certs.is_empty() {
        content.push_str("# cert = /etc/cfs/db.crt\n");
    } else {
        for c in &overrides.certs {
            content.push_str(&format!("cert = {}\n", c.display()));
        }
    }
    if overrides.pub_keys.is_empty() {
        content.push_str("# pub_key = /nix/var/cfs/builder.pub\n");
    } else {
        for k in &overrides.pub_keys {
            content.push_str(&format!("pub_key = {k}\n"));
        }
    }
    content.push_str("# efi_path = /sys/firmware/efi/efivars\n");
    match &overrides.sign_keys {
        Some(d) => content.push_str(&format!("sign_keys = {}\n", d.display())),
        None => content.push_str(
            "# sign_keys = /path/to/keys  # default: ~/.config/cfs/keys, ~/.config/initos/signing, /var/run/secrets/uefi-keys\n",
        ),
    }
    match &overrides.builder_key {
        Some(p) => content.push_str(&format!("builder_key = {}\n", p.display())),
        None => content.push_str("# builder_key = /nix/var/cfs/keys/builder.key\n"),
    }
    match &overrides.builder_pub {
        Some(p) => content.push_str(&format!("builder_pub = {}\n", p.display())),
        None => content.push_str("# builder_pub = /nix/var/cfs/builder.pub\n"),
    }
    content.push_str("# unsigned = false\n");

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
