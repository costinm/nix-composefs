//! Configuration, defaults, and environment helpers for `nix-cfs` and `cfs-sync`.

use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::{bail, ensure, Context, Result};
use base64::Engine;

pub const DEFAULT_CAS_DIR: &str = "/nix/var/cfs";
pub const DEFAULT_IMAGE_SUFFIX: &str = ".cfs";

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
    pub ssh_opts: Vec<String>,
    pub insecure: Option<bool>,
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

/// Resolve the CAS root from CLI `--cas`, `$CFS_CAS`, `$COMPOSEFS_CAS`, or `/nix/var/cfs`.
pub fn resolve_cas_dir(cli_cas: Option<PathBuf>) -> PathBuf {
    cli_cas
        .or_else(|| env_path(&["CFS_CAS", "COMPOSEFS_CAS"]))
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CAS_DIR))
}

/// Append `.cfs` if `name` does not already carry a composefs/EROFS suffix.
pub fn normalize_ref_name(name: &str) -> String {
    if name.ends_with(".cfs") || name.ends_with(".composefs") || name.ends_with(".erofs") {
        name.to_owned()
    } else {
        format!("{name}{DEFAULT_IMAGE_SUFFIX}")
    }
}

/// Strip `.cfs`, `.composefs`, or `.erofs` suffix when deriving a short image name.
pub fn ref_stem(name: &str) -> &str {
    name.strip_suffix(".cfs")
        .or_else(|| name.strip_suffix(".composefs"))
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
    !head.is_empty()
        && !tail.is_empty()
        && !head.contains('@')
        && !head.ends_with(':')
        && (head.contains('.') || head.contains(':'))
}

/// Return `true` when `spec` is an OCI remote base (explicit scheme or bare host/prefix).
pub fn is_oci_remote(spec: &str) -> bool {
    has_oci_scheme(spec) || is_bare_oci_base(spec)
}

/// Normalize an OCI `<image>[:tag]` ref name, preserving the `:tag` suffix.
pub fn normalize_oci_image_spec(spec: &str) -> String {
    if let Some((name, tag)) = spec.rsplit_once(':') {
        if !tag.is_empty() && !tag.contains('/') {
            return format!("{}:{tag}", normalize_ref_name(name));
        }
    }
    normalize_ref_name(spec)
}

/// Split an OCI pull target `<base>/<image>[:tag]` into `(base, normalized_image)`.
///
/// When `allow_root_bare_host` is `false`, a bare two-segment spec such as
/// `host.example/app` returns `Ok(None)` so `cfs-sync` can treat it as SSH
/// while three-or-more-segment bare specs (`ghcr.io/org/app`) and explicit
/// OCI schemes (`ocidir://`, `oci://`, `http(s)://`, `docker://`) still parse as OCI.
pub fn split_oci_target(
    spec: &str,
    allow_root_bare_host: bool,
) -> Result<Option<(String, String)>> {
    if has_oci_scheme(spec) {
        let (base, ref_part) = spec.rsplit_once('/').with_context(|| {
            format!("OCI target {spec:?} must include an image name (`<base>/<image>[:tag]`)")
        })?;
        ensure!(
            !ref_part.is_empty() && !base.ends_with(":/") && base != "ocidir://",
            "OCI target {spec:?} must include an image name (`<base>/<image>[:tag]`)"
        );
        return Ok(Some((base.to_owned(), normalize_oci_image_spec(ref_part))));
    }
    if is_bare_oci_base(spec) {
        let (base, ref_part) = spec.rsplit_once('/').expect("checked `/`");
        if allow_root_bare_host || is_bare_oci_base(base) {
            ensure!(
                !ref_part.is_empty(),
                "OCI target {spec:?} must include an image name (`<base>/<image>[:tag]`)"
            );
            return Ok(Some((base.to_owned(), normalize_oci_image_spec(ref_part))));
        }
    }
    Ok(None)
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
                "ssh_opt" => cfg.ssh_opts.extend(split_words(&val)),
                "insecure" => {
                    cfg.insecure = Some(parse_bool(&val).with_context(|| {
                        format!("{}:{}: invalid `insecure`", path_hint.display(), line_no)
                    })?);
                }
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
        None => content.push_str("# sign_keys = /var/run/secrets/uefi-keys\n"),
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

fn split_words(input: &str) -> Vec<String> {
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
    fn oci_target_splitting_handles_schemes_and_bare_hosts() {
        assert_eq!(
            split_oci_target("ocidir:///srv/layout/app", false).unwrap(),
            Some(("ocidir:///srv/layout".into(), "app.cfs".into()))
        );
        assert_eq!(
            split_oci_target("ocidir:///srv/layout/app.cfs:v2", true).unwrap(),
            Some(("ocidir:///srv/layout".into(), "app.cfs:v2".into()))
        );
        assert!(split_oci_target("ocidir:///app", true).is_err());
        assert!(split_oci_target("https://example.com/", false).is_err());

        assert_eq!(
            split_oci_target("ghcr.io/org/app", false).unwrap(),
            Some(("ghcr.io/org".into(), "app.cfs".into()))
        );
        assert_eq!(split_oci_target("builder.example/app", false).unwrap(), None);
        assert_eq!(
            split_oci_target("builder.example/app", true).unwrap(),
            Some(("builder.example".into(), "app.cfs".into()))
        );
        for non_oci in [
            "ssh://host",
            "ssh://host/app",
            "tcp://127.0.0.1:4567/app",
            "unix:///run/cfs.sock",
        ] {
            assert!(!is_oci_remote(non_oci), "{non_oci}");
            assert_eq!(split_oci_target(non_oci, false).unwrap(), None, "{non_oci}");
            assert_eq!(split_oci_target(non_oci, true).unwrap(), None, "{non_oci}");
        }
    }
}
