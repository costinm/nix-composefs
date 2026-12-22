//! Pull composefs images and backing objects from OCI Distribution endpoints
//! (`http://`, `https://`, `oci://`, `ocidir:///`) without OpenSSL.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tar::Archive;
use tempfile::NamedTempFile;

use cfs_cas::config::{env_string, normalize_ref_name};
use cfs_cas::erofs::collect_objects;
use cfs_cas::native;
use cfs_cas::store::{
    is_valid_sidecar_suffix, validate_ref_name, CasStore, RefBundle, Sidecar, MAX_CONTROL_FRAME,
    MAX_SIDECARS, MAX_SIDECAR_SIZE,
};
use cfs_cas::verify::verify_bundle;
use cfs_cas::{PullOptions, SyncReport};
use fs_verity::{
    compute_verity_sha256 as compute_verity, parse_object_pathname, parse_sha256_digest,
};

const OCI_ACCEPT: &str = "application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.docker.distribution.manifest.list.v2+json";
const MAX_IMAGE_CANDIDATES: usize = 16;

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
pub fn split_oci_target(spec: &str) -> Result<Option<(String, String)>> {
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
        ensure!(
            !ref_part.is_empty(),
            "OCI target {spec:?} must include an image name (`<base>/<image>[:tag]`)"
        );
        return Ok(Some((base.to_owned(), normalize_oci_image_spec(ref_part))));
    }
    Ok(None)
}
const MAX_RAW_SIDECARS: usize = 64;
const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_HEADER_LINES: usize = 128;
const MAX_ERROR_BODY_BYTES: u64 = 64 * 1024;
const MAX_TOKEN_BYTES: u64 = 256 * 1024;
const MAX_TOKEN_VALUE_BYTES: usize = 64 * 1024;
const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
const MAX_BLOB_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAX_INDEX_MANIFESTS: usize = 64;
const MAX_MANIFEST_LAYERS: usize = 256;
const MAX_URL_BYTES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
struct ScopedToken {
    origin: String,
    value: String,
}

impl ScopedToken {
    fn new(origin: String, value: String) -> Result<Self> {
        validate_bearer_token(&value)?;
        Ok(Self { origin, value })
    }

    fn for_url(&self, url: &str) -> Option<&str> {
        let url_origin = https_origin(url)?;
        (url_origin == self.origin).then_some(self.value.as_str())
    }
}

#[derive(Debug, Clone)]
enum OciBackend {
    Dir(PathBuf),
    Http { base: String },
}

#[derive(Debug, Clone)]
struct OciSource {
    backend: OciBackend,
    prefix: String,
}

#[derive(Debug, Clone)]
struct Descriptor {
    media_type: String,
    digest: String,
    digest_hex: String,
    size: u64,
    role: Option<String>,
}

enum HttpFetch {
    Ok(Vec<u8>),
    NotFound,
}

enum LayerKind {
    Raw,
    Zstd,
    Gzip,
}

struct DownloadedBlob {
    file: File,
    _temp: Option<NamedTempFile>,
}

/// Pull an image ref, sidecars, and missing objects from an OCI remote base.
pub fn pull_oci(base: &str, opts: &PullOptions) -> Result<SyncReport> {
    pull_oci_with_expected(base, opts, None)
}

/// Pull an image ref after verifying all `secondary` OCI sources produce identical signed EROFS digests.
pub fn pull_oci_multi(
    primary_base: &str,
    secondary: &[(String, String)],
    opts: &PullOptions,
) -> Result<SyncReport> {
    let mut expected: Option<[u8; 32]> = None;
    for (sec_base, sec_image) in secondary {
        let sec_bundle = fetch_oci_bundle(sec_base, sec_image)?;
        if opts.verify.is_enabled() {
            verify_bundle(&opts.verify, &sec_bundle)?;
        }
        match expected {
            None => expected = Some(sec_bundle.digest),
            Some(prev) => ensure!(
                sec_bundle.digest == prev,
                "EROFS digest mismatch across builders for {sec_image}: expected {}, got {}",
                hex::encode(prev),
                hex::encode(sec_bundle.digest)
            ),
        }
    }
    pull_oci_with_expected(primary_base, opts, expected)
}

/// Pull an image ref from an OCI remote base, optionally requiring a matching EROFS digest.
pub fn pull_oci_with_expected(
    base: &str,
    opts: &PullOptions,
    expected_digest: Option<[u8; 32]>,
) -> Result<SyncReport> {
    ensure!(
        !(opts.unsigned && opts.require_verity),
        "--unsigned and --require-verity cannot be used together"
    );
    let (raw_ref, tag) = split_image_tag(&opts.image);
    validate_ref_name(raw_ref)?;
    validate_oci_tag(tag)?;
    let dest_ref = opts
        .dest_image
        .clone()
        .unwrap_or_else(|| normalize_ref_name(raw_ref));
    validate_ref_name(&dest_ref)?;

    let src = parse_oci_source(base)?;
    let mut token_cache = initial_token_for_source(&src)?;
    let (manifests, repo_used) = resolve_manifests(&src, raw_ref, tag, &mut token_cache)?;
    let mut layer_lists = Vec::with_capacity(manifests.len());
    for manifest in &manifests {
        let layers = parse_manifest_layers(manifest)?;
        layer_lists.push(layers);
    }

    // Scan `images`-first in manifest order, and reversed within each manifest so
    // `nix-cfs serve`'s trailing EROFS layer is checked before large object layers.
    let mut scan_order = Vec::new();
    let mut all_layers = Vec::new();
    for layers in layer_lists {
        scan_order.extend(layers.iter().cloned().rev());
        all_layers.extend(layers);
    }
    ensure!(
        !all_layers.is_empty(),
        "OCI manifest for {:?}:{tag} contains no layers",
        repo_used
    );

    let mut blob_cache: HashMap<String, DownloadedBlob> = HashMap::new();
    let mut found_bundle: Option<RefBundle> = None;

    for layer in &scan_order {
        let blob = fetch_verified_layer_blob(
            &src,
            &repo_used,
            layer,
            &mut blob_cache,
            &mut token_cache,
        )?;
        if let Some(found) = scan_layer_for_bundle(blob, &layer.media_type, raw_ref)? {
            found_bundle = Some(found);
            break;
        }
    }

    let bundle = found_bundle.with_context(|| {
        format!(
            "no composefs EROFS image found in OCI layers for {}/{}:{}",
            base, repo_used, tag
        )
    })?;
    let dest_ref = dest_ref.as_str();

    if let Some(expected) = expected_digest {
        ensure!(
            bundle.digest == expected,
            "EROFS digest mismatch across builders: expected {}, got {}",
            hex::encode(expected),
            hex::encode(bundle.digest)
        );
    }

    if opts.verify.is_enabled() {
        verify_bundle(&opts.verify, &bundle)?;
    }

    let store = CasStore::open_or_create(&opts.cas)?;
    let _cas_lock = store.lock_shared()?;

    let mut objects_transferred = 0usize;
    let mut bytes_transferred = 0u64;

    let objects_required = if let Some(raw_native_dir) = &opts.native_dir {
        let native_root = native::validate_basedir_path(raw_native_dir)?;
        let native_root_fd = rustix::fs::open(
            &native_root,
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .with_context(|| format!("opening native directory {:?}", native_root))?;
        let plan = native::NativePlan::from_erofs(&bundle.erofs)?;
        let missing_vec = native::prepare_native_objects(
            &store,
            &native_root,
            &native_root_fd,
            &plan,
            opts.require_verity,
            opts.verify_existing,
            opts.unsigned,
        )?;
        let mut missing: HashSet<[u8; 32]> = missing_vec.into_iter().collect();

        if !missing.is_empty() {
            for layer in &all_layers {
                if missing.is_empty() {
                    break;
                }
                let blob = fetch_verified_layer_blob(
                    &src,
                    &repo_used,
                    layer,
                    &mut blob_cache,
                    &mut token_cache,
                )?;
                let (count, bytes) =
                    extract_missing_objects(blob, &layer.media_type, &mut missing, |digest, r| {
                        let target = plan
                            .targets_by_digest
                            .get(digest)
                            .context("missing native target for digest")?;
                        native::write_verified_native_object_with(
                            &native_root_fd,
                            target,
                            digest,
                            opts.require_verity,
                            opts.unsigned,
                            |w| {
                                io::copy(r, w)?;
                                Ok(())
                            },
                        )
                    })?;
                objects_transferred += count;
                bytes_transferred += bytes;
            }
        }

        ensure!(
            missing.is_empty(),
            "OCI image {}:{} is missing {} required CAS objects",
            repo_used,
            tag,
            missing.len()
        );

        native::finalize_native_pull(
            &store,
            &native_root,
            &native_root_fd,
            &plan,
            opts.unsigned,
        )?;
        store.commit_ref_native(
            dest_ref,
            &bundle,
            opts.require_verity,
            opts.unsigned,
        )?;
        plan.required.len()
    } else {
        let required = collect_objects(&bundle.erofs)?;
        let missing_vec = store.find_missing_objects(
            &required,
            opts.require_verity,
            opts.verify_existing,
            opts.unsigned,
        )?;
        let mut missing: HashSet<[u8; 32]> = missing_vec.into_iter().collect();

        if !missing.is_empty() {
            for layer in &all_layers {
                if missing.is_empty() {
                    break;
                }
                let blob = fetch_verified_layer_blob(
                    &src,
                    &repo_used,
                    layer,
                    &mut blob_cache,
                    &mut token_cache,
                )?;
                let (count, bytes) =
                    extract_missing_objects(blob, &layer.media_type, &mut missing, |digest, r| {
                        store
                            .write_verified_object_from_reader(
                                digest,
                                r,
                                opts.require_verity,
                                opts.unsigned,
                            )
                            .map(|_| ())
                    })?;
                objects_transferred += count;
                bytes_transferred += bytes;
            }
        }

        ensure!(
            missing.is_empty(),
            "OCI image {}:{} is missing {} required CAS objects",
            repo_used,
            tag,
            missing.len()
        );

        store.commit_ref_and_sidecars(dest_ref, &bundle, opts.require_verity, opts.unsigned)?;
        required.len()
    };

    Ok(SyncReport {
        ref_name: dest_ref.to_owned(),
        erofs_digest: hex::encode(bundle.digest),
        objects_required,
        objects_transferred,
        bytes_transferred,
        sidecars_transferred: bundle.sidecars.len(),
    })
}

/// Fetch ONLY the EROFS image + sidecars from an OCI remote (for multi-builder verification).
pub fn fetch_oci_bundle(base: &str, image: &str) -> Result<RefBundle> {
    let (raw_ref, tag) = split_image_tag(image);
    validate_ref_name(raw_ref)?;
    validate_oci_tag(tag)?;
    let src = parse_oci_source(base)?;
    let mut token_cache = initial_token_for_source(&src)?;
    let (manifests, repo_used) = resolve_manifests(&src, raw_ref, tag, &mut token_cache)?;
    let mut all_layers = Vec::new();
    for m in &manifests {
        all_layers.extend(parse_manifest_layers(m)?);
    }
    let mut blob_cache = HashMap::new();
    for layer in all_layers.iter().rev() {
        let blob = fetch_verified_layer_blob(
            &src,
            &repo_used,
            layer,
            &mut blob_cache,
            &mut token_cache,
        )?;
        if let Some(bundle) = scan_layer_for_bundle(blob, &layer.media_type, raw_ref)? {
            return Ok(bundle);
        }
    }
    bail!(
        "no composefs EROFS image found in OCI layers for {}/{}:{}",
        base,
        repo_used,
        tag
    );
}

/// Split `<image>[:tag]` into `(image, tag)` (defaulting tag to `"latest"`).
pub fn split_image_tag(spec: &str) -> (&str, &str) {
    if let Some((name, tag)) = spec.rsplit_once(':') {
        if !tag.is_empty() && !tag.contains('/') {
            return (name, tag);
        }
    }
    (spec, "latest")
}

fn validate_oci_tag(tag: &str) -> Result<()> {
    ensure!(
        !tag.is_empty() && tag.len() <= 128,
        "invalid OCI tag length: {tag:?}"
    );
    ensure!(
        tag.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b':')),
        "invalid characters in OCI tag {tag:?}"
    );
    Ok(())
}

fn validate_oci_prefix(prefix: &str) -> Result<()> {
    if prefix.is_empty() {
        return Ok(());
    }
    ensure!(
        !prefix.contains('?') && !prefix.contains('#'),
        "invalid OCI repository prefix {prefix:?}"
    );
    for seg in prefix.split('/') {
        ensure!(
            !seg.is_empty() && seg != "." && seg != "..",
            "invalid path segment in OCI prefix {prefix:?}"
        );
        ensure!(
            seg.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')),
            "invalid characters in OCI prefix segment {seg:?}"
        );
    }
    Ok(())
}

fn parse_authority(authority: &str) -> Option<(String, Option<u16>)> {
    if authority.is_empty()
        || authority.contains('@')
        || authority
            .bytes()
            .any(|b| !matches!(b, 0x21..=0x7e) || matches!(b, b'/' | b'?' | b'#' | b'\\' | b'"' | b'\''))
    {
        return None;
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let (addr, rest) = after_open.split_once(']')?;
        if addr.is_empty()
            || !addr
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.'))
        {
            return None;
        }
        let port = if rest.is_empty() {
            None
        } else {
            let port_str = rest.strip_prefix(':')?;
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let p: u16 = port_str.parse().ok()?;
            if p == 0 {
                return None;
            }
            Some(p)
        };
        return Some((format!("[{}]", addr.to_ascii_lowercase()), port));
    }

    let (host, port) = match authority.split_once(':') {
        Some((h, port_str)) => {
            if port_str.contains(':')
                || port_str.is_empty()
                || !port_str.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            let p: u16 = port_str.parse().ok()?;
            if p == 0 {
                return None;
            }
            (h, Some(p))
        }
        None => (authority, None),
    };
    if host.is_empty()
        || host.len() > 255
        || host.starts_with('-')
        || host.starts_with('.')
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return None;
    }
    Some((host.to_ascii_lowercase(), port))
}

fn https_origin(url: &str) -> Option<String> {
    if url.len() > MAX_URL_BYTES
        || url
            .bytes()
            .any(|b| !matches!(b, 0x21..=0x7e) || matches!(b, b'"' | b'\'' | b'\\' | b'#'))
    {
        return None;
    }
    let rest = url.strip_prefix("https://")?;
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (host, port) = parse_authority(&rest[..end])?;
    match port {
        None | Some(443) => Some(format!("https://{host}")),
        Some(p) => Some(format!("https://{host}:{p}")),
    }
}

fn validate_https_url(url: &str) -> Result<String> {
    ensure!(url.len() <= MAX_URL_BYTES, "HTTPS URL exceeds maximum length");
    ensure!(
        url.starts_with("https://"),
        "refusing non-HTTPS URL {url:?}"
    );
    https_origin(url).with_context(|| format!("invalid HTTPS URL {url:?}"))
}

fn validate_http_url(url: &str) -> Result<(String, String, String)> {
    ensure!(url.len() <= MAX_URL_BYTES, "HTTP URL exceeds maximum length");
    ensure!(
        url.bytes()
            .all(|b| matches!(b, 0x21..=0x7e) && !matches!(b, b'"' | b'\'' | b'\\' | b'#')),
        "invalid characters in HTTP URL {url:?}"
    );
    let rest = url
        .strip_prefix("http://")
        .with_context(|| format!("expected http:// URL, got {url:?}"))?;
    let (auth_slice, path) = match rest.find(['/', '?']) {
        Some(pos) if rest.as_bytes()[pos] == b'/' => (&rest[..pos], rest[pos..].to_owned()),
        Some(pos) => (&rest[..pos], format!("/{}", &rest[pos..])),
        None => (rest, "/".to_owned()),
    };
    let (host, port) =
        parse_authority(auth_slice).with_context(|| format!("invalid HTTP URL authority {auth_slice:?}"))?;
    let host_header = match port {
        None => host.clone(),
        Some(p) => format!("{host}:{p}"),
    };
    let connect_addr = format!("{host}:{}", port.unwrap_or(80));
    Ok((connect_addr, host_header, path))
}

fn validate_bearer_token(tok: &str) -> Result<()> {
    ensure!(
        !tok.is_empty() && tok.len() <= MAX_TOKEN_VALUE_BYTES,
        "invalid OCI Bearer token length"
    );
    ensure!(
        tok.bytes()
            .all(|b| matches!(b, 0x21..=0x7e) && !matches!(b, b'"' | b'\\')),
        "OCI Bearer token contains unsafe or control characters"
    );
    Ok(())
}

fn parse_oci_source(base: &str) -> Result<OciSource> {
    let trimmed = base.trim().trim_end_matches('/');
    if let Some(dir) = trimmed.strip_prefix("ocidir://") {
        ensure!(!dir.is_empty(), "empty ocidir:// path");
        return Ok(OciSource {
            backend: OciBackend::Dir(PathBuf::from(dir)),
            prefix: String::new(),
        });
    }
    let normalized = if let Some(rest) = trimmed.strip_prefix("oci+http://") {
        format!("http://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("oci+https://") {
        format!("https://{rest}")
    } else if let Some(rest) = trimmed
        .strip_prefix("oci://")
        .or_else(|| trimmed.strip_prefix("docker://"))
    {
        format!("https://{rest}")
    } else if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_owned()
    } else {
        format!("https://{trimmed}")
    };

    let (scheme, after_scheme) = normalized
        .split_once("://")
        .context("invalid OCI URL without scheme")?;
    ensure!(
        matches!(scheme, "http" | "https"),
        "unsupported OCI URL scheme {scheme:?}"
    );
    let (authority, path_prefix) = match after_scheme.split_once('/') {
        Some((auth, rest)) => (auth, rest.trim_matches('/').to_owned()),
        None => (after_scheme, String::new()),
    };
    ensure!(!authority.is_empty(), "empty host in OCI remote {base:?}");
    let base_url = format!("{scheme}://{authority}");
    if scheme == "https" {
        validate_https_url(&base_url)?;
    } else {
        validate_http_url(&base_url)?;
    }
    validate_oci_prefix(&path_prefix)?;
    Ok(OciSource {
        backend: OciBackend::Http { base: base_url },
        prefix: path_prefix,
    })
}

fn join_repo(prefix: &str, ref_name: &str) -> String {
    let r = ref_name.trim_start_matches('/');
    if prefix.is_empty() {
        r.to_owned()
    } else {
        format!("{prefix}/{r}")
    }
}

fn candidate_ref_names(raw_ref: &str) -> Vec<String> {
    let mut out = vec![raw_ref.to_owned()];
    let norm = normalize_ref_name(raw_ref);
    if !out.contains(&norm) {
        out.push(norm);
    }
    out
}

fn read_reader_bounded(r: &mut impl Read, max_bytes: u64, label: &str) -> Result<Vec<u8>> {
    let mut limited = r.take(max_bytes.saturating_add(1));
    let mut buf = Vec::new();
    limited.read_to_end(&mut buf)?;
    ensure!(
        buf.len() as u64 <= max_bytes,
        "{label} exceeds maximum size of {max_bytes} bytes"
    );
    Ok(buf)
}

fn read_file_bounded(path: &Path, max_bytes: u64, label: &str) -> Result<Vec<u8>> {
    let mut f = File::open(path).with_context(|| format!("opening {label} {:?}", path))?;
    let meta_len = f.metadata()?.len();
    ensure!(
        meta_len <= max_bytes,
        "{label} {:?} size {meta_len} exceeds maximum {max_bytes} bytes",
        path
    );
    read_reader_bounded(&mut f, max_bytes, label)
}

fn resolve_manifests(
    src: &OciSource,
    raw_ref: &str,
    tag: &str,
    token_cache: &mut Option<ScopedToken>,
) -> Result<(Vec<Value>, String)> {
    match &src.backend {
        OciBackend::Dir(layout) => {
            let index_path = layout.join("index.json");
            let index_bytes = read_file_bounded(&index_path, MAX_MANIFEST_BYTES, "OCI index.json")
                .with_context(|| format!("reading OCI layout index {:?}", index_path))?;
            let index: Value = serde_json::from_slice(&index_bytes)
                .with_context(|| format!("parsing {:?}", index_path))?;
            let manifests = index["manifests"]
                .as_array()
                .context("OCI index.json missing `manifests` array")?;
            ensure!(
                manifests.len() <= MAX_INDEX_MANIFESTS,
                "OCI index.json has too many manifests ({} > {MAX_INDEX_MANIFESTS})",
                manifests.len()
            );
            let mut matched = manifests.iter().find(|entry| {
                entry["annotations"]["org.opencontainers.image.ref.name"]
                    .as_str()
                    .is_some_and(|name| name == tag || name == raw_ref || name.ends_with(&format!(":{tag}")))
            });
            if matched.is_none() && manifests.len() == 1 {
                matched = manifests.first();
            }
            let entry = matched.with_context(|| {
                format!(
                    "no matching manifest ref {tag:?} in OCI layout {:?}",
                    layout
                )
            })?;
            let desc = parse_descriptor(entry)?;
            ensure!(
                desc.size <= MAX_MANIFEST_BYTES,
                "OCI manifest {} size {} exceeds maximum {}",
                desc.digest,
                desc.size,
                MAX_MANIFEST_BYTES
            );
            let manifest_path = layout.join("blobs/sha256").join(&desc.digest_hex);
            let manifest_bytes = read_file_bounded(&manifest_path, desc.size, "OCI manifest blob")
                .with_context(|| format!("reading manifest blob {}", desc.digest))?;
            ensure!(
                manifest_bytes.len() as u64 == desc.size,
                "OCI manifest {} size mismatch: expected {}, got {}",
                desc.digest,
                desc.size,
                manifest_bytes.len()
            );
            let actual = format!("sha256:{:x}", Sha256::digest(&manifest_bytes));
            ensure!(
                actual == desc.digest,
                "OCI manifest digest mismatch: expected {}, got {actual}",
                desc.digest
            );
            let val: Value = serde_json::from_slice(&manifest_bytes)?;
            let expanded = expand_manifest_or_index(src, "", val, token_cache)?;
            Ok((expanded, raw_ref.to_owned()))
        }
        OciBackend::Http { .. } => {
            let candidates = candidate_ref_names(raw_ref);
            for cand in &candidates {
                let repo = join_repo(&src.prefix, cand);
                let path = format!("/v2/{repo}/manifests/{tag}");
                match http_fetch_bytes(src, &path, true, token_cache, MAX_MANIFEST_BYTES)? {
                    HttpFetch::Ok(bytes) => {
                        let val: Value = serde_json::from_slice(&bytes).with_context(|| {
                            format!("parsing OCI manifest JSON from {path}")
                        })?;
                        let expanded = expand_manifest_or_index(src, &repo, val, token_cache)?;
                        return Ok((expanded, repo));
                    }
                    HttpFetch::NotFound => continue,
                }
            }
            // Fallback: if prefix omitted on local nix-cfs serve (`http://host:5000`), try `composefs/<cand>`.
            if src.prefix.is_empty() {
                for prefix in ["composefs", "cfs"] {
                    for cand in &candidates {
                        let repo = format!("{prefix}/{cand}");
                        let path = format!("/v2/{repo}/manifests/{tag}");
                        match http_fetch_bytes(src, &path, true, token_cache, MAX_MANIFEST_BYTES)? {
                            HttpFetch::Ok(bytes) => {
                                let val: Value = serde_json::from_slice(&bytes)?;
                                let expanded =
                                    expand_manifest_or_index(src, &repo, val, token_cache)?;
                                return Ok((expanded, repo));
                            }
                            HttpFetch::NotFound => continue,
                        }
                    }
                }
            }
            bail!(
                "OCI manifest not found for {:?}:{tag} under {}",
                candidates,
                src.prefix
            );
        }
    }
}

fn expand_manifest_or_index(
    src: &OciSource,
    repo: &str,
    val: Value,
    token_cache: &mut Option<ScopedToken>,
) -> Result<Vec<Value>> {
    if val.get("layers").and_then(|v| v.as_array()).is_some() {
        return Ok(vec![val]);
    }
    let Some(entries) = val.get("manifests").and_then(|v| v.as_array()) else {
        bail!("OCI response is neither an image manifest nor an image index");
    };
    ensure!(
        entries.len() <= MAX_INDEX_MANIFESTS,
        "OCI image index has too many manifests ({} > {MAX_INDEX_MANIFESTS})",
        entries.len()
    );
    let mut descs = Vec::with_capacity(entries.len());
    for entry in entries {
        descs.push(parse_descriptor(entry)?);
    }
    // Prefer `images` / `objects` annotated entries first if role annotations exist.
    descs.sort_by_key(|d| match d.role.as_deref() {
        Some("images") => 0u8,
        Some("objects") => 1u8,
        Some("firmware") => 2u8,
        _ => 3u8,
    });
    let mut out = Vec::with_capacity(descs.len());
    for desc in descs {
        ensure!(
            desc.size <= MAX_MANIFEST_BYTES,
            "OCI child manifest {} size {} exceeds maximum {}",
            desc.digest,
            desc.size,
            MAX_MANIFEST_BYTES
        );
        let bytes = match &src.backend {
            OciBackend::Dir(layout) => read_file_bounded(
                &layout.join("blobs/sha256").join(&desc.digest_hex),
                desc.size,
                "OCI child manifest",
            )
            .with_context(|| format!("reading child manifest {}", desc.digest))?,
            OciBackend::Http { .. } => {
                let path = format!("/v2/{repo}/manifests/{}", desc.digest);
                match http_fetch_bytes(src, &path, true, token_cache, desc.size)? {
                    HttpFetch::Ok(b) => b,
                    HttpFetch::NotFound => {
                        bail!("missing child manifest {} at {path}", desc.digest)
                    }
                }
            }
        };
        ensure!(
            bytes.len() as u64 == desc.size,
            "OCI manifest size mismatch: expected {}, got {}",
            desc.size,
            bytes.len()
        );
        let actual = format!("sha256:{:x}", Sha256::digest(&bytes));
        ensure!(
            actual == desc.digest,
            "OCI manifest digest mismatch: expected {}, got {actual}",
            desc.digest
        );
        let child: Value = serde_json::from_slice(&bytes)?;
        if child.get("layers").is_some() {
            out.push(child);
        }
    }
    ensure!(!out.is_empty(), "OCI index resolved to zero image manifests");
    Ok(out)
}

fn parse_manifest_layers(manifest: &Value) -> Result<Vec<Descriptor>> {
    let arr = manifest["layers"]
        .as_array()
        .context("OCI manifest missing `layers` array")?;
    ensure!(
        arr.len() <= MAX_MANIFEST_LAYERS,
        "OCI manifest has too many layers ({} > {MAX_MANIFEST_LAYERS})",
        arr.len()
    );
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(parse_descriptor(item)?);
    }
    Ok(out)
}

fn parse_descriptor(val: &Value) -> Result<Descriptor> {
    let digest = val["digest"]
        .as_str()
        .context("OCI descriptor missing `digest`")?
        .to_owned();
    let digest_hex = parse_sha256_digest(&digest)
        .with_context(|| format!("malformed sha256 digest {digest:?}"))?
        .to_owned();
    let media_type = val["mediaType"]
        .as_str()
        .unwrap_or("application/vnd.oci.image.layer.v1.tar")
        .to_owned();
    let size = val["size"]
        .as_u64()
        .context("OCI descriptor missing non-negative integer `size`")?;
    let role = val["annotations"]["org.composefs.role"]
        .as_str()
        .map(str::to_owned);
    Ok(Descriptor {
        media_type,
        digest,
        digest_hex: digest_hex.to_ascii_lowercase(),
        size,
        role,
    })
}

fn fetch_verified_layer_blob<'a>(
    src: &OciSource,
    repo: &str,
    desc: &Descriptor,
    cache: &'a mut HashMap<String, DownloadedBlob>,
    token_cache: &mut Option<ScopedToken>,
) -> Result<&'a mut DownloadedBlob> {
    ensure!(
        desc.size <= MAX_BLOB_BYTES,
        "OCI blob {} size {} exceeds maximum {}",
        desc.digest,
        desc.size,
        MAX_BLOB_BYTES
    );
    if !cache.contains_key(&desc.digest) {
        let blob = match &src.backend {
            OciBackend::Dir(layout) => {
                let path = layout.join("blobs/sha256").join(&desc.digest_hex);
                let mut f = File::open(&path)
                    .with_context(|| format!("opening OCI blob {:?}", path))?;
                let meta_len = f.metadata()?.len();
                ensure!(
                    meta_len == desc.size,
                    "OCI blob size mismatch for {:?}: expected {}, got {meta_len}",
                    path,
                    desc.size
                );
                let mut hasher = Sha256::new();
                let mut limited = (&mut f).take(desc.size.saturating_add(1));
                let copied = io::copy(&mut limited, &mut hasher)?;
                ensure!(
                    copied == desc.size,
                    "OCI blob size mismatch while hashing {:?}: expected {}, got {copied}",
                    path,
                    desc.size
                );
                let actual = format!("sha256:{:x}", hasher.finalize());
                ensure!(
                    actual == desc.digest,
                    "OCI blob digest mismatch for {:?}: expected {}, got {actual}",
                    path,
                    desc.digest
                );
                f.rewind()?;
                DownloadedBlob {
                    file: f,
                    _temp: None,
                }
            }
            OciBackend::Http { .. } => {
                let path = format!("/v2/{repo}/blobs/{}", desc.digest);
                let tmp = http_fetch_to_tempfile(
                    src,
                    &path,
                    &desc.digest_hex,
                    desc.size,
                    token_cache,
                )?;
                let f = tmp.reopen().context("reopening downloaded OCI layer blob")?;
                DownloadedBlob {
                    file: f,
                    _temp: Some(tmp),
                }
            }
        };
        cache.insert(desc.digest.clone(), blob);
    }
    Ok(cache.get_mut(&desc.digest).expect("just inserted"))
}

fn open_layer_tar_reader(blob: &mut DownloadedBlob, media_type: &str) -> Result<Box<dyn Read>> {
    blob.file.rewind()?;
    let mut magic = [0u8; 4];
    let n = blob.file.read(&mut magic)?;
    blob.file.rewind()?;

    let kind = if (n >= 2 && magic[0] == 0x1f && magic[1] == 0x8b)
        || media_type.ends_with("+gzip")
    {
        LayerKind::Gzip
    } else if (n >= 4 && magic == [0x28, 0xb5, 0x2f, 0xfd])
        || media_type.ends_with("+zstd")
    {
        LayerKind::Zstd
    } else {
        LayerKind::Raw
    };

    let cloned = blob.file.try_clone().context("cloning OCI blob fd")?;
    match kind {
        LayerKind::Raw => Ok(Box::new(BufReader::new(cloned))),
        LayerKind::Zstd => {
            let dec = zstd::stream::read::Decoder::new(cloned)
                .context("initializing zstd OCI layer decoder")?;
            Ok(Box::new(dec))
        }
        LayerKind::Gzip => {
            let mut child = Command::new("gzip")
                .arg("-dc")
                .stdin(Stdio::from(cloned))
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .context("spawning `gzip -dc` to decompress OCI layer")?;
            let stdout = child.stdout.take().expect("piped stdout");
            Ok(Box::new(ChildStreamReader {
                child: Some(child),
                stdout,
            }))
        }
    }
}

struct ChildStreamReader {
    child: Option<std::process::Child>,
    stdout: std::process::ChildStdout,
}

impl Read for ChildStreamReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.stdout.read(buf)?;
        if n == 0 {
            if let Some(mut child) = self.child.take() {
                let status = child.wait()?;
                if !status.success() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("gzip decompression exited with {status}"),
                    ));
                }
            }
        }
        Ok(n)
    }
}

fn scan_layer_for_bundle(
    blob: &mut DownloadedBlob,
    media_type: &str,
    raw_ref: &str,
) -> Result<Option<RefBundle>> {
    let reader = open_layer_tar_reader(blob, media_type)?;
    let mut tar = Archive::new(reader);

    let norm_ref = normalize_ref_name(raw_ref);
    let ref_leaf = Path::new(raw_ref)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(raw_ref);

    let mut image_candidates: Vec<(String, Vec<u8>)> = Vec::new();
    let mut image_candidates_bytes: u64 = 0;
    let mut raw_sidecars: Vec<(String, Vec<u8>)> = Vec::new();
    let mut raw_sidecars_bytes: u64 = 0;
    let max_total_sidecars_bytes = (MAX_SIDECARS * MAX_SIDECAR_SIZE) as u64;

    for entry in tar.entries()? {
        let mut entry = entry?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path = entry.path()?.to_string_lossy().into_owned();
        let clean = path.trim_start_matches("./").trim_start_matches('/');
        // Skip backing object files completely during EROFS metadata scan.
        if clean.starts_with("objects/") || clean.starts_with("composefs/objects/") {
            continue;
        }
        if is_sidecar_tar_path(clean) {
            let size = entry.header().size()?;
            if size <= MAX_SIDECAR_SIZE as u64
                && raw_sidecars.len() < MAX_RAW_SIDECARS
                && raw_sidecars_bytes.saturating_add(size) <= max_total_sidecars_bytes
            {
                let mut data = Vec::with_capacity(size as usize);
                entry.read_to_end(&mut data)?;
                raw_sidecars_bytes = raw_sidecars_bytes.saturating_add(data.len() as u64);
                raw_sidecars.push((clean.to_owned(), data));
            }
            continue;
        }
        if looks_like_image_entry(clean, raw_ref, &norm_ref, ref_leaf) {
            let size = entry.header().size()?;
            ensure!(
                size <= MAX_CONTROL_FRAME as u64,
                "OCI EROFS entry {clean:?} exceeds max size"
            );
            ensure!(
                image_candidates.len() < MAX_IMAGE_CANDIDATES,
                "OCI layer contains too many candidate composefs images"
            );
            ensure!(
                image_candidates_bytes.saturating_add(size) <= MAX_CONTROL_FRAME as u64,
                "OCI layer candidate composefs images exceed max total buffer"
            );
            let mut data = Vec::with_capacity(size as usize);
            entry.read_to_end(&mut data)?;
            image_candidates_bytes = image_candidates_bytes.saturating_add(data.len() as u64);
            image_candidates.push((clean.to_owned(), data));
        }
    }

    let selected = pick_image_candidate(&image_candidates, raw_ref, &norm_ref, ref_leaf)?;
    let Some((img_path, erofs)) = selected else {
        return Ok(None);
    };
    let digest = compute_verity(&erofs);

    let mut sidecars = Vec::new();
    let mut seen_suffixes = HashSet::new();
    for (sc_path, data) in raw_sidecars {
        if let Some(suffix) = sc_path.strip_prefix(&img_path) {
            if is_valid_sidecar_suffix(suffix) && seen_suffixes.insert(suffix.to_owned()) {
                sidecars.push(Sidecar {
                    suffix: suffix.to_owned(),
                    data,
                });
            }
        }
    }
    sidecars.sort_by(|a, b| a.suffix.cmp(&b.suffix));
    ensure!(sidecars.len() <= MAX_SIDECARS, "too many sidecars in OCI layer");

    Ok(Some(RefBundle {
        digest,
        erofs,
        sidecars,
    }))
}

fn looks_like_image_entry(
    clean: &str,
    raw_ref: &str,
    norm_ref: &str,
    ref_leaf: &str,
) -> bool {
    let want_paths = [
        format!("images/refs/{raw_ref}"),
        format!("images/refs/{norm_ref}"),
        format!("images/{raw_ref}"),
        format!("images/{norm_ref}"),
        raw_ref.to_owned(),
        norm_ref.to_owned(),
    ];
    if want_paths.iter().any(|p| p == clean) {
        return true;
    }
    clean == format!("images/{ref_leaf}")
        || clean.ends_with(&format!("/{norm_ref}"))
        || clean.ends_with(".cfs")
}

fn pick_image_candidate(
    candidates: &[(String, Vec<u8>)],
    raw_ref: &str,
    norm_ref: &str,
    ref_leaf: &str,
) -> Result<Option<(String, Vec<u8>)>> {
    if candidates.is_empty() {
        return Ok(None);
    }
    let exact_prefs = [
        format!("images/refs/{raw_ref}"),
        format!("images/refs/{norm_ref}"),
        format!("images/{raw_ref}"),
        format!("images/{norm_ref}"),
        raw_ref.to_owned(),
        norm_ref.to_owned(),
        format!("images/{ref_leaf}"),
    ];
    for pref in &exact_prefs {
        if let Some(found) = candidates.iter().find(|(p, _)| p == pref) {
            return Ok(Some(found.clone()));
        }
    }
    let suffix = format!("/{norm_ref}");
    if let Some(found) = candidates.iter().find(|(p, _)| p.ends_with(&suffix)) {
        return Ok(Some(found.clone()));
    }
    let names: Vec<&str> = candidates.iter().map(|(p, _)| p.as_str()).collect();
    bail!(
        "OCI layer contains {} composefs image(s) ({names:?}) and none matches requested ref {:?}",
        candidates.len(),
        raw_ref
    )
}

fn is_sidecar_tar_path(clean: &str) -> bool {
    clean.ends_with(".sig") || clean.ends_with(".db.sig")
}

fn extract_missing_objects(
    blob: &mut DownloadedBlob,
    media_type: &str,
    missing: &mut HashSet<[u8; 32]>,
    mut write_object: impl FnMut(&[u8; 32], &mut dyn Read) -> Result<()>,
) -> Result<(usize, u64)> {
    let reader = open_layer_tar_reader(blob, media_type)?;
    let mut tar = Archive::new(reader);
    let mut count = 0usize;
    let mut bytes = 0u64;

    for entry in tar.entries()? {
        if missing.is_empty() {
            break;
        }
        let mut entry = entry?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path = entry.path()?.to_string_lossy().into_owned();
        let clean = path.trim_start_matches("./").trim_start_matches('/');
        let obj_tail = clean
            .strip_prefix("objects/")
            .or_else(|| clean.strip_prefix("composefs/objects/"));
        let Some(tail) = obj_tail else {
            continue;
        };
        let Some(digest) = parse_object_pathname(tail.as_bytes()) else {
            continue;
        };
        if !missing.contains(&digest) {
            continue;
        }
        let size = entry.header().size()?;
        write_object(&digest, &mut entry)?;
        missing.remove(&digest);
        count += 1;
        bytes += size;
    }

    Ok((count, bytes))
}

fn initial_token_for_base(
    base_url: &str,
    cfs_oci_token: Option<&str>,
    github_token: Option<&str>,
) -> Result<Option<ScopedToken>> {
    let Some(origin) = https_origin(base_url) else {
        // Never attach Bearer tokens to plain http:// endpoints.
        return Ok(None);
    };
    if let Some(tok) = cfs_oci_token {
        return Ok(Some(ScopedToken::new(origin, tok.to_owned())?));
    }
    if origin == "https://ghcr.io" {
        if let Some(tok) = github_token {
            return Ok(Some(ScopedToken::new(origin, tok.to_owned())?));
        }
    }
    Ok(None)
}

fn initial_token_for_source(src: &OciSource) -> Result<Option<ScopedToken>> {
    match &src.backend {
        OciBackend::Dir(_) => Ok(None),
        OciBackend::Http { base } => initial_token_for_base(
            base,
            env_string(&["CFS_OCI_TOKEN"]).as_deref(),
            env_string(&["GITHUB_TOKEN"]).as_deref(),
        ),
    }
}

fn http_fetch_bytes(
    src: &OciSource,
    path: &str,
    accept_manifest: bool,
    token: &mut Option<ScopedToken>,
    max_bytes: u64,
) -> Result<HttpFetch> {
    let OciBackend::Http { base } = &src.backend else {
        unreachable!("http_fetch_bytes called on non-HTTP source");
    };
    let url = format!("{base}{path}");
    if url.starts_with("http://") {
        let mut buf = Vec::new();
        let found = plain_http_get(&url, accept_manifest, &mut buf, max_bytes, 0)?;
        if found {
            Ok(HttpFetch::Ok(buf))
        } else {
            Ok(HttpFetch::NotFound)
        }
    } else {
        let mut tmp = NamedTempFile::new().context("creating curl scratch file")?;
        if curl_get_to_file(&url, accept_manifest, token, &mut tmp, max_bytes, true)?.is_some() {
            let mut f = tmp.reopen()?;
            let bytes = read_reader_bounded(&mut f, max_bytes, "OCI HTTP response")?;
            Ok(HttpFetch::Ok(bytes))
        } else {
            Ok(HttpFetch::NotFound)
        }
    }
}

fn http_fetch_to_tempfile(
    src: &OciSource,
    path: &str,
    expected_sha256_hex: &str,
    expected_size: u64,
    token: &mut Option<ScopedToken>,
) -> Result<NamedTempFile> {
    let OciBackend::Http { base } = &src.backend else {
        unreachable!("http_fetch_to_tempfile called on non-HTTP source");
    };
    let url = format!("{base}{path}");
    let mut tmp = NamedTempFile::new().context("creating OCI blob staging file")?;
    let found = if url.starts_with("http://") {
        plain_http_get(&url, false, tmp.as_file_mut(), expected_size, 0)?
    } else {
        curl_get_to_file(&url, false, token, &mut tmp, expected_size, true)?.is_some()
    };
    ensure!(found, "OCI blob not found at {url}");
    tmp.as_file_mut().flush()?;
    let actual_size = tmp.as_file().metadata()?.len();
    ensure!(
        actual_size == expected_size,
        "OCI blob size mismatch from {url}: expected {expected_size}, got {actual_size}"
    );
    tmp.as_file_mut().seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut limited = tmp.as_file_mut().take(expected_size.saturating_add(1));
    let hashed = io::copy(&mut limited, &mut hasher)?;
    ensure!(
        hashed == expected_size,
        "OCI blob size mismatch while hashing from {url}: expected {expected_size}, got {hashed}"
    );
    let actual = format!("{:x}", hasher.finalize());
    ensure!(
        actual == expected_sha256_hex,
        "OCI blob SHA-256 mismatch from {url}: expected {expected_sha256_hex}, got {actual}"
    );
    Ok(tmp)
}

fn read_bounded_line(
    r: &mut impl BufRead,
    max_line: usize,
    total_budget: Option<&mut usize>,
) -> Result<Option<String>> {
    let mut buf = Vec::new();
    let mut limited = r.take(max_line as u64 + 1);
    let n = limited.read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    ensure!(
        buf.len() <= max_line && buf.ends_with(b"\n"),
        "HTTP header line exceeds maximum {max_line} bytes or lacks newline"
    );
    if let Some(rem) = total_budget {
        *rem = rem
            .checked_sub(buf.len())
            .context("HTTP response headers exceed maximum total size")?;
    }
    Ok(Some(
        String::from_utf8(buf).context("non-UTF-8 HTTP header line")?,
    ))
}

fn plain_http_get(
    url: &str,
    accept_manifest: bool,
    out: &mut dyn Write,
    max_bytes: u64,
    depth: u8,
) -> Result<bool> {
    if depth > 5 {
        bail!("too many HTTP redirects fetching {url}");
    }
    if url.starts_with("https://") {
        let _ = validate_https_url(url)?;
        let mut tmp = NamedTempFile::new()?;
        let mut no_tok = None;
        if curl_get_to_file(url, accept_manifest, &mut no_tok, &mut tmp, max_bytes, false)?.is_none()
        {
            return Ok(false);
        }
        let mut f = tmp.reopen()?;
        let mut limited = (&mut f).take(max_bytes.saturating_add(1));
        let copied = io::copy(&mut limited, out)?;
        ensure!(
            copied <= max_bytes,
            "HTTP response from {url} exceeds maximum {max_bytes} bytes"
        );
        return Ok(true);
    }
    let (connect_addr, host_header, path) = validate_http_url(url)?;
    let stream = TcpStream::connect(&connect_addr)
        .with_context(|| format!("connecting to OCI HTTP registry {connect_addr}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
    let mut w = BufWriter::new(stream.try_clone()?);
    write!(
        w,
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: cfs-sync/0.1\r\nConnection: close\r\n"
    )?;
    if accept_manifest {
        write!(w, "Accept: {OCI_ACCEPT}\r\n")?;
    }
    write!(w, "\r\n")?;
    w.flush()?;

    let mut r = BufReader::new(stream);
    let mut header_budget = MAX_HEADER_BYTES;
    let status_line = read_bounded_line(&mut r, MAX_HEADER_LINE_BYTES, Some(&mut header_budget))?
        .with_context(|| format!("unexpected EOF reading HTTP status line from {url}"))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .with_context(|| format!("malformed HTTP status line {status_line:?} from {url}"))?;

    let mut content_len: Option<u64> = None;
    let mut chunked = false;
    let mut location: Option<String> = None;
    let mut header_lines = 0usize;

    loop {
        let line = read_bounded_line(&mut r, MAX_HEADER_LINE_BYTES, Some(&mut header_budget))?
            .with_context(|| format!("unexpected EOF in HTTP headers from {url}"))?;
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        header_lines += 1;
        ensure!(
            header_lines <= MAX_HEADER_LINES,
            "too many HTTP response headers from {url}"
        );
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match key.as_str() {
                "content-length" => {
                    ensure!(
                        !val.is_empty() && val.bytes().all(|b| b.is_ascii_digit()),
                        "malformed Content-Length {val:?} from {url}"
                    );
                    let parsed: u64 = val
                        .parse()
                        .with_context(|| format!("invalid Content-Length {val:?} from {url}"))?;
                    if let Some(prev) = content_len {
                        ensure!(
                            prev == parsed,
                            "conflicting Content-Length headers from {url}: {prev} vs {parsed}"
                        );
                    }
                    content_len = Some(parsed);
                }
                "transfer-encoding" if val.to_ascii_lowercase().contains("chunked") => {
                    chunked = true;
                }
                "location" => location = Some(val.to_owned()),
                _ => {}
            }
        }
    }

    if matches!(status, 301 | 302 | 303 | 307 | 308) {
        let loc = location.with_context(|| format!("HTTP {status} without Location from {url}"))?;
        let next = resolve_redirect_url(url, &loc);
        ensure!(
            next.starts_with("http://") || next.starts_with("https://"),
            "refusing redirect to unsupported URL {next:?}"
        );
        return plain_http_get(&next, accept_manifest, out, max_bytes, depth + 1);
    }

    if status == 404 {
        return Ok(false);
    }
    ensure!(
        (200..300).contains(&status),
        "OCI HTTP registry {url} returned HTTP {status}"
    );
    ensure!(
        !(chunked && content_len.is_some()),
        "ambiguous chunked + Content-Length HTTP response from {url}"
    );

    if chunked {
        copy_chunked_body(&mut r, out, max_bytes)?;
    } else if let Some(len) = content_len {
        ensure!(
            len <= max_bytes,
            "HTTP Content-Length {len} from {url} exceeds maximum {max_bytes} bytes"
        );
        let mut limited = r.take(len);
        let copied = io::copy(&mut limited, out)?;
        ensure!(
            copied == len,
            "truncated HTTP response from {url}: got {copied} of {len} bytes"
        );
    } else {
        let mut limited = r.take(max_bytes.saturating_add(1));
        let copied = io::copy(&mut limited, out)?;
        ensure!(
            copied <= max_bytes,
            "HTTP response from {url} exceeds maximum {max_bytes} bytes"
        );
    }
    Ok(true)
}

fn copy_chunked_body(r: &mut impl BufRead, out: &mut dyn Write, max_bytes: u64) -> Result<u64> {
    let mut total = 0u64;
    loop {
        let size_line = read_bounded_line(r, 256, None)?
            .context("unexpected EOF in chunked HTTP response")?;
        let hex_len = size_line
            .trim()
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = u64::from_str_radix(hex_len, 16)
            .with_context(|| format!("invalid HTTP chunk size {hex_len:?}"))?;
        if size == 0 {
            break;
        }
        let next_total = total
            .checked_add(size)
            .context("HTTP chunked response size overflow")?;
        ensure!(
            next_total <= max_bytes,
            "chunked HTTP response exceeds maximum {max_bytes} bytes"
        );
        let mut limited = r.take(size);
        let copied = io::copy(&mut limited, out)?;
        ensure!(copied == size, "truncated HTTP chunk");
        total = next_total;
        let mut crlf = [0u8; 2];
        r.read_exact(&mut crlf)?;
        ensure!(&crlf == b"\r\n", "malformed HTTP chunk terminator");
    }
    Ok(total)
}

fn build_curl_config(
    url: &str,
    accept_manifest: bool,
    token: Option<&ScopedToken>,
) -> Result<String> {
    let mut cfg = String::new();
    if accept_manifest {
        cfg.push_str(&format!("header = \"Accept: {OCI_ACCEPT}\"\n"));
    }
    if let Some(tok) = token.and_then(|t| t.for_url(url)) {
        validate_bearer_token(tok)?;
        cfg.push_str(&format!("header = \"Authorization: Bearer {tok}\"\n"));
    }
    Ok(cfg)
}

fn build_curl_args(
    hdr_path: &Path,
    url: &str,
    stream_cap: u64,
    has_config: bool,
) -> Result<Vec<OsString>> {
    validate_https_url(url)?;
    let mut args = vec![
        OsString::from("-sS"),
        OsString::from("-L"),
        OsString::from("--proto"),
        OsString::from("=https"),
        OsString::from("--proto-redir"),
        OsString::from("=https"),
        OsString::from("--max-redirs"),
        OsString::from("5"),
        OsString::from("--connect-timeout"),
        OsString::from("15"),
        OsString::from("--max-time"),
        OsString::from("300"),
        OsString::from("--max-filesize"),
        OsString::from(stream_cap.to_string()),
        OsString::from("-D"),
        hdr_path.as_os_str().to_os_string(),
    ];
    if has_config {
        args.push(OsString::from("-K"));
        args.push(OsString::from("-"));
    }
    args.push(OsString::from("--"));
    args.push(OsString::from(url));
    Ok(args)
}

fn parse_curl_final_headers(raw: &[u8]) -> Result<(u16, Option<String>)> {
    let text = String::from_utf8_lossy(raw);
    let mut cur_status: Option<u16> = None;
    let mut cur_www_auth: Option<String> = None;
    let mut last_status: Option<u16> = None;
    let mut last_www_auth: Option<String> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            if let Some(st) = cur_status.take() {
                last_status = Some(st);
                last_www_auth = cur_www_auth.take();
            }
            cur_www_auth = None;
            continue;
        }
        if line.starts_with("HTTP/") {
            let status = line
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u16>().ok())
                .with_context(|| format!("malformed HTTP status line {line:?} in curl headers"))?;
            cur_status = Some(status);
            cur_www_auth = None;
        } else if cur_status.is_some() {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("www-authenticate") {
                    cur_www_auth = Some(v.trim().to_owned());
                }
            }
        }
    }
    if let Some(st) = cur_status {
        last_status = Some(st);
        last_www_auth = cur_www_auth;
    }
    let status = last_status.context("missing HTTP status line in curl response headers")?;
    Ok((status, last_www_auth))
}

fn curl_get_to_file(
    url: &str,
    accept_manifest: bool,
    token: &mut Option<ScopedToken>,
    out_file: &mut NamedTempFile,
    max_bytes: u64,
    allow_auth_retry: bool,
) -> Result<Option<u64>> {
    let origin = validate_https_url(url)?;
    let stream_cap = max_bytes.max(MAX_ERROR_BODY_BYTES);

    for attempt in 0..2 {
        out_file.as_file_mut().set_len(0)?;
        out_file.as_file_mut().seek(SeekFrom::Start(0))?;

        let hdr_tmp = NamedTempFile::new()?;
        let err_tmp = NamedTempFile::new()?;
        let cfg = build_curl_config(url, accept_manifest, token.as_ref())?;
        let args = build_curl_args(hdr_tmp.path(), url, stream_cap, !cfg.is_empty())?;

        let mut cmd = Command::new("curl");
        cmd.args(&args)
            .stdin(if cfg.is_empty() {
                Stdio::null()
            } else {
                Stdio::piped()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::from(err_tmp.reopen()?));

        let mut child = cmd
            .spawn()
            .with_context(|| format!("spawning `curl` for {url}"))?;
        if !cfg.is_empty() {
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(cfg.as_bytes())?;
                stdin.flush()?;
            }
        }

        let mut stdout = child.stdout.take().expect("piped curl stdout");
        let mut buf = [0u8; 64 * 1024];
        let mut total_written = 0u64;
        loop {
            let n = stdout.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total_written = total_written
                .checked_add(n as u64)
                .context("OCI response size overflow")?;
            if total_written > stream_cap {
                let _ = child.kill();
                let _ = child.wait();
                bail!("OCI response from {url} exceeds maximum {stream_cap} bytes");
            }
            out_file.as_file_mut().write_all(&buf[..n])?;
        }
        drop(stdout);

        let exit = child.wait()?;
        if !exit.success() {
            let mut err_file = err_tmp.reopen()?;
            let err_bytes = read_reader_bounded(&mut err_file, 4096, "curl stderr")
                .unwrap_or_default();
            let stderr = String::from_utf8_lossy(&err_bytes);
            bail!("curl failed for {url}: {}", stderr.trim());
        }

        let mut hdr_file = hdr_tmp.reopen()?;
        let hdr_bytes = read_reader_bounded(
            &mut hdr_file,
            MAX_HEADER_BYTES as u64,
            "curl response headers",
        )?;
        let (status, www_auth) = parse_curl_final_headers(&hdr_bytes)?;

        if status == 404 {
            return Ok(None);
        }
        if status == 401 && allow_auth_retry && attempt == 0 {
            if let Some(challenge) = www_auth {
                if let Some(tok) = fetch_bearer_token(&challenge)? {
                    *token = Some(ScopedToken::new(origin.clone(), tok)?);
                    continue;
                }
            }
        }
        ensure!(
            (200..300).contains(&status),
            "OCI registry {url} returned HTTP {status}"
        );
        ensure!(
            total_written <= max_bytes,
            "OCI response from {url} ({total_written} bytes) exceeds limit of {max_bytes} bytes"
        );
        out_file.as_file_mut().flush()?;
        return Ok(Some(total_written));
    }
    unreachable!()
}

#[derive(Debug, Default, PartialEq, Eq)]
struct BearerChallenge {
    realm: Option<String>,
    service: Option<String>,
    scope: Option<String>,
}

fn parse_bearer_challenge(challenge: &str) -> Option<BearerChallenge> {
    let trimmed = challenge.trim();
    if trimmed.len() < 7
        || !trimmed[..6].eq_ignore_ascii_case("bearer")
        || !trimmed.as_bytes()[6].is_ascii_whitespace()
    {
        return None;
    }
    let mut rest = trimmed[6..].trim_start();
    let mut out = BearerChallenge::default();
    while !rest.is_empty() {
        let eq = rest.find('=')?;
        let key = rest[..eq].trim().to_ascii_lowercase();
        let after_eq = rest[eq + 1..].trim_start();
        let (val, next_rest) = if let Some(quoted) = after_eq.strip_prefix('"') {
            let mut val = String::new();
            let mut chars = quoted.char_indices();
            let mut closed_at = None;
            while let Some((idx, ch)) = chars.next() {
                if ch == '\\' {
                    if let Some((_, esc)) = chars.next() {
                        val.push(esc);
                    }
                } else if ch == '"' {
                    closed_at = Some(idx + 1);
                    break;
                } else {
                    val.push(ch);
                }
            }
            let end = closed_at?;
            (val, quoted[end..].trim_start())
        } else {
            let end = after_eq.find(',').unwrap_or(after_eq.len());
            (after_eq[..end].trim().to_owned(), after_eq[end..].trim_start())
        };
        match key.as_str() {
            "realm" => out.realm = Some(val),
            "service" => out.service = Some(val),
            "scope" => out.scope = Some(val),
            _ => {}
        }
        if let Some(after_comma) = next_rest.strip_prefix(',') {
            rest = after_comma.trim_start();
        } else if next_rest.is_empty() {
            break;
        } else {
            return None;
        }
    }
    Some(out)
}

fn fetch_bearer_token(challenge: &str) -> Result<Option<String>> {
    let Some(parsed) = parse_bearer_challenge(challenge) else {
        return Ok(None);
    };
    let Some(realm_url) = parsed.realm else {
        return Ok(None);
    };
    // Require HTTPS for WWW-Authenticate realms to avoid credential downgrade or curl scheme abuse.
    let _ = validate_https_url(&realm_url).with_context(|| "invalid WWW-Authenticate realm URL")?;
    let mut url = realm_url;
    let mut sep = if url.contains('?') { '&' } else { '?' };
    if let Some(svc) = parsed.service {
        url.push(sep);
        url.push_str("service=");
        url.push_str(&pct_encode(&svc));
        sep = '&';
    }
    if let Some(sc) = parsed.scope {
        url.push(sep);
        url.push_str("scope=");
        url.push_str(&pct_encode(&sc));
    }
    let _ = validate_https_url(&url).with_context(|| "invalid token request URL")?;

    let mut tmp = NamedTempFile::new()?;
    let mut no_tok = None;
    if curl_get_to_file(&url, false, &mut no_tok, &mut tmp, MAX_TOKEN_BYTES, false)?.is_none() {
        return Ok(None);
    }
    let mut f = tmp.reopen()?;
    let bytes = read_reader_bounded(&mut f, MAX_TOKEN_BYTES, "OCI bearer token response")?;
    let json: Value = serde_json::from_slice(&bytes)?;
    let tok = json
        .get("token")
        .or_else(|| json.get("access_token"))
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    if let Some(ref t) = tok {
        validate_bearer_token(t)?;
    }
    Ok(tok)
}

fn resolve_redirect_url(base_url: &str, location: &str) -> String {
    if location.starts_with("http://") || location.starts_with("https://") {
        return location.to_owned();
    }
    if let Some(scheme_pos) = base_url.find("://") {
        let after = &base_url[scheme_pos + 3..];
        let origin = match after.find('/') {
            Some(i) => &base_url[..scheme_pos + 3 + i],
            None => base_url,
        };
        if location.starts_with('/') {
            return format!("{origin}{location}");
        }
        let dir = match base_url.rfind('/') {
            Some(i) if i >= scheme_pos + 3 => &base_url[..=i],
            _ => origin,
        };
        return format!("{dir}{location}");
    }
    location.to_owned()
}

fn pct_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use cfs_cas::verify::VerifyConfig;
    use composefs::erofs::writer::{mkfs_erofs, ValidatedFileSystem};
    use composefs::fsverity::Sha256HashValue;
    use composefs::generic_tree::Stat;
    use composefs::tree::FileSystem;
    use std::collections::BTreeMap;
    use std::fs;

    fn minimal_empty_erofs() -> Vec<u8> {
        let fs = FileSystem::<Sha256HashValue>::new(Stat {
            st_mode: 0o755,
            st_uid: 0,
            st_gid: 0,
            st_mtim_sec: 0,
            st_mtim_nsec: 0,
            xattrs: BTreeMap::new(),
        });
        mkfs_erofs(&ValidatedFileSystem::new(fs).unwrap()).into_vec()
    }

    fn write_ocidir_with_tar_entry(layout: &Path, entry_path: &str, erofs: &[u8]) {
        let mut layer_tar = Vec::new();
        {
            let mut tar = tar::Builder::new(&mut layer_tar);
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_mode(0o444);
            header.set_size(erofs.len() as u64);
            header.set_cksum();
            tar.append_data(&mut header, entry_path, erofs).unwrap();
            tar.finish().unwrap();
        }
        let layer_hex = format!("{:x}", Sha256::digest(&layer_tar));
        let blobs = layout.join("blobs/sha256");
        fs::create_dir_all(&blobs).unwrap();
        fs::write(blobs.join(&layer_hex), &layer_tar).unwrap();

        let config_bytes = br#"{"architecture":"unknown","os":"linux"}"#;
        let config_hex = format!("{:x}", Sha256::digest(config_bytes));
        fs::write(blobs.join(&config_hex), config_bytes).unwrap();

        let manifest_bytes = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": format!("sha256:{config_hex}"),
                "size": config_bytes.len(),
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": format!("sha256:{layer_hex}"),
                "size": layer_tar.len(),
            }]
        }))
        .unwrap();
        let manifest_hex = format!("{:x}", Sha256::digest(&manifest_bytes));
        fs::write(blobs.join(&manifest_hex), &manifest_bytes).unwrap();

        let index_bytes = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "manifests": [{
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": format!("sha256:{manifest_hex}"),
                "size": manifest_bytes.len(),
            }]
        }))
        .unwrap();
        fs::write(layout.join("index.json"), index_bytes).unwrap();
    }

    #[test]
    fn remote_tar_entry_name_cannot_override_local_dest_ref() {
        let tmp = tempfile::tempdir().unwrap();
        let erofs = minimal_empty_erofs();

        // Single mismatched image candidate in layer must be rejected rather than aliased.
        let mismatch_layout = tmp.path().join("ocidir-mismatch");
        let mismatch_cas = tmp.path().join("cas-mismatch");
        write_ocidir_with_tar_entry(&mismatch_layout, "images/refs/sshd.cfs", &erofs);
        let mismatch_err = pull_oci(
            &format!("ocidir://{}", mismatch_layout.display()),
            &PullOptions {
                cas: mismatch_cas.clone(),
                image: "app".into(),
                dest_image: None,
                native_dir: None,
                require_verity: false,
                verify_existing: false,
                unsigned: true,
                verify: VerifyConfig::default(),
            },
        )
        .unwrap_err();
        assert!(
            format!("{mismatch_err:#}").contains("none matches requested ref"),
            "expected mismatched single candidate rejection, got: {mismatch_err:#}"
        );
        assert!(!mismatch_cas.join("images/refs/sshd.cfs").exists());
        assert!(!mismatch_cas.join("images/refs/app.cfs").exists());

        // Even when a layer uses a different prefix matching `<ref>`, it must not
        // override the local destination ref path or an explicit `dest_image`.
        let layout = tmp.path().join("ocidir");
        let cas = tmp.path().join("cas");
        write_ocidir_with_tar_entry(&layout, "custom/prefix/app.cfs", &erofs);

        let report = pull_oci(
            &format!("ocidir://{}", layout.display()),
            &PullOptions {
                cas: cas.clone(),
                image: "app".into(),
                dest_image: None,
                native_dir: None,
                require_verity: false,
                verify_existing: false,
                unsigned: true,
                verify: VerifyConfig::default(),
            },
        )
        .unwrap();

        assert_eq!(report.ref_name, "app.cfs");
        assert!(cas.join("images/refs/app.cfs").exists());
        assert!(
            !cas.join("images/refs/custom/prefix/app.cfs").exists(),
            "remote tar entry prefix must never override local ref app.cfs"
        );

        let report_explicit = pull_oci(
            &format!("ocidir://{}", layout.display()),
            &PullOptions {
                cas: cas.clone(),
                image: "app".into(),
                dest_image: Some("custom/target.cfs".into()),
                native_dir: None,
                require_verity: false,
                verify_existing: false,
                unsigned: true,
                verify: VerifyConfig::default(),
            },
        )
        .unwrap();
        assert_eq!(report_explicit.ref_name, "custom/target.cfs");
        assert!(cas.join("images/refs/custom/target.cfs").exists());
        assert!(!cas.join("images/refs/custom/prefix/app.cfs").exists());
    }

    #[test]
    fn split_image_tag_parses_tag_or_defaults_to_latest() {
        assert_eq!(split_image_tag("app"), ("app", "latest"));
        assert_eq!(split_image_tag("app.cfs:v2"), ("app.cfs", "v2"));
        assert_eq!(split_image_tag("team/app:release"), ("team/app", "release"));
        assert_eq!(split_image_tag("host:5000/app"), ("host:5000/app", "latest"));
    }

    #[test]
    fn parse_oci_source_handles_all_schemes() {
        let dir = parse_oci_source("ocidir:///srv/oci-layout").unwrap();
        assert!(matches!(dir.backend, OciBackend::Dir(ref p) if p == Path::new("/srv/oci-layout")));
        assert_eq!(dir.prefix, "");

        let oci = parse_oci_source("oci://ghcr.io/costinm/cfs").unwrap();
        assert!(matches!(oci.backend, OciBackend::Http { ref base } if base == "https://ghcr.io"));
        assert_eq!(oci.prefix, "costinm/cfs");

        let http = parse_oci_source("http://127.0.0.1:5000/cfs").unwrap();
        assert!(matches!(http.backend, OciBackend::Http { ref base } if base == "http://127.0.0.1:5000"));
        assert_eq!(http.prefix, "cfs");

        let bare = parse_oci_source("registry.example:8443/org/cfs").unwrap();
        assert!(matches!(bare.backend, OciBackend::Http { ref base } if base == "https://registry.example:8443"));
        assert_eq!(bare.prefix, "org/cfs");
    }

    #[test]
    fn initial_token_scoping_enforces_https_and_host() {
        assert_eq!(
            initial_token_for_base("http://127.0.0.1:5000", Some("t1"), Some("ghp")).unwrap(),
            None
        );
        assert_eq!(
            initial_token_for_base("http://ghcr.io", Some("t1"), Some("ghp")).unwrap(),
            None
        );
        assert_eq!(
            initial_token_for_base("https://evil.example", None, Some("ghp")).unwrap(),
            None
        );

        let ghcr_tok = initial_token_for_base("https://GHCR.IO:443", None, Some("ghp_123"))
            .unwrap()
            .expect("GITHUB_TOKEN should apply to https://ghcr.io");
        assert_eq!(
            ghcr_tok.for_url("https://ghcr.io/v2/org/app/manifests/latest"),
            Some("ghp_123")
        );
        assert_eq!(
            ghcr_tok.for_url("https://GHCR.IO:443/v2/org/app/manifests/latest"),
            Some("ghp_123")
        );
        assert_eq!(
            ghcr_tok.for_url("http://ghcr.io/v2/org/app/manifests/latest"),
            None
        );
        assert_eq!(
            ghcr_tok.for_url("https://ghcr.io:8443/v2/org/app/manifests/latest"),
            None
        );
        assert_eq!(ghcr_tok.for_url("https://cdn.example/blob"), None);

        let custom_tok =
            initial_token_for_base("https://registry.example:8443", Some("cfs_tok"), Some("ghp"))
                .unwrap()
                .expect("CFS_OCI_TOKEN should apply to explicit HTTPS registry");
        assert_eq!(
            custom_tok.for_url("https://registry.example:8443/v2/cfs/app/blobs/sha256:aa"),
            Some("cfs_tok")
        );
        assert_eq!(
            custom_tok.for_url("https://registry.example/v2/cfs/app/blobs/sha256:aa"),
            None
        );

        for bad in ["tok\r\nX: 1", "tok\"q", "tok\\b", "tok space", "tok\0nul", ""] {
            assert!(
                validate_bearer_token(bad).is_err(),
                "expected invalid token error for {bad:?}"
            );
        }
    }

    #[test]
    fn curl_args_never_contain_token_and_enforce_proto_and_dashdash() {
        let secret = "super_secret_bearer_tok_123";
        let tok = ScopedToken::new("https://ghcr.io".into(), secret.into()).unwrap();
        let url = "https://ghcr.io/v2/org/app/manifests/latest";

        let cfg = build_curl_config(url, true, Some(&tok)).unwrap();
        assert!(cfg.contains(&format!("header = \"Authorization: Bearer {secret}\"\n")));
        assert!(cfg.contains("header = \"Accept: "));

        let cfg_other = build_curl_config("https://cdn.example/blob", false, Some(&tok)).unwrap();
        assert!(cfg_other.is_empty());

        let args = build_curl_args(Path::new("/tmp/hdr"), url, 4096, true).unwrap();
        assert!(
            !args.iter().any(|a| a.to_string_lossy().contains(secret)),
            "Bearer token must never appear in curl argv: {args:?}"
        );
        assert!(args.windows(2).any(|w| w == ["--proto", "=https"]));
        assert!(args.windows(2).any(|w| w == ["--proto-redir", "=https"]));
        assert!(args.windows(2).any(|w| w == ["-K", "-"]));
        assert_eq!(args[args.len() - 2..], ["--", url]);
    }

    #[test]
    fn www_authenticate_challenge_and_realm_validation() {
        let parsed = parse_bearer_challenge(
            r#"Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:org/app:pull,push""#,
        )
        .unwrap();
        assert_eq!(parsed.realm.as_deref(), Some("https://ghcr.io/token"));
        assert_eq!(parsed.service.as_deref(), Some("ghcr.io"));
        assert_eq!(parsed.scope.as_deref(), Some("repository:org/app:pull,push"));

        for bad_realm in [
            "http://auth.example/token",
            "file:///etc/passwd",
            "-K/etc/passwd",
            "--config=/tmp/evil",
            "https://ghcr.io@evil.example/token",
            "https://auth.example/token\r\nX-Inject: 1",
            "https://auth.example/token\" -o /tmp/pwn",
            "https://auth.example/token#frag",
            "https://auth.example/token extra",
        ] {
            assert!(
                validate_https_url(bad_realm).is_err(),
                "expected validate_https_url to reject {bad_realm:?}"
            );
            let escaped = bad_realm.replace('\\', "\\\\").replace('"', "\\\"");
            let challenge = format!("Bearer realm=\"{escaped}\",service=\"x\"");
            assert!(
                fetch_bearer_token(&challenge).is_err(),
                "expected fetch_bearer_token to reject realm {bad_realm:?}"
            );
            let raw_challenge = format!("Bearer realm=\"{bad_realm}\",service=\"x\"");
            assert!(
                !matches!(fetch_bearer_token(&raw_challenge), Ok(Some(_))),
                "expected fetch_bearer_token not to accept raw realm {bad_realm:?}"
            );
        }
    }

    #[test]
    fn parse_curl_final_headers_uses_last_hop() {
        let redirected_401 = b"HTTP/1.1 302 Found\r\nLocation: https://b.example/\r\nWWW-Authenticate: Bearer realm=\"file:///bad\"\r\n\r\nHTTP/2 401\r\nwww-authenticate: Bearer realm=\"https://b.example/token\",service=\"b\"\r\n\r\n";
        let (status, auth) = parse_curl_final_headers(redirected_401).unwrap();
        assert_eq!(status, 401);
        assert_eq!(
            auth.as_deref(),
            Some("Bearer realm=\"https://b.example/token\",service=\"b\"")
        );

        let redirected_200 = b"HTTP/1.1 302 Found\r\nLocation: https://cdn.example/\r\n\r\nHTTP/2 200 \r\ncontent-type: application/octet-stream\r\n\r\n";
        let (status, auth) = parse_curl_final_headers(redirected_200).unwrap();
        assert_eq!(status, 200);
        assert_eq!(auth, None);
    }

    #[test]
    fn plain_http_and_descriptor_enforce_size_limits() {
        use std::net::TcpListener;

        fn spawn_raw_http_once(response: Vec<u8>) -> (String, std::sync::mpsc::Receiver<String>) {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                if let Ok((mut stream, _)) = listener.accept() {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut req = Vec::new();
                    let mut buf = [0u8; 4096];
                    loop {
                        match stream.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                req.extend_from_slice(&buf[..n]);
                                if req.windows(4).any(|w| w == b"\r\n\r\n") {
                                    break;
                                }
                            }
                        }
                    }
                    let _ = tx.send(String::from_utf8_lossy(&req).into_owned());
                    let _ = stream.write_all(&response);
                    let _ = stream.flush();
                }
            });
            (format!("http://{addr}"), rx)
        }

        // Plain http:// must not receive Authorization headers and must work within caps.
        let (base, rx) = spawn_raw_http_once(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".to_vec(),
        );
        let src = parse_oci_source(&base).unwrap();
        let mut tok = Some(ScopedToken::new("https://other.example".into(), "secret".into()).unwrap());
        let fetched = http_fetch_bytes(&src, "/v2/app/manifests/latest", true, &mut tok, 1024).unwrap();
        assert!(matches!(fetched, HttpFetch::Ok(b) if b == b"hello"));
        let req = rx.recv().unwrap();
        assert!(!req.to_ascii_lowercase().contains("authorization:"));

        // Oversize header line rejected.
        let long_hdr = format!(
            "HTTP/1.1 200 OK\r\nX-Big: {}\r\nContent-Length: 1\r\n\r\na",
            "x".repeat(MAX_HEADER_LINE_BYTES + 128)
        );
        let (base, _rx) = spawn_raw_http_once(long_hdr.into_bytes());
        let mut out = Vec::new();
        assert!(plain_http_get(&format!("{base}/test"), false, &mut out, 1024, 0).is_err());

        // Too many header lines rejected.
        let mut many_hdrs = String::from("HTTP/1.1 200 OK\r\n");
        for i in 0..=MAX_HEADER_LINES {
            many_hdrs.push_str(&format!("X-H-{i}: 1\r\n"));
        }
        many_hdrs.push_str("Content-Length: 1\r\n\r\na");
        let (base, _rx) = spawn_raw_http_once(many_hdrs.into_bytes());
        let mut out = Vec::new();
        assert!(plain_http_get(&format!("{base}/test"), false, &mut out, 1024, 0).is_err());

        // Oversize Content-Length rejected.
        let oversize = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\nhello",
            MAX_MANIFEST_BYTES + 1
        );
        let (base, _rx) = spawn_raw_http_once(oversize.into_bytes());
        let src = parse_oci_source(&base).unwrap();
        let mut no_tok = None;
        assert!(http_fetch_bytes(&src, "/v2/a/manifests/latest", true, &mut no_tok, MAX_MANIFEST_BYTES).is_err());

        // Oversize chunked body rejected.
        let oversized_chunk = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\n0123456789abcdef\r\n0\r\n\r\n".to_vec();
        let (base, _rx) = spawn_raw_http_once(oversized_chunk);
        let mut out = Vec::new();
        assert!(plain_http_get(&format!("{base}/blob"), false, &mut out, 8, 0).is_err());

        // Descriptor.size is required and enforced against blob length.
        for bad_desc in [
            serde_json::json!({ "digest": format!("sha256:{}", "a".repeat(64)) }),
            serde_json::json!({ "digest": format!("sha256:{}", "a".repeat(64)), "size": -1 }),
            serde_json::json!({ "digest": format!("sha256:{}", "a".repeat(64)), "size": "10" }),
            serde_json::json!({ "digest": format!("sha256:{}", "A".repeat(64)), "size": 10 }),
        ] {
            assert!(parse_descriptor(&bad_desc).is_err(), "{bad_desc}");
        }

        let tmp = tempfile::tempdir().unwrap();
        let layout = tmp.path().join("ocidir-bad-size");
        let erofs = minimal_empty_erofs();
        write_ocidir_with_tar_entry(&layout, "images/refs/app.cfs", &erofs);
        // Corrupt declared layer size in the manifest while leaving valid manifest digest.
        let index: Value = serde_json::from_slice(&fs::read(layout.join("index.json")).unwrap()).unwrap();
        let m_digest = index["manifests"][0]["digest"].as_str().unwrap();
        let m_hex = m_digest.strip_prefix("sha256:").unwrap();
        let m_path = layout.join("blobs/sha256").join(m_hex);
        let mut manifest: Value = serde_json::from_slice(&fs::read(&m_path).unwrap()).unwrap();
        manifest["layers"][0]["size"] = serde_json::json!(manifest["layers"][0]["size"].as_u64().unwrap() + 1);
        let new_m_bytes = serde_json::to_vec(&manifest).unwrap();
        let new_m_hex = format!("{:x}", Sha256::digest(&new_m_bytes));
        fs::write(layout.join("blobs/sha256").join(&new_m_hex), &new_m_bytes).unwrap();
        fs::write(
            layout.join("index.json"),
            serde_json::to_vec(&serde_json::json!({
                "schemaVersion": 2,
                "manifests": [{
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": format!("sha256:{new_m_hex}"),
                    "size": new_m_bytes.len(),
                }]
            }))
            .unwrap(),
        )
        .unwrap();

        let cas = tmp.path().join("cas-bad-size");
        let err = pull_oci(
            &format!("ocidir://{}", layout.display()),
            &PullOptions {
                cas,
                image: "app".into(),
                dest_image: None,
                native_dir: None,
                require_verity: false,
                verify_existing: false,
                unsigned: true,
                verify: VerifyConfig::default(),
            },
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("size mismatch"),
            "expected blob size mismatch error, got: {err:#}"
        );
    }

    #[test]
    fn oci_target_splitting_handles_schemes_and_bare_hosts() {
        assert_eq!(
            split_oci_target("ocidir:///srv/layout/app").unwrap(),
            Some(("ocidir:///srv/layout".into(), "app.cfs".into()))
        );
        assert_eq!(
            split_oci_target("ocidir:///srv/layout/app.cfs:v2").unwrap(),
            Some(("ocidir:///srv/layout".into(), "app.cfs:v2".into()))
        );
        assert!(split_oci_target("ocidir:///app").is_err());
        assert!(split_oci_target("https://example.com/").is_err());

        assert_eq!(
            split_oci_target("ghcr.io/org/app").unwrap(),
            Some(("ghcr.io/org".into(), "app.cfs".into()))
        );
        assert_eq!(
            split_oci_target("builder.example/app").unwrap(),
            Some(("builder.example".into(), "app.cfs".into()))
        );
        for non_oci in [
            "ssh://host",
            "ssh://host/app",
            "tcp://127.0.0.1:4567/app",
            "unix:///run/cfs.sock",
            "signer:costinm/ssh-mesh/ssh-mesh-2",
            "signer.example:costinm/ssh-mesh/ssh-mesh-2",
        ] {
            assert!(!is_oci_remote(non_oci), "{non_oci}");
            assert_eq!(split_oci_target(non_oci).unwrap(), None, "{non_oci}");
        }
        assert_eq!(
            split_oci_target("localhost:5000/org/app").unwrap(),
            Some(("localhost:5000/org".into(), "app.cfs".into()))
        );
    }
}
