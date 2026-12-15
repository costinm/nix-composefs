//! Pull composefs images and backing objects from OCI Distribution endpoints
//! (`http://`, `https://`, `oci://`, `ocidir:///`) without OpenSSL.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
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
use cfs_cas::verity::{compute_verity, parse_object_pathname};
use cfs_cas::{PullOptions, SyncReport};

const OCI_ACCEPT: &str = "application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.docker.distribution.manifest.list.v2+json";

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
    #[allow(dead_code)]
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
        let verify_name = opts
            .dest_image
            .as_deref()
            .unwrap_or_else(|| sec_image.split(':').next().unwrap_or(sec_image));
        if opts.verify.is_enabled() {
            verify_bundle(&opts.verify, verify_name, &sec_bundle, Some(&opts.cas))?;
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
        !(opts.insecure && opts.require_verity),
        "--unsigned/--insecure and --require-verity cannot be used together"
    );
    let (raw_ref, tag) = split_image_tag(&opts.image);
    validate_ref_name(raw_ref)?;
    let dest_raw = opts.dest_image.as_deref().unwrap_or(raw_ref);
    validate_ref_name(dest_raw)?;

    let src = parse_oci_source(base)?;
    let (manifests, repo_used) = resolve_manifests(&src, raw_ref, tag)?;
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
    let mut found_bundle: Option<(String, RefBundle)> = None;

    for layer in &scan_order {
        let blob = fetch_verified_layer_blob(&src, &repo_used, layer, &mut blob_cache)?;
        if let Some(found) = scan_layer_for_bundle(blob, &layer.media_type, raw_ref)? {
            found_bundle = Some(found);
            break;
        }
    }

    let (resolved_ref, bundle) = found_bundle.with_context(|| {
        format!(
            "no composefs EROFS image found in OCI layers for {}/{}:{}",
            base, repo_used, tag
        )
    })?;
    let dest_ref = opts.dest_image.as_deref().unwrap_or(&resolved_ref);
    validate_ref_name(dest_ref)?;

    if let Some(expected) = expected_digest {
        ensure!(
            bundle.digest == expected,
            "EROFS digest mismatch across builders: expected {}, got {}",
            hex::encode(expected),
            hex::encode(bundle.digest)
        );
    }

    if opts.verify.is_enabled() {
        verify_bundle(&opts.verify, dest_ref, &bundle, Some(&opts.cas))?;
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
            opts.insecure,
        )?;
        let mut missing: HashSet<[u8; 32]> = missing_vec.into_iter().collect();

        if !missing.is_empty() {
            for layer in &all_layers {
                if missing.is_empty() {
                    break;
                }
                let blob = fetch_verified_layer_blob(&src, &repo_used, layer, &mut blob_cache)?;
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
                            opts.insecure,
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
            opts.insecure,
        )?;
        store.commit_ref_native(
            dest_ref,
            &bundle,
            &native_root,
            opts.require_verity,
            opts.insecure,
        )?;
        plan.required.len()
    } else {
        let required = collect_objects(&bundle.erofs)?;
        let missing_vec = store.find_missing_objects(
            &required,
            opts.require_verity,
            opts.verify_existing,
            opts.insecure,
        )?;
        let mut missing: HashSet<[u8; 32]> = missing_vec.into_iter().collect();

        if !missing.is_empty() {
            for layer in &all_layers {
                if missing.is_empty() {
                    break;
                }
                let blob = fetch_verified_layer_blob(&src, &repo_used, layer, &mut blob_cache)?;
                let (count, bytes) =
                    extract_missing_objects(blob, &layer.media_type, &mut missing, |digest, r| {
                        store
                            .write_verified_object_from_reader(
                                digest,
                                r,
                                opts.require_verity,
                                opts.insecure,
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

        store.commit_ref_and_sidecars(dest_ref, &bundle, opts.require_verity, opts.insecure)?;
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
    let src = parse_oci_source(base)?;
    let (manifests, repo_used) = resolve_manifests(&src, raw_ref, tag)?;
    let mut all_layers = Vec::new();
    for m in &manifests {
        all_layers.extend(parse_manifest_layers(m)?);
    }
    let mut blob_cache = HashMap::new();
    for layer in all_layers.iter().rev() {
        let blob = fetch_verified_layer_blob(&src, &repo_used, layer, &mut blob_cache)?;
        if let Some((_, bundle)) = scan_layer_for_bundle(blob, &layer.media_type, raw_ref)? {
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

fn split_image_tag(spec: &str) -> (&str, &str) {
    if let Some((name, tag)) = spec.rsplit_once(':') {
        if !tag.is_empty() && !tag.contains('/') {
            return (name, tag);
        }
    }
    (spec, "latest")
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
    let (authority, path_prefix) = match after_scheme.split_once('/') {
        Some((auth, rest)) => (auth, rest.trim_matches('/').to_owned()),
        None => (after_scheme, String::new()),
    };
    ensure!(!authority.is_empty(), "empty host in OCI remote {base:?}");
    Ok(OciSource {
        backend: OciBackend::Http {
            base: format!("{scheme}://{authority}"),
        },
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
    if !raw_ref.ends_with(".cfs")
        && !raw_ref.ends_with(".composefs")
        && !raw_ref.ends_with(".erofs")
    {
        let legacy = format!("{raw_ref}.composefs");
        if !out.contains(&legacy) {
            out.push(legacy);
        }
    } else if let Some(stem) = raw_ref.strip_suffix(".cfs") {
        out.push(format!("{stem}.composefs"));
    }
    out
}

fn resolve_manifests(
    src: &OciSource,
    raw_ref: &str,
    tag: &str,
) -> Result<(Vec<Value>, String)> {
    match &src.backend {
        OciBackend::Dir(layout) => {
            let index_path = layout.join("index.json");
            let index_bytes = fs::read(&index_path)
                .with_context(|| format!("reading OCI layout index {:?}", index_path))?;
            let index: Value = serde_json::from_slice(&index_bytes)
                .with_context(|| format!("parsing {:?}", index_path))?;
            let manifests = index["manifests"]
                .as_array()
                .context("OCI index.json missing `manifests` array")?;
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
            let manifest_bytes = fs::read(layout.join("blobs/sha256").join(&desc.digest_hex))
                .with_context(|| format!("reading manifest blob {}", desc.digest))?;
            let val: Value = serde_json::from_slice(&manifest_bytes)?;
            let expanded = expand_manifest_or_index(src, "", val)?;
            Ok((expanded, raw_ref.to_owned()))
        }
        OciBackend::Http { .. } => {
            let candidates = candidate_ref_names(raw_ref);
            let mut token_cache: Option<String> = initial_token();
            for cand in &candidates {
                let repo = join_repo(&src.prefix, cand);
                let path = format!("/v2/{repo}/manifests/{tag}");
                match http_fetch_bytes(src, &path, true, &mut token_cache)? {
                    HttpFetch::Ok(bytes) => {
                        let val: Value = serde_json::from_slice(&bytes).with_context(|| {
                            format!("parsing OCI manifest JSON from {path}")
                        })?;
                        let expanded = expand_manifest_or_index(src, &repo, val)?;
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
                        match http_fetch_bytes(src, &path, true, &mut token_cache)? {
                            HttpFetch::Ok(bytes) => {
                                let val: Value = serde_json::from_slice(&bytes)?;
                                let expanded = expand_manifest_or_index(src, &repo, val)?;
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

fn expand_manifest_or_index(src: &OciSource, repo: &str, val: Value) -> Result<Vec<Value>> {
    if val.get("layers").and_then(|v| v.as_array()).is_some() {
        return Ok(vec![val]);
    }
    let Some(entries) = val.get("manifests").and_then(|v| v.as_array()) else {
        bail!("OCI response is neither an image manifest nor an image index");
    };
    let mut token_cache = initial_token();
    let mut descs = Vec::with_capacity(entries.len());
    for entry in entries {
        descs.push(parse_descriptor(entry)?);
    }
    // Prefer `images` / `objects` annotated entries first if InitOS index annotations exist.
    descs.sort_by_key(|d| match d.role.as_deref() {
        Some("images") => 0u8,
        Some("objects") => 1u8,
        Some("firmware") => 2u8,
        _ => 3u8,
    });
    let mut out = Vec::with_capacity(descs.len());
    for desc in descs {
        let bytes = match &src.backend {
            OciBackend::Dir(layout) => fs::read(layout.join("blobs/sha256").join(&desc.digest_hex))
                .with_context(|| format!("reading child manifest {}", desc.digest))?,
            OciBackend::Http { .. } => {
                let path = format!("/v2/{repo}/manifests/{}", desc.digest);
                match http_fetch_bytes(src, &path, true, &mut token_cache)? {
                    HttpFetch::Ok(b) => b,
                    HttpFetch::NotFound => {
                        bail!("missing child manifest {} at {path}", desc.digest)
                    }
                }
            }
        };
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
    let digest_hex = digest
        .strip_prefix("sha256:")
        .with_context(|| format!("unsupported non-sha256 OCI digest {digest:?}"))?
        .to_owned();
    ensure!(
        digest_hex.len() == 64 && digest_hex.bytes().all(|b| b.is_ascii_hexdigit()),
        "malformed sha256 digest {digest:?}"
    );
    let media_type = val["mediaType"]
        .as_str()
        .unwrap_or("application/vnd.oci.image.layer.v1.tar")
        .to_owned();
    let size = val["size"].as_u64().unwrap_or(0);
    let role = val["annotations"]["info.webinf.initos.role"]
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
) -> Result<&'a mut DownloadedBlob> {
    if !cache.contains_key(&desc.digest) {
        let blob = match &src.backend {
            OciBackend::Dir(layout) => {
                let path = layout.join("blobs/sha256").join(&desc.digest_hex);
                let mut f = File::open(&path)
                    .with_context(|| format!("opening OCI blob {:?}", path))?;
                let mut hasher = Sha256::new();
                io::copy(&mut f, &mut hasher)?;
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
                let mut token_cache = initial_token();
                let path = format!("/v2/{repo}/blobs/{}", desc.digest);
                let tmp = http_fetch_to_tempfile(src, &path, &desc.digest_hex, &mut token_cache)?;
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
) -> Result<Option<(String, RefBundle)>> {
    let reader = open_layer_tar_reader(blob, media_type)?;
    let mut tar = Archive::new(reader);

    let norm_ref = normalize_ref_name(raw_ref);
    let legacy_ref = raw_ref
        .strip_suffix(".cfs")
        .map(|s| format!("{s}.composefs"))
        .unwrap_or_else(|| format!("{raw_ref}.composefs"));
    let ref_leaf = Path::new(raw_ref)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(raw_ref);

    let mut image_candidates: Vec<(String, Vec<u8>)> = Vec::new();
    let mut raw_sidecars: Vec<(String, Vec<u8>)> = Vec::new();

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
            if size <= MAX_SIDECAR_SIZE as u64 {
                let mut data = Vec::with_capacity(size as usize);
                entry.read_to_end(&mut data)?;
                raw_sidecars.push((clean.to_owned(), data));
            }
            continue;
        }
        if looks_like_image_entry(clean, raw_ref, &norm_ref, &legacy_ref, ref_leaf) {
            let size = entry.header().size()?;
            ensure!(
                size <= MAX_CONTROL_FRAME as u64,
                "OCI EROFS entry {clean:?} exceeds max size"
            );
            let mut data = Vec::with_capacity(size as usize);
            entry.read_to_end(&mut data)?;
            image_candidates.push((clean.to_owned(), data));
        }
    }

    let selected = pick_image_candidate(&image_candidates, raw_ref, &norm_ref, &legacy_ref);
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

    let resolved_name = img_path
        .strip_prefix("images/refs/")
        .or_else(|| img_path.strip_prefix("images/"))
        .map(str::to_owned)
        .filter(|n| validate_ref_name(n).is_ok())
        .unwrap_or_else(|| normalize_ref_name(raw_ref));

    Ok(Some((
        resolved_name,
        RefBundle {
            digest,
            erofs,
            sidecars,
        },
    )))
}

fn looks_like_image_entry(
    clean: &str,
    raw_ref: &str,
    norm_ref: &str,
    legacy_ref: &str,
    ref_leaf: &str,
) -> bool {
    let want_paths = [
        format!("images/refs/{raw_ref}"),
        format!("images/refs/{norm_ref}"),
        format!("images/refs/{legacy_ref}"),
        format!("images/{raw_ref}"),
        format!("images/{norm_ref}"),
        format!("images/{legacy_ref}"),
        raw_ref.to_owned(),
        norm_ref.to_owned(),
        legacy_ref.to_owned(),
    ];
    if want_paths.iter().any(|p| p == clean) {
        return true;
    }
    clean == format!("images/{ref_leaf}")
        || clean.ends_with(&format!("/{norm_ref}"))
        || clean.ends_with(&format!("/{legacy_ref}"))
        || clean.ends_with(".cfs")
        || clean.ends_with(".composefs")
}

fn pick_image_candidate(
    candidates: &[(String, Vec<u8>)],
    raw_ref: &str,
    norm_ref: &str,
    legacy_ref: &str,
) -> Option<(String, Vec<u8>)> {
    let exact_prefs = [
        format!("images/refs/{raw_ref}"),
        format!("images/refs/{norm_ref}"),
        format!("images/refs/{legacy_ref}"),
        format!("images/{raw_ref}"),
        format!("images/{norm_ref}"),
        format!("images/{legacy_ref}"),
    ];
    for pref in &exact_prefs {
        if let Some(found) = candidates.iter().find(|(p, _)| p == pref) {
            return Some(found.clone());
        }
    }
    candidates.first().cloned()
}

fn is_sidecar_tar_path(clean: &str) -> bool {
    clean.ends_with(".sig") || clean.ends_with(".db.sig") || clean.ends_with(".basedir")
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

fn initial_token() -> Option<String> {
    env_string(&["CFS_OCI_TOKEN", "GITHUB_TOKEN"])
}

fn http_fetch_bytes(
    src: &OciSource,
    path: &str,
    accept_manifest: bool,
    token: &mut Option<String>,
) -> Result<HttpFetch> {
    let OciBackend::Http { base } = &src.backend else {
        unreachable!("http_fetch_bytes called on non-HTTP source");
    };
    let url = format!("{base}{path}");
    if url.starts_with("http://") {
        let mut buf = Vec::new();
        let found = plain_http_get(&url, accept_manifest, token, &mut buf, 0)?;
        if found {
            Ok(HttpFetch::Ok(buf))
        } else {
            Ok(HttpFetch::NotFound)
        }
    } else {
        let mut tmp = NamedTempFile::new().context("creating curl scratch file")?;
        if curl_get_to_file(&url, accept_manifest, token, &mut tmp)? {
            let bytes = fs::read(tmp.path())?;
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
    token: &mut Option<String>,
) -> Result<NamedTempFile> {
    let OciBackend::Http { base } = &src.backend else {
        unreachable!("http_fetch_to_tempfile called on non-HTTP source");
    };
    let url = format!("{base}{path}");
    let mut tmp = NamedTempFile::new().context("creating OCI blob staging file")?;
    let found = if url.starts_with("http://") {
        plain_http_get(&url, false, token, tmp.as_file_mut(), 0)?
    } else {
        curl_get_to_file(&url, false, token, &mut tmp)?
    };
    ensure!(found, "OCI blob not found at {url}");
    tmp.as_file_mut().flush()?;
    tmp.as_file_mut().seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    io::copy(tmp.as_file_mut(), &mut hasher)?;
    let actual = format!("{:x}", hasher.finalize());
    ensure!(
        actual == expected_sha256_hex,
        "OCI blob SHA-256 mismatch from {url}: expected {expected_sha256_hex}, got {actual}"
    );
    Ok(tmp)
}

fn plain_http_get(
    url: &str,
    accept_manifest: bool,
    token: &mut Option<String>,
    out: &mut dyn Write,
    depth: u8,
) -> Result<bool> {
    if depth > 5 {
        bail!("too many HTTP redirects fetching {url}");
    }
    if url.starts_with("https://") {
        let mut tmp = NamedTempFile::new()?;
        if !curl_get_to_file(url, accept_manifest, token, &mut tmp)? {
            return Ok(false);
        }
        let mut f = tmp.reopen()?;
        io::copy(&mut f, out)?;
        return Ok(true);
    }
    let rest = url
        .strip_prefix("http://")
        .with_context(|| format!("expected http:// URL, got {url:?}"))?;
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_owned()),
    };
    let connect_addr = if authority.contains(':') {
        authority.to_owned()
    } else {
        format!("{authority}:80")
    };
    let stream = TcpStream::connect(&connect_addr)
        .with_context(|| format!("connecting to OCI HTTP registry {connect_addr}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
    let mut w = BufWriter::new(stream.try_clone()?);
    write!(
        w,
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: cfs-sync/0.1\r\nConnection: close\r\n"
    )?;
    if accept_manifest {
        write!(w, "Accept: {OCI_ACCEPT}\r\n")?;
    }
    if let Some(tok) = token {
        write!(w, "Authorization: Bearer {tok}\r\n")?;
    }
    write!(w, "\r\n")?;
    w.flush()?;

    let mut r = BufReader::new(stream);
    let mut status_line = String::new();
    r.read_line(&mut status_line)?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .with_context(|| format!("malformed HTTP status line {status_line:?} from {url}"))?;

    let mut content_len: Option<u64> = None;
    let mut chunked = false;
    let mut location: Option<String> = None;
    let mut www_auth: Option<String> = None;

    loop {
        let mut line = String::new();
        r.read_line(&mut line)?;
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match key.as_str() {
                "content-length" => content_len = val.parse().ok(),
                "transfer-encoding" if val.to_ascii_lowercase().contains("chunked") => {
                    chunked = true;
                }
                "location" => location = Some(val.to_owned()),
                "www-authenticate" => www_auth = Some(val.to_owned()),
                _ => {}
            }
        }
    }

    if matches!(status, 301 | 302 | 303 | 307 | 308) {
        let loc = location.with_context(|| format!("HTTP {status} without Location from {url}"))?;
        let next = resolve_redirect_url(url, &loc);
        // Drop Bearer token on cross-host blob CDN redirect unless same authority.
        let mut redirect_token = None;
        return plain_http_get(&next, accept_manifest, &mut redirect_token, out, depth + 1);
    }

    if status == 401 && depth == 0 {
        if let Some(challenge) = www_auth {
            if let Some(tok) = fetch_bearer_token(&challenge)? {
                *token = Some(tok);
                return plain_http_get(url, accept_manifest, token, out, depth + 1);
            }
        }
    }

    if status == 404 {
        return Ok(false);
    }
    ensure!(
        (200..300).contains(&status),
        "OCI HTTP registry {url} returned HTTP {status}"
    );

    if chunked {
        copy_chunked_body(&mut r, out)?;
    } else if let Some(len) = content_len {
        let mut limited = r.take(len);
        let copied = io::copy(&mut limited, out)?;
        ensure!(
            copied == len,
            "truncated HTTP response from {url}: got {copied} of {len} bytes"
        );
    } else {
        io::copy(&mut r, out)?;
    }
    Ok(true)
}

fn copy_chunked_body(r: &mut impl BufRead, out: &mut dyn Write) -> Result<()> {
    loop {
        let mut size_line = String::new();
        let n = r.read_line(&mut size_line)?;
        ensure!(n > 0, "unexpected EOF in chunked HTTP response");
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
        let mut limited = r.take(size);
        let copied = io::copy(&mut limited, out)?;
        ensure!(copied == size, "truncated HTTP chunk");
        let mut crlf = [0u8; 2];
        r.read_exact(&mut crlf)?;
    }
    Ok(())
}

fn curl_get_to_file(
    url: &str,
    accept_manifest: bool,
    token: &mut Option<String>,
    out_file: &mut NamedTempFile,
) -> Result<bool> {
    for attempt in 0..2 {
        let hdr_tmp = NamedTempFile::new()?;
        let mut cmd = Command::new("curl");
        cmd.args([
            "-sS",
            "-L",
            "--connect-timeout",
            "15",
            "--max-time",
            "300",
            "-D",
        ])
        .arg(hdr_tmp.path())
        .arg("-o")
        .arg(out_file.path())
        .args(["-w", "%{http_code}"]);
        if accept_manifest {
            cmd.args(["-H", &format!("Accept: {OCI_ACCEPT}")]);
        }
        if let Some(tok) = token {
            cmd.args(["-H", &format!("Authorization: Bearer {tok}")]);
        }
        cmd.arg(url);

        let output = cmd
            .output()
            .with_context(|| format!("running `curl` for {url}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!("curl failed for {url}: {}", stderr.trim());
        }
        let status: u16 = String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse()
            .unwrap_or(0);
        if status == 404 {
            return Ok(false);
        }
        if status == 401 && attempt == 0 {
            let headers = fs::read_to_string(hdr_tmp.path()).unwrap_or_default();
            if let Some(line) = headers
                .lines()
                .rev()
                .find(|l| l.to_ascii_lowercase().starts_with("www-authenticate:"))
            {
                let challenge = line.split_once(':').map(|(_, v)| v.trim()).unwrap_or("");
                if let Some(tok) = fetch_bearer_token(challenge)? {
                    *token = Some(tok);
                    continue;
                }
            }
        }
        ensure!(
            (200..300).contains(&status),
            "OCI registry {url} returned HTTP {status}"
        );
        return Ok(true);
    }
    unreachable!()
}

fn fetch_bearer_token(challenge: &str) -> Result<Option<String>> {
    let trimmed = challenge.trim();
    if trimmed.len() < 7 || !trimmed[..6].eq_ignore_ascii_case("bearer") {
        return Ok(None);
    }
    let mut realm = None;
    let mut service = None;
    let mut scope = None;
    for part in trimmed[6..].split(',') {
        let Some((k, v)) = part.trim().split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim().trim_matches('"');
        match key.as_str() {
            "realm" => realm = Some(val.to_owned()),
            "service" => service = Some(val.to_owned()),
            "scope" => scope = Some(val.to_owned()),
            _ => {}
        }
    }
    let Some(realm_url) = realm else {
        return Ok(None);
    };
    let mut url = realm_url;
    let mut sep = if url.contains('?') { '&' } else { '?' };
    if let Some(svc) = service {
        url.push(sep);
        url.push_str("service=");
        url.push_str(&pct_encode(&svc));
        sep = '&';
    }
    if let Some(sc) = scope {
        url.push(sep);
        url.push_str("scope=");
        url.push_str(&pct_encode(&sc));
    }

    let mut bytes = Vec::new();
    let mut no_tok = None;
    if url.starts_with("http://") {
        if !plain_http_get(&url, false, &mut no_tok, &mut bytes, 0)? {
            return Ok(None);
        }
    } else {
        let mut tmp = NamedTempFile::new()?;
        if !curl_get_to_file(&url, false, &mut no_tok, &mut tmp)? {
            return Ok(None);
        }
        bytes = fs::read(tmp.path())?;
    }
    let json: Value = serde_json::from_slice(&bytes)?;
    Ok(json
        .get("token")
        .or_else(|| json.get("access_token"))
        .and_then(|v| v.as_str())
        .map(str::to_owned))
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
}
