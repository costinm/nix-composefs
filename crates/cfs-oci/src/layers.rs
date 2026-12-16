//! Deterministic, uncompressed OCI layers over the composefs CAS.

use std::collections::{BTreeSet, HashSet};
use std::fs::{self, File};
use std::io::{self, Cursor, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{ensure, Context, Result};
use cfs_cas::erofs::collect_objects;
use cfs_cas::store::{is_valid_sidecar_suffix, CasStore};
use cfs_sig::sign::write_atomic_mode;
use fs_verity::{
    compute_verity_sha256 as compute_verity, digest_to_object_pathname,
    measure_verity_with_fallback, parse_object_pathname, parse_sha256_digest, Sha256HashValue,
};
use rustix::fs::{flock, open, FlockOperation, Mode, OFlags};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use super::{optional, Registry, TagSelector, MANIFEST};

const TAR: &str = "application/vnd.oci.image.layer.v1.tar";
const CONFIG: &str = "application/vnd.oci.image.config.v1+json";
const TAR_ENCODER_VERSION: u32 = 1;
const TAG_POLICY_VERSION: u32 = 1;
// Keep the current stack below common container storage drivers' layer limits.
const MAX_OBJECT_LAYERS: usize = 99;

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Descriptor {
    media_type: String,
    digest: String,
    size: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Manifest {
    schema_version: u8,
    media_type: &'static str,
    config: Descriptor,
    layers: Vec<Descriptor>,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Tag {
    #[serde(default)]
    policy_version: u32,
    source: String,
    #[serde(default)]
    sidecars_digest: String,
    pub(super) manifest: String,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Release {
    pub(super) tag: String,
    published_at: i64,
    erofs_fsverity: String,
    #[serde(flatten)]
    pub(super) state: Tag,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Source {
    digest: String,
    path: PathBuf,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Layer {
    #[serde(default = "legacy_tar_encoder_version")]
    encoder_version: u32,
    pub(super) size: u64,
    #[serde(default)]
    pub(super) indexed: bool,
    objects: usize,
    erofs: Option<Erofs>,
}

#[derive(Clone, Serialize, Deserialize)]
struct ErofsSidecar {
    path: String,
    data: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct Erofs {
    source: Source,
    path: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sidecars: Vec<ErofsSidecar>,
}

// Store only 32 bytes per CAS ID, in chunks of at most 64 KiB.
const OBJECTS_PER_CHUNK: usize = 2048;

fn legacy_tar_encoder_version() -> u32 {
    // Recipes written before the version field used the same tar encoding.
    1
}

pub(super) fn read_cache_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    optional(fs::read(path))?
        .map(|bytes| serde_json::from_slice(&bytes))
        .transpose()
        .with_context(|| format!("reading {}", path.display()))
}

fn record_release(
    path: &Path,
    mut history: Vec<Release>,
    tag: &str,
    state: Tag,
    erofs_fsverity: String,
) -> Result<()> {
    history.push(Release {
        tag: tag.to_owned(),
        published_at: OffsetDateTime::now_utc().unix_timestamp(),
        erofs_fsverity,
        state,
    });
    // The history also holds the current state of each tag, so it
    // changes atomically with the record used for future date lookups.
    write_atomic_mode(path, &serde_json::to_vec(&history)?, 0o644)
}

impl Registry {
    fn resolve_ref_file(&self, name: &str) -> Result<Option<(PathBuf, File)>> {
        let Some(source) =
            optional_path(self.cas.join("images/refs").join(name).canonicalize())?
        else {
            return Ok(None);
        };
        ensure!(
            source.starts_with(self.cas.join("images"))
                || source.starts_with(self.cas.join("objects")),
            "composefs ref {name} resolves outside the image and object stores"
        );
        let Some(file) = open_regular_if_present(&source)? else {
            return Ok(None);
        };
        Ok(Some((source, file)))
    }

    pub(super) fn publish(
        &self,
        name: &str,
        tag: &str,
        selector: TagSelector,
        publication: &Path,
    ) -> Result<Option<String>> {
        if name.ends_with(".sig") || name.ends_with(".basedir") {
            return Ok(None);
        }
        {
            let repo = File::open(&self.cas)?;
            flock(&repo, FlockOperation::LockShared)?;
            if self.resolve_ref_file(name)?.is_none() {
                return Ok(None);
            }
        }
        if matches!(selector, TagSelector::From(_) | TagSelector::Since(_))
            && !publication.try_exists()?
        {
            return Ok(None);
        }
        let _locks = super::acquire_publish_locks(&self.cache, publication, Duration::from_secs(30))?;
        let history_path = publication.join("releases.json");
        let history: Vec<Release> = read_cache_json(&history_path)?.unwrap_or_default();
        let baseline = match &selector {
            TagSelector::From(digest) => Some(digest.as_str()),
            TagSelector::Since(cutoff) => {
                let Some(release) = history
                    .iter()
                    .filter(|release| release.tag == "latest" && release.published_at < *cutoff)
                    .max_by_key(|release| release.published_at)
                else {
                    return Ok(None);
                };
                Some(release.state.manifest.as_str())
            }
            _ => None,
        };
        let tag = if let Some(baseline) = baseline {
            let hex = parse_sha256_digest(baseline).context("invalid OCI baseline digest")?;
            if !publication.join("manifests").join(hex).try_exists()? {
                return Ok(None);
            }
            // Date and digest requests for the same baseline share one cache entry.
            format!("from-{hex}")
        } else {
            tag.to_owned()
        };
        let release = history.iter().rev().find(|release| release.tag == tag);
        let previous = release.map(|release| &release.state);

        // GC takes the corresponding exclusive lock. Keep the source objects
        // available while calculating the new descriptors.
        let repo = File::open(&self.cas)?;
        flock(&repo, FlockOperation::LockShared)?;
        let Some((source, mut file)) = self.resolve_ref_file(name)? else {
            return Ok(None);
        };
        let mut image = Vec::new();
        file.read_to_end(&mut image)?;
        let source = Source {
            digest: hex::encode(compute_verity(&image)),
            path: source.strip_prefix(&self.cas)?.to_owned(),
        };
        let sidecars = collect_ref_sidecars(&self.cas, name, &source.digest)?;
        let sidecars_digest = hash_sidecars(&sidecars);
        let base = baseline.or_else(|| {
            matches!(selector, TagSelector::Incremental)
                .then_some(previous)
                .flatten()
                .map(|state| state.manifest.as_str())
        });
        if let Some(previous) = previous {
            if previous.policy_version == TAG_POLICY_VERSION
                && previous.source == source.digest
                && previous.sidecars_digest == sidecars_digest
                && self.manifest_available(
                    publication,
                    &previous.manifest,
                    MAX_OBJECT_LAYERS + 1,
                )?
            {
                return Ok(Some(previous.manifest.clone()));
            }
        }

        let objects =
            object_paths(&image).with_context(|| format!("reading composefs ref {name}"))?;
        let erofs_path = format!("images/refs/{name}");
        let mut layers = Vec::new();
        let layer_dir = publication.join("layers");
        fs::create_dir_all(&layer_dir)?;
        let layer = |paths: &[&String], include_erofs: bool| {
            let erofs = include_erofs.then(|| Erofs {
                source: source.clone(),
                path: erofs_path.clone(),
                sidecars: sidecars.clone(),
            });
            self.layer(&layer_dir, paths, &image, erofs)
        };
        match selector {
            TagSelector::Single => layers.push(layer(&objects.iter().collect::<Vec<_>>(), true)?),
            TagSelector::Sharded => {
                let paths: Vec<_> = objects.iter().collect();
                for group in paths.chunk_by(|a, b| shard(a) == shard(b)) {
                    layers.push(layer(group, false)?);
                }
            }
            TagSelector::Incremental | TagSelector::From(_) | TagSelector::Since(_) => {
                let mut added = objects.clone();
                if let Some(base) = base {
                    let baseline_layers = manifest_layers(publication, base)?.unwrap_or_default();
                    let single_layer = baseline_layers.len() == 1;
                    for descriptor in baseline_layers {
                        let dir = layer_dir.join(descriptor.hex()?);
                        let recipe: Layer = read_cache_json(&dir.join("recipe.json"))?
                            .context("missing layer recipe")?;
                        if !recipe.available(self, &dir)? {
                            continue;
                        }
                        if single_layer
                            && recipe
                                .erofs
                                .as_ref()
                                .is_some_and(|erofs| erofs.source.digest == source.digest)
                        {
                            return Ok(Some(base.to_owned()));
                        }
                        let mut contributes = false;
                        if recipe.objects != 0 {
                            recipe.visit_objects(&dir, |path, _| {
                                contributes |= added.remove(&path);
                                Ok(true)
                            })?;
                        }
                        if contributes {
                            layers.push(descriptor);
                        }
                    }
                }
                if layers.len() + usize::from(!added.is_empty()) > MAX_OBJECT_LAYERS {
                    layers.clear();
                    added = objects;
                }
                if !added.is_empty() {
                    layers.push(layer(&added.iter().collect::<Vec<_>>(), false)?);
                }
            }
        }
        if !matches!(selector, TagSelector::Single) {
            layers.push(layer(&[], true)?);
        }
        let config = self.store_bytes(
            CONFIG,
            &serde_json::to_vec(&json!({
                "architecture": "unknown",
                "os": "linux",
                "rootfs": {
                    "type": "layers",
                    "diff_ids": layers.iter().map(|layer| &layer.digest).collect::<Vec<_>>()
                }
            }))?,
        )?;
        let manifest = Manifest {
            schema_version: 2,
            media_type: MANIFEST,
            config,
            layers,
        };
        let manifest_bytes = serde_json::to_vec(&manifest)?;
        let manifest_digest = format!("sha256:{:x}", Sha256::digest(&manifest_bytes));

        let config_dir = publication.join("configs");
        let manifest_dir = publication.join("manifests");
        fs::create_dir_all(&config_dir)?;
        fs::create_dir_all(&manifest_dir)?;
        let config_hex = manifest.config.hex()?;
        match fs::hard_link(
            self.cache.join("configs").join(config_hex),
            config_dir.join(config_hex),
        ) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err.into()),
        }
        let hex = parse_sha256_digest(&manifest_digest).unwrap();
        File::open(config_dir)?.sync_all()?;
        write_atomic_mode(
            &manifest_dir.join(format!("{hex}.source")),
            &serde_json::to_vec(&source)?,
            0o644,
        )?;
        write_atomic_mode(&manifest_dir.join(hex), &manifest_bytes, 0o644)?;
        let state = Tag {
            policy_version: TAG_POLICY_VERSION,
            source: source.digest.clone(),
            sidecars_digest,
            manifest: manifest_digest.clone(),
        };
        record_release(&history_path, history, &tag, state, source.digest)?;
        Ok(Some(manifest_digest))
    }

    fn layer(
        &self,
        layer_dir: &Path,
        objects: &[&String],
        image: &[u8],
        erofs: Option<Erofs>,
    ) -> Result<Descriptor> {
        // Wire format changes must invalidate the input-to-digest lookup.
        let mut key = Sha256::new();
        key.update(b"composefs-oci-tar\0");
        key.update(TAR_ENCODER_VERSION.to_be_bytes());
        for path in objects {
            key.update(path);
            key.update(b"\0");
        }
        if let Some(erofs) = &erofs {
            key.update(&erofs.path);
            key.update(b"\0");
            key.update(Sha256::digest(image));
            for sc in &erofs.sidecars {
                key.update(b"sc\0");
                key.update(&sc.path);
                key.update(b"\0");
                key.update(Sha256::digest(&sc.data));
            }
        }
        let recipe_path = self.cache.join(format!("recipes/{:x}", key.finalize()));
        let cached: Option<Descriptor> = read_cache_json(&recipe_path)?;
        let existing = match &cached {
            Some(descriptor) => {
                read_cache_json::<Layer>(&layer_dir.join(descriptor.hex()?).join("recipe.json"))?
            }
            None => None,
        };
        let descriptor = match (&cached, &existing) {
            (Some(descriptor), Some(existing)) => {
                let dir = layer_dir.join(descriptor.hex()?);
                ensure!(
                    existing.objects_available(self, &dir)?,
                    "CAS objects for layer {} are missing or changed",
                    descriptor.digest
                );
                descriptor.clone()
            }
            _ => {
                let mut hash = HashWriter {
                    hash: Sha256::new(),
                    size: 0,
                };
                self.render(
                    &mut tar::Builder::new(&mut hash),
                    objects.iter().copied(),
                    erofs
                        .as_ref()
                        .map(|entry| (entry.path.as_str(), image, entry.sidecars.as_slice())),
                )?;
                let descriptor = Descriptor {
                    media_type: TAR.into(),
                    digest: format!("sha256:{:x}", hash.hash.finalize()),
                    size: hash.size,
                };
                if let Some(cached) = cached {
                    ensure!(
                        cached.digest == descriptor.digest && cached.size == descriptor.size,
                        "CAS data for layer {} does not match the cached descriptor",
                        cached.digest
                    );
                } else {
                    write_atomic_mode(&recipe_path, &serde_json::to_vec(&descriptor)?, 0o644)?;
                }
                descriptor
            }
        };
        let dir = layer_dir.join(descriptor.hex()?);
        let record = dir.join("recipe.json");
        let existing = match existing {
            Some(existing) => Some(existing),
            None => read_cache_json::<Layer>(&record)?,
        };
        let build_index = existing.as_ref().is_none_or(|layer| !layer.indexed);
        if build_index {
            fs::create_dir_all(&dir)?;
            for (index, chunk) in objects.chunks(OBJECTS_PER_CHUNK).enumerate() {
                let mut ids = Vec::with_capacity(chunk.len() * 32);
                let mut sizes = Vec::with_capacity(chunk.len() * 8);
                let mut fallback_store = None;
                for path in chunk {
                    let object = &path["objects/".len()..];
                    let mut id = [0; 32];
                    hex::decode_to_slice(&object[..2], &mut id[..1])?;
                    hex::decode_to_slice(&object[3..], &mut id[1..])?;
                    ids.extend_from_slice(&id);
                    let (_, size) = self
                        .open_object(path, &mut fallback_store)?
                        .with_context(|| format!("missing CAS object {path}"))?;
                    sizes.extend_from_slice(&size.to_le_bytes());
                }
                if existing.is_none() {
                    write_atomic_mode(&dir.join(index.to_string()), &ids, 0o644)?;
                }
                write_atomic_mode(&dir.join(format!("sizes-{index}")), &sizes, 0o644)?;
            }
            File::open(layer_dir)?.sync_all()?;
        }
        if build_index
            || erofs.is_some()
            || existing.is_some_and(|layer| layer.encoder_version != TAR_ENCODER_VERSION)
        {
            let recipe = Layer {
                encoder_version: TAR_ENCODER_VERSION,
                size: descriptor.size,
                indexed: true,
                objects: objects.len(),
                erofs,
            };
            write_atomic_mode(&record, &serde_json::to_vec(&recipe)?, 0o644)?;
        }
        Ok(descriptor)
    }

    fn render<'a>(
        &self,
        tar: &mut tar::Builder<impl Write>,
        objects: impl Iterator<Item = &'a String>,
        erofs: Option<(&str, &[u8], &[ErofsSidecar])>,
    ) -> Result<()> {
        if let Some((path, image, sidecars)) = erofs {
            append_file(tar, path, image.len() as u64, image)?;
            for sc in sidecars {
                append_file(tar, &sc.path, sc.data.len() as u64, sc.data.as_slice())?;
            }
        }
        for path in objects {
            let mut fallback_store = None;
            self.append_object(tar, path, &mut fallback_store)?;
        }
        tar.finish()?;
        tar.get_mut().flush()?;
        Ok(())
    }

    fn open_object(
        &self,
        path: &str,
        fallback_store: &mut Option<CasStore>,
    ) -> Result<Option<(File, u64)>> {
        if let Some(file) = open_regular_if_present(&self.cas.join(path))? {
            let size = file.metadata()?.len();
            return Ok(Some((file, size)));
        }
        if let Some(rel) = path.strip_prefix("objects/") {
            if let Some(digest) = parse_object_pathname(rel.as_bytes()) {
                let store = match fallback_store {
                    Some(s) => s,
                    None => fallback_store.insert(CasStore::open_existing(&self.cas)?),
                };
                return store.open_object_for_send(&digest);
            }
        }
        Ok(None)
    }

    fn append_object(
        &self,
        tar: &mut tar::Builder<impl Write>,
        path: &str,
        fallback_store: &mut Option<CasStore>,
    ) -> Result<()> {
        let (object, size) = self
            .open_object(path, fallback_store)?
            .with_context(|| format!("opening {path}"))?;
        let mut data = object.take(size);
        append_file(tar, path, size, &mut data)?;
        ensure!(data.limit() == 0, "{path} shrank while writing layer");
        Ok(())
    }

    pub(super) fn manifest_available(
        &self,
        publication: &Path,
        digest: &str,
        max_layers: usize,
    ) -> Result<bool> {
        let hex = parse_sha256_digest(digest).context("invalid OCI manifest digest")?;
        let Some(image): Option<Source> =
            read_cache_json(&publication.join("manifests").join(format!("{hex}.source")))?
        else {
            return Ok(false);
        };
        if !image.available(self)? {
            return Ok(false);
        }
        let Some(layers) = manifest_layers(publication, digest)? else {
            return Ok(false);
        };
        if layers.len() > max_layers {
            return Ok(false);
        }
        for descriptor in layers {
            let dir = publication.join("layers").join(descriptor.hex()?);
            let recipe: Layer =
                read_cache_json(&dir.join("recipe.json"))?.context("missing layer recipe")?;
            if !recipe.available(self, &dir)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn store_bytes(&self, media_type: &'static str, bytes: &[u8]) -> Result<Descriptor> {
        let hex = format!("{:x}", Sha256::digest(bytes));
        let path = self.cache.join("configs").join(&hex);
        if !path.try_exists()? {
            write_atomic_mode(&path, bytes, 0o644)?;
        }
        Ok(Descriptor {
            media_type: media_type.into(),
            digest: format!("sha256:{hex}"),
            size: bytes.len() as u64,
        })
    }
}

#[derive(Deserialize)]
pub(super) struct PublishedManifest {
    pub(super) config: Descriptor,
    pub(super) layers: Vec<Descriptor>,
}

impl Descriptor {
    pub(super) fn hex(&self) -> Result<&str> {
        parse_sha256_digest(&self.digest).context("invalid cached OCI descriptor")
    }
}

fn manifest_layers(publication: &Path, digest: &str) -> Result<Option<Vec<Descriptor>>> {
    let hex = parse_sha256_digest(digest).context("invalid cached OCI manifest digest")?;
    let path = publication.join("manifests").join(hex);
    Ok(read_cache_json::<PublishedManifest>(&path)?.map(|manifest| manifest.layers))
}

fn object_paths(image: &[u8]) -> Result<BTreeSet<String>> {
    Ok(collect_objects(image)?
        .into_iter()
        .map(|id| format!("objects/{}", digest_to_object_pathname(&id)))
        .collect())
}

fn shard(path: &str) -> u8 {
    path.as_bytes()["objects/".len()]
}

impl Source {
    fn available(&self, registry: &Registry) -> Result<bool> {
        let mut id = [0u8; 32];
        hex::decode_to_slice(&self.digest, &mut id)
            .with_context(|| format!("invalid snapshot digest {:?}", self.digest))?;
        let path = registry.cas.join(&self.path);
        // Content-addressed image objects cannot be replaced by a new ref
        // target. A regular ref file, however, can be republished in place.
        if self.path == Path::new("objects").join(digest_to_object_pathname(&id)) {
            return Ok(regular_size(&path)?.is_some());
        }
        let Some(mut file) = open_regular_if_present(&path)? else {
            return Ok(false);
        };
        file.rewind()?;
        Ok(measure_verity_with_fallback::<Sha256HashValue>(&file)? == Sha256HashValue::from(id))
    }

    fn open(&self, registry: &Registry) -> Result<File> {
        let mut file = open_regular(&registry.cas.join(&self.path))?;
        file.rewind()?;
        let actual: [u8; 32] = measure_verity_with_fallback::<Sha256HashValue>(&file)?.into();
        ensure!(
            hex::encode(actual) == self.digest,
            "composefs snapshot {} changed",
            self.digest
        );
        file.rewind()?;
        Ok(file)
    }
}

impl Layer {
    pub(super) fn available(&self, registry: &Registry, dir: &Path) -> Result<bool> {
        if self.encoder_version != TAR_ENCODER_VERSION {
            return Ok(false);
        }
        if let Some(erofs) = &self.erofs {
            if !erofs.source.available(registry)? {
                return Ok(false);
            }
        }
        self.objects_available(registry, dir)
    }

    fn objects_available(&self, registry: &Registry, dir: &Path) -> Result<bool> {
        let mut fallback_store = None;
        self.visit_objects(dir, |path, expected| {
            Ok(registry
                .open_object(&path, &mut fallback_store)?
                .is_some_and(|(_, size)| expected.is_none_or(|expected| expected == size)))
        })
    }

    fn visit_objects(
        &self,
        dir: &Path,
        mut visit: impl FnMut(String, Option<u64>) -> Result<bool>,
    ) -> Result<bool> {
        for (index, start) in (0..self.objects).step_by(OBJECTS_PER_CHUNK).enumerate() {
            let count = (self.objects - start).min(OBJECTS_PER_CHUNK);
            let chunk = fs::read(dir.join(index.to_string()))?;
            ensure!(
                chunk.len() == count * 32,
                "invalid object digest chunk in {}",
                dir.display()
            );
            let sizes = if self.indexed {
                let sizes = fs::read(dir.join(format!("sizes-{index}")))?;
                ensure!(
                    sizes.len() == count * 8,
                    "invalid object size chunk in {}",
                    dir.display()
                );
                Some(sizes)
            } else {
                None
            };
            for (i, id) in chunk.chunks_exact(32).enumerate() {
                let path = format!("objects/{:02x}/{}", id[0], hex::encode(&id[1..]));
                let size = sizes
                    .as_ref()
                    .map(|sizes| u64::from_le_bytes(sizes[i * 8..(i + 1) * 8].try_into().unwrap()));
                if !visit(path, size)? {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    pub(super) fn render(&self, registry: &Registry, dir: &Path, output: impl Write) -> Result<()> {
        let mut tar = tar::Builder::new(output);
        if let Some(erofs) = &self.erofs {
            append_regular(&mut tar, &erofs.path, erofs.source.open(registry)?)?;
            for sc in &erofs.sidecars {
                append_file(&mut tar, &sc.path, sc.data.len() as u64, sc.data.as_slice())?;
            }
        }
        let mut fallback_store = None;
        self.visit_objects(dir, |path, _| {
            registry.append_object(&mut tar, &path, &mut fallback_store)?;
            Ok(true)
        })?;
        tar.finish()?;
        tar.get_mut().flush()?;
        Ok(())
    }

    pub(super) fn render_range(
        &self,
        registry: &Registry,
        dir: &Path,
        output: impl Write,
        start: u64,
        length: u64,
    ) -> Result<()> {
        let mut range = TarRange {
            output,
            skip: start,
            remaining: length,
        };
        if let Some(erofs) = &self.erofs {
            let file = erofs.source.open(registry)?;
            let size = file.metadata()?.len();
            range.entry(&erofs.path, size, || Ok(Box::new(file)))?;
            for sc in &erofs.sidecars {
                let bytes = sc.data.clone();
                range.entry(&sc.path, bytes.len() as u64, move || {
                    Ok(Box::new(Cursor::new(bytes)))
                })?;
            }
        }
        if range.remaining != 0 {
            let mut fallback_store = None;
            self.visit_objects(dir, |path, size| {
                range.entry(&path, size.context("missing tar member size")?, || {
                    let (file, _) = registry
                        .open_object(&path, &mut fallback_store)?
                        .with_context(|| format!("missing CAS object {path}"))?;
                    Ok(Box::new(file))
                })?;
                Ok(range.remaining != 0)
            })?;
        }
        range.bytes(&[0; 1024])?;
        ensure!(range.remaining == 0, "OCI range exceeds the rendered layer");
        range.output.flush()?;
        Ok(())
    }
}

trait ReadSeek: Read + Seek {}
impl<T: Read + Seek> ReadSeek for T {}

struct TarRange<W> {
    output: W,
    skip: u64,
    remaining: u64,
}

impl<W: Write> TarRange<W> {
    fn bytes(&mut self, bytes: &[u8]) -> Result<()> {
        let (start, count) = self.select(bytes.len() as u64);
        self.output
            .write_all(&bytes[start as usize..(start + count) as usize])?;
        Ok(())
    }

    fn select(&mut self, size: u64) -> (u64, u64) {
        let start = self.skip.min(size);
        self.skip -= start;
        let count = (size - start).min(self.remaining);
        self.remaining -= count;
        (start, count)
    }

    fn entry(
        &mut self,
        path: &str,
        size: u64,
        open_reader: impl FnOnce() -> Result<Box<dyn ReadSeek>>,
    ) -> Result<()> {
        // Ask the same encoder for the header, including any GNU long-name
        // record. An empty reader emits only those bytes, with no payload.
        let mut header = tar::Builder::new(Vec::new());
        append_file(&mut header, path, size, io::empty())?;
        self.bytes(header.get_ref())?;
        let (offset, count) = self.select(size);
        if count != 0 {
            let mut reader = open_reader()?;
            let actual_size = reader.seek(io::SeekFrom::End(0))?;
            ensure!(
                actual_size == size,
                "{path} changed size while writing layer"
            );
            reader.seek(io::SeekFrom::Start(offset))?;
            ensure!(
                io::copy(&mut reader.take(count), &mut self.output)? == count,
                "{path} shrank while writing layer"
            );
        }
        let padding = ((512 - size % 512) % 512) as usize;
        self.bytes(&[0; 512][..padding])
    }
}

fn collect_ref_sidecars(cas: &Path, ref_name: &str, erofs_hex: &str) -> Result<Vec<ErofsSidecar>> {
    let ref_path = cas.join("images/refs").join(ref_name);
    let refs_dir = cas.join("images/refs");
    let parent = ref_path.parent().unwrap_or(&refs_dir);
    let leaf = Path::new(ref_name)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(ref_name);
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    scan_sidecar_dir(parent, leaf, ref_name, &mut seen, &mut out)?;
    scan_sidecar_dir(&cas.join("images"), erofs_hex, ref_name, &mut seen, &mut out)?;
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

fn scan_sidecar_dir(
    dir: &Path,
    prefix: &str,
    ref_name: &str,
    seen: &mut HashSet<String>,
    out: &mut Vec<ErofsSidecar>,
) -> Result<()> {
    let entries = match fs::read_dir(dir) {
        Ok(it) => it,
        Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => {
            return Ok(());
        }
        Err(e) => return Err(e).with_context(|| format!("reading directory {:?}", dir)),
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(suffix) = name_str.strip_prefix(prefix) else {
            continue;
        };
        if !is_valid_sidecar_suffix(suffix) || !seen.insert(suffix.to_owned()) {
            continue;
        }
        if let Some(mut file) = open_regular_if_present(&entry.path())? {
            let mut data = Vec::new();
            file.read_to_end(&mut data)?;
            out.push(ErofsSidecar {
                path: format!("images/refs/{ref_name}{suffix}"),
                data,
            });
        }
    }
    Ok(())
}

fn hash_sidecars(sidecars: &[ErofsSidecar]) -> String {
    if sidecars.is_empty() {
        return String::new();
    }
    let mut h = Sha256::new();
    for sc in sidecars {
        h.update(&sc.path);
        h.update(b"\0");
        h.update((sc.data.len() as u64).to_be_bytes());
        h.update(&sc.data);
    }
    format!("{:x}", h.finalize())
}

fn open_regular(path: &Path) -> Result<File> {
    open_regular_if_present(path)?
        .with_context(|| format!("{} is missing or is not a regular file", path.display()))
}

fn open_regular_if_present(path: &Path) -> Result<Option<File>> {
    let fd = match open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("opening {}", path.display())),
    };
    let file = File::from(fd);
    Ok(file.metadata()?.is_file().then_some(file))
}

fn optional_path<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Err(error) if error.kind() == io::ErrorKind::NotADirectory => Ok(None),
        result => optional(result),
    }
}

fn regular_size(path: &Path) -> Result<Option<u64>> {
    Ok(optional_path(fs::symlink_metadata(path))?
        .filter(|metadata| metadata.is_file())
        .map(|metadata| metadata.len()))
}

fn append_regular(tar: &mut tar::Builder<impl Write>, path: &str, file: File) -> Result<()> {
    let size = file.metadata()?.len();
    let mut data = file.take(size);
    append_file(tar, path, size, &mut data)?;
    ensure!(data.limit() == 0, "{path} shrank while writing layer");
    Ok(())
}

fn append_file(
    output: &mut tar::Builder<impl Write>,
    path: &str,
    size: u64,
    data: impl Read,
) -> Result<()> {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_mode(0o444);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    header.set_size(size);
    output.append_data(&mut header, path, data)?;
    Ok(())
}

struct HashWriter {
    hash: Sha256,
    size: u64,
}

impl Write for HashWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.hash.update(bytes);
        self.size += bytes.len() as u64;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
