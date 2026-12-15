use std::collections::HashSet;
use std::fs::{self, DirEntry};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use anyhow::{ensure, Context, Result};

use std::time::Duration;

use super::layers::{read_cache_json, Descriptor, PublishedManifest, Release};
use super::{acquire_flock_with_timeout, digest_hex, optional, valid_digest_hex, write_atomic};

pub fn run(cache: &Path, keep: usize) -> Result<usize> {
    let _lock = acquire_flock_with_timeout(cache, true, Duration::from_secs(30), "OCI cache")?;
    ensure!(
        cache.join("configs").is_dir() && cache.join("recipes").is_dir(),
        "not an OCI metadata cache: {}",
        cache.display()
    );
    let mut removed = 0;
    let mut live_layers = HashSet::new();
    for entry in entries(&cache.join("repos"))? {
        if entry.file_type()?.is_dir() && entry.file_name().to_str().is_some_and(valid_digest_hex) {
            removed += prune_repo(&entry.path(), keep, &mut live_layers)?;
        }
    }
    for entry in entries(&cache.join("recipes"))? {
        if entry.file_type()?.is_file() && entry.file_name().to_str().is_some_and(valid_digest_hex)
        {
            let descriptor: Descriptor =
                read_cache_json(&entry.path())?.context("missing cached OCI descriptor")?;
            if !live_layers.contains(descriptor.hex()?) {
                fs::remove_file(entry.path())?;
            }
        }
    }
    for entry in entries(&cache.join("configs"))? {
        if entry.file_type()?.is_file()
            && entry.file_name().to_str().is_some_and(valid_digest_hex)
            && entry.metadata()?.nlink() == 1
        {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(removed)
}

fn prune_repo(repo: &Path, keep: usize, live_layers: &mut HashSet<String>) -> Result<usize> {
    let history_path = repo.join("releases.json");
    let Some(mut history): Option<Vec<Release>> = read_cache_json(&history_path)? else {
        return Ok(0);
    };
    let mut retained: HashSet<usize> = (0..history.len()).rev().take(keep).collect();
    retained.extend(
        history
            .iter()
            .enumerate()
            .rev()
            .filter_map(|(index, release)| (release.tag == "latest").then_some(index))
            .take(keep),
    );
    for tag in ["sharded", "single"] {
        retained.extend(history.iter().rposition(|release| release.tag == tag));
    }
    let original_len = history.len();
    let mut index = 0;
    history.retain(|_| {
        let keep = retained.contains(&index);
        index += 1;
        keep
    });

    let mut manifests = HashSet::new();
    let manifest_dir = repo.join("manifests");
    for release in &history {
        let hex =
            digest_hex(&release.state.manifest).context("invalid retained OCI manifest digest")?;
        manifests.insert(hex);
        // Retain the baseline as well as the result of a retained exact pull.
        if let Some(base) = release
            .tag
            .strip_prefix("from-")
            .filter(|hex| valid_digest_hex(hex))
        {
            if manifest_dir.join(base).is_file() {
                manifests.insert(base);
            }
        }
    }
    let mut configs = HashSet::new();
    let mut layers = HashSet::new();
    for hex in &manifests {
        let manifest: PublishedManifest =
            read_cache_json(&manifest_dir.join(hex))?.context("missing retained OCI manifest")?;
        configs.insert(manifest.config.hex()?.to_owned());
        for layer in manifest.layers {
            layers.insert(layer.hex()?.to_owned());
        }
    }
    live_layers.extend(layers.iter().cloned());

    if history.len() != original_len {
        write_atomic(&history_path, &serde_json::to_vec(&history)?)?;
    }
    for entry in entries(&manifest_dir)? {
        if let Some(name) = entry.file_name().to_str() {
            let hex = name.strip_suffix(".source").unwrap_or(name);
            if entry.file_type()?.is_file() && valid_digest_hex(hex) && !manifests.contains(hex) {
                fs::remove_file(entry.path())?;
            }
        }
    }
    for entry in entries(&repo.join("layers"))? {
        if let Some(hex) = entry
            .file_name()
            .to_str()
            .filter(|hex| valid_digest_hex(hex))
        {
            if entry.file_type()?.is_dir() && !layers.contains(hex) {
                fs::remove_dir_all(entry.path())?;
            }
        }
    }
    for entry in entries(&repo.join("configs"))? {
        if let Some(hex) = entry
            .file_name()
            .to_str()
            .filter(|hex| valid_digest_hex(hex))
        {
            if entry.file_type()?.is_file() && !configs.contains(hex) {
                fs::remove_file(entry.path())?;
            }
        }
    }
    Ok(original_len - history.len())
}

fn entries(path: &Path) -> Result<Vec<DirEntry>> {
    match optional(fs::read_dir(path))? {
        Some(entries) => Ok(entries.collect::<std::io::Result<_>>()?),
        None => Ok(Vec::new()),
    }
}
