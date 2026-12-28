//! Nix-only bridge for composefs V1 EROFS images (`nix-cfs`):
//! build, commit, and check out `/nix/store` closures with Nix DB registration.

#![forbid(unsafe_code)]

use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitCode};

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};

use cfs_cas::config::{normalize_ref_name, resolve_cas};
use cfs_cas::sign::{ed25519_key_id_from_b64, ensure_builder_keypair, sign_ref_in_cas, SignOptions};
use composefs_sync::pull_ref_for_checkout;
use nix_composefs::build::{build_closure, BuildMode, BuildOptions, BuildReport};
use nix_composefs::checkout::{checkout, CheckoutOptions};
use nix_composefs::store::{read_completion, read_completion_reader, StorePath};

#[derive(Parser)]
#[command(
    name = "nix-cfs",
    version,
    about = "Build, commit, and check out Nix closures as composefs images"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Build an image from a Nix closure
    Build(BuildArgs),
    /// Hardlink a Nix closure in-place into the store
    Commit(CommitArgs),
    /// Extract /nix/store paths, register them in the Nix DB, and link /opt/<name>
    Checkout(CheckoutArgs),
}

#[derive(Args)]
struct NixTargetArgs {
    /// Store path or symlink (e.g. `target/app`) resolving inside `--store`.
    #[arg(value_name = "TARGET", conflicts_with = "paths")]
    target: Option<PathBuf>,

    /// Name of the composefs image reference created in `<cas>/images/refs` (default: `<TARGET>.cfs`).
    #[arg(long)]
    image: Option<String>,

    /// Nix store root.
    #[arg(long, default_value = "/nix/store")]
    store: PathBuf,

    /// Completion file, or - for standard input (default: -).
    #[arg(long)]
    paths: Option<PathBuf>,

    /// Skip automatic builder Ed25519 signing after building.
    #[arg(long)]
    no_sign: bool,
}

#[derive(Args)]
struct BuildArgs {
    #[command(flatten)]
    common: NixTargetArgs,

    /// Populate CAS via copy/CoW reflink without mutating source files.
    #[arg(long, conflicts_with = "no_copy")]
    copy: bool,

    /// Index source paths in `<cas>/sources.redb` without copying object files into `<cas>/objects`.
    #[arg(long, conflicts_with = "copy")]
    no_copy: bool,

    /// Emit native tree-relative `trusted.overlay.redirect` paths (`/<path>`), storing the
    /// EROFS image directly in `<cas>/images/<hex>` with virtual `objects/xx/` (implies `--no-copy`).
    #[arg(long)]
    native: bool,
}

#[derive(Args)]
struct CommitArgs {
    #[command(flatten)]
    common: NixTargetArgs,
}

#[derive(Args)]
struct CheckoutArgs {
    /// Pull IMAGE first via `CFS_REMOTE` / `worker.conf` `remote` (or peer URI/HOST/REF).
    #[arg(long)]
    pull: bool,

    /// Image ref name (`app` -> `app.cfs`), digest under `<cas>/images/`, or path to an EROFS image.
    #[arg(value_name = "IMAGE")]
    image: String,

    /// Nix store prefix to populate and register against.
    #[arg(long, default_value = "/nix/store")]
    store: PathBuf,

    /// Skip Nix DB registration (`nix-store --load-db`).
    #[arg(long)]
    no_import: bool,

    /// Re-materialize and re-register all paths even if already valid in the Nix DB.
    #[arg(long)]
    force: bool,
}

fn main() -> ExitCode {
    if let Err(e) = run() {
        eprintln!("nix-cfs: {e:#}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn select_build_mode(copy: bool, no_copy: bool, native: bool) -> BuildMode {
    if no_copy || (native && !copy) {
        BuildMode::Direct
    } else if copy {
        BuildMode::Copy
    } else {
        BuildMode::Auto
    }
}

fn default_thread_count() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 64)
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let resolved = resolve_cas();
    let cas = resolved.path;
    let user_mode = resolved.user_mode;

    match cli.command {
        Commands::Build(args) => {
            let mode = select_build_mode(args.copy, args.no_copy, args.native);
            dispatch_nix(args.common, cas, mode, args.native, true)
        }
        Commands::Commit(args) => dispatch_nix(args.common, cas, BuildMode::InPlace, false, false),
        Commands::Checkout(args) => run_checkout(cas, user_mode, args),
    }
}

fn derive_image_name(path: &Path) -> String {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_owned)
        .or_else(|| {
            std::fs::canonicalize(path)
                .ok()
                .and_then(|p| p.file_name().and_then(|n| n.to_str()).map(str::to_owned))
        })
        .unwrap_or_else(|| "root".to_owned());
    normalize_ref_name(&name)
}

fn query_nix_closure(store_path: &str) -> Result<Vec<StorePath>> {
    let output = match Command::new("nix-store").args(["-qR", store_path]).output() {
        Ok(out) => out,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Command::new("/nix/var/nix/profiles/default/bin/nix-store")
                .args(["-qR", store_path])
                .output()
                .with_context(|| {
                    format!(
                        "running nix-store -qR {store_path} (`nix-store` not found in PATH or /nix/var/nix/profiles/default/bin)"
                    )
                })?
        }
        Err(e) => return Err(e).with_context(|| format!("running nix-store -qR {store_path}")),
    };
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "nix-store -qR {} failed ({}): {}",
            store_path,
            output.status,
            stderr.trim()
        );
    }
    read_completion_reader(output.stdout.as_slice())
        .with_context(|| format!("parsing nix-store -qR output for {store_path}"))
}

fn dispatch_nix(
    common: NixTargetArgs,
    cas: PathBuf,
    mode: BuildMode,
    native: bool,
    skip_verity: bool,
) -> Result<()> {
    let (image, completion, top) = if let Some(target) = common.target {
        let image = match common.image {
            Some(img) => normalize_ref_name(&img),
            None => derive_image_name(&target),
        };
        let resolved = std::fs::canonicalize(&target)
            .with_context(|| format!("resolving target {:?}", target))?;
        let canonical_store =
            std::fs::canonicalize(&common.store).unwrap_or_else(|_| common.store.clone());
        let Ok(rel) = resolved.strip_prefix(&canonical_store) else {
            bail!(
                "target {:?} ({:?}) is outside Nix store {:?}; use `cfs import` or `cfs pack` for non-Nix directories",
                target,
                resolved,
                common.store
            );
        };
        let Some(Component::Normal(first)) = rel.components().next() else {
            bail!(
                "resolved target {:?} ({:?}) is inside store {:?} without a store entry",
                target,
                resolved,
                common.store
            );
        };
        let entry = first
            .to_str()
            .with_context(|| format!("non-UTF-8 store entry in {:?}", resolved))?;
        let top_sp = StorePath::parse(entry).with_context(|| {
            format!(
                "resolved path {:?} under store {:?} is not a valid Nix store path",
                resolved, common.store
            )
        })?;
        let logical_path = format!("/nix/store/{}", top_sp.entry());
        let completion = query_nix_closure(&logical_path)?;
        if completion.is_empty() {
            bail!("nix-store -qR returned an empty closure for {logical_path}");
        }
        (image, completion, Some(top_sp))
    } else {
        let Some(img) = common.image else {
            bail!("either positional TARGET or `--image <IMAGE>` is required");
        };
        let image = normalize_ref_name(&img);
        let paths = common.paths.unwrap_or_else(|| PathBuf::from("-"));
        let completion = read_completion(&paths)?;
        if completion.is_empty() {
            bail!("completion is empty: {:?}", paths);
        }
        let top = (completion.len() == 1).then(|| completion[0].clone());
        (image, completion, top)
    };

    let report = build_closure(
        &completion,
        top.as_ref(),
        &BuildOptions {
            store: common.store,
            cas: cas.clone(),
            image: image.clone(),
            threads: default_thread_count(),
            mode,
            native_redirects: native,
            verify_existing: false,
            skip_verity,
            normalize: false,
            mtime: None,
        },
    )?;

    finalize_built_ref(&cas, &image, &report, common.no_sign)
}

fn finalize_built_ref(
    cas: &Path,
    image: &str,
    report: &BuildReport,
    no_sign: bool,
) -> Result<()> {
    let duplicate_files = report.external_files.saturating_sub(report.unique_objects);
    let duplicate_bytes = report.external_bytes.saturating_sub(report.unique_bytes);

    println!(
        "image:   {:?} in {:?}/images/refs ({} bytes)",
        image, cas, report.image_size
    );
    println!(
        "entries: {}  symlink entries: {}",
        report.entries, report.symlinks
    );
    println!(
        "objects: {} unique ({} bytes) from {} files ({} bytes), {} duplicates ({} bytes), elapsed={:.2}s",
        report.unique_objects,
        report.unique_bytes,
        report.external_files,
        report.external_bytes,
        duplicate_files,
        duplicate_bytes,
        report.elapsed_ms as f64 / 1000.0
    );
    if report.direct_indexed > 0 {
        println!(
            "direct:  indexed={} cache_hits={} (sources.redb, zero CAS object copies)",
            report.direct_indexed, report.direct_cache_hits
        );
    } else if report.used_in_place {
        println!(
            "in-place: added={} reused={} linked={} deduped={} ({} bytes) verity_enabled={} verity_existing={} mode_mismatch={}",
            report.objects_added,
            report.objects_reused,
            report.in_place_linked,
            report.duplicates_deduped,
            report.bytes_deduped,
            report.verity_enabled,
            report.verity_already_enabled,
            report.mode_mismatch_kept
        );
    } else if report.reflinked > 0 || report.objects_added > 0 || report.objects_reused > 0 {
        let mode_label = if report.reflinked > 0 { "reflink" } else { "copy" };
        println!(
            "mode:    {} (added={} reused={} reflinked={})",
            mode_label, report.objects_added, report.objects_reused, report.reflinked
        );
    }

    if !no_sign {
        let (key_path, pub_b64) = ensure_builder_keypair(cas)?;
        let key_id = ed25519_key_id_from_b64(&pub_b64)?;
        let sign_report = sign_ref_in_cas(
            cas,
            image,
            &SignOptions {
                sign_keys_dir: None,
                rsa_key: None,
                rsa_cert: None,
                ed25519_key: Some(key_path),
                replace_sigs: true,
            },
        )?;
        if let Some(sc) = sign_report.written_sidecars.first() {
            println!("signed:  {:?} (key_id={})", sc, key_id);
        }
    }

    Ok(())
}

fn parse_local_store_root(nix_config: Option<&str>, nix_remote: Option<&str>) -> Option<PathBuf> {
    let from_config = nix_config.and_then(|cfg| {
        cfg.lines()
            .filter_map(|line| {
                let stripped = line.split('#').next().unwrap_or("").trim();
                let (key, val) = stripped.split_once('=')?;
                (key.trim() == "store").then_some(val.trim())
            })
            .next_back()
    });
    let uri = from_config.or_else(|| nix_remote.map(str::trim))?;
    let query = uri
        .strip_prefix("local?")
        .or_else(|| uri.strip_prefix("auto?"))?;
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == "root" && v.starts_with('/') && !v.is_empty()).then(|| PathBuf::from(v))
    })
}

fn nix_local_store_root() -> Option<PathBuf> {
    let nix_config = std::env::var("NIX_CONFIG").ok();
    let nix_remote = std::env::var("NIX_REMOTE").ok();
    parse_local_store_root(nix_config.as_deref(), nix_remote.as_deref())
}

fn run_checkout(cas: PathBuf, user_mode: bool, mut args: CheckoutArgs) -> Result<()> {
    if args.pull {
        args.image = pull_ref_for_checkout(&cas, user_mode, &args.image)?;
    }
    let skip_verity = user_mode;
    let nix_store_prefix = args.store.to_string_lossy().into_owned();
    let local_root = nix_local_store_root();
    let dest = if let Some(root_dir) = local_root.as_deref() {
        let rel = args.store.strip_prefix("/").unwrap_or(&args.store);
        root_dir.join(rel)
    } else {
        args.store.clone()
    };
    let report = checkout(&CheckoutOptions {
        cas,
        image: args.image,
        dest: dest.clone(),
        subpath: None,
        require_verity: false,
        skip_verity,
        register_nix_db: !args.no_import,
        force: args.force,
        print_nix_db: false,
        nix_store_prefix,
    })?;

    let mut summary = if report.skipped_valid_paths > 0 {
        format!(
            "checkout: dest={:?} dirs={} hardlinked={} inline={} symlinks={} verity={} nix_db={} skipped_valid={}",
            dest,
            report.directories,
            report.hardlinked_files,
            report.inlined_files,
            report.symlinks,
            report.verity_enabled,
            report.nix_registered_paths,
            report.skipped_valid_paths
        )
    } else {
        format!(
            "checkout: dest={:?} dirs={} hardlinked={} inline={} symlinks={} verity={} nix_db={}",
            dest,
            report.directories,
            report.hardlinked_files,
            report.inlined_files,
            report.symlinks,
            report.verity_enabled,
            report.nix_registered_paths
        )
    };
    for link in &report.opt_links {
        summary.push_str(&format!(" link={:?}", link));
    }
    println!("{summary}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_local_store_root_handles_nix_config_and_remote() {
        assert_eq!(
            parse_local_store_root(
                Some("# comment\nstore = local?root=/tmp/first\nstore = local?foo=1&root=/tmp/last # trailing\n"),
                Some("local?root=/tmp/ignored"),
            ),
            Some(PathBuf::from("/tmp/last"))
        );
        assert_eq!(
            parse_local_store_root(None, Some("auto?root=/tmp/auto-root")),
            Some(PathBuf::from("/tmp/auto-root"))
        );
        assert_eq!(
            parse_local_store_root(Some("store = local?root=relative"), None),
            None
        );
        assert_eq!(
            parse_local_store_root(Some("store = ssh://host?root=/tmp/remote"), None),
            None
        );
        assert_eq!(parse_local_store_root(Some("store = local"), None), None);
    }
}
