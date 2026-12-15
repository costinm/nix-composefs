//! Build, inspect, and check out composefs V1 EROFS images for Nix closures
//! and directory trees (`nix-cfs`).

use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitCode};

use anyhow::{bail, Context, Result};
use clap::{ArgAction, Args, CommandFactory, Parser, Subcommand};

use composefs_sync::config::{
    ensure_default_config, env_bool, normalize_ref_name, resolve_cas_dir, CfsConfig,
    InitConfigOverrides,
};
use composefs_sync::sign::{ensure_builder_keypair, sign_ref_in_cas, SignOptions};
use composefs_sync::store::CasStore;
use nix_composefs::build::{build, build_source_dir, BuildMode, BuildOptions};
use nix_composefs::checkout::{checkout, CheckoutOptions};
use nix_composefs::gc::{gc, GcOptions};
use nix_composefs::store::{read_completion, read_completion_reader, StorePath};

mod oci;

#[derive(Parser)]
#[command(name = "nix-cfs", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    /// Run garbage collection instead of building an image.
    #[arg(long, conflicts_with = "image")]
    gc: bool,

    /// Name of the composefs image reference created in the repository.
    #[arg(long)]
    image: Option<String>,

    /// Nix store root.
    #[arg(long, default_value = "/nix/store")]
    store: PathBuf,

    /// Composefs repository root (default: $CFS_CAS, $COMPOSEFS_CAS, or /nix/var/cfs).
    #[arg(long, visible_alias = "repo", global = true)]
    cas: Option<PathBuf>,

    /// Completion file, or - for standard input (default: -).
    #[arg(long, conflicts_with = "source")]
    paths: Option<PathBuf>,

    /// Pack an arbitrary source directory instead of a Nix closure completion.
    #[arg(long, conflicts_with = "paths")]
    source: Option<PathBuf>,

    /// Scanner worker threads (default: one per CPU).
    #[arg(long)]
    threads: Option<usize>,

    /// Strictly require in-place fs-verity and CAS hardlinks (same FS only).
    #[arg(long, conflicts_with_all = ["copy", "no_copy"])]
    in_place: bool,

    /// Populate CAS via copy/CoW reflink without mutating source files.
    #[arg(long, conflicts_with_all = ["in_place", "no_copy"])]
    copy: bool,

    /// Index source paths in `<cas>/sources.fval` without copying object files into `<cas>/objects`.
    #[arg(long, visible_alias = "direct", conflicts_with_all = ["in_place", "copy"])]
    no_copy: bool,

    /// Emit native tree-relative `trusted.overlay.redirect` paths (`/<path>`), storing the
    /// EROFS image directly in `<cas>/images/<hex>` with virtual `objects/xx/` (implies `--no-copy` unless `--copy`).
    #[arg(long)]
    native: bool,

    /// Skip automatic builder Ed25519 signing after building.
    #[arg(long)]
    no_sign: bool,

    /// Explicit Ed25519 builder private key path for signing the built image.
    #[arg(long, value_name = "PATH", conflicts_with = "no_sign")]
    sign_key: Option<PathBuf>,

    /// Preview GC deletions without modifying the repository (use with --gc).
    #[arg(short = 'n', long)]
    dry_run: bool,

    /// Delete unreferenced objects (default for GC; use with --gc).
    #[arg(long, conflicts_with = "dry_run")]
    delete: bool,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize `/nix/var/cfs`, default `/nix/var/cfs/config`, and a builder keypair.
    Init(InitArgs),
    /// Build a composefs EROFS image from a Nix closure or source directory.
    Build(BuildArgs),
    /// Import a directory tree into the CAS and create a mountable composefs image.
    Import(ImportArgs),
    /// Check out an image (or subpath) by hardlinking CAS objects into a destination directory.
    Checkout(CheckoutArgs),
    /// Garbage-collect unreferenced objects while keeping anchored images and hardlinked checkouts.
    Gc(GcArgs),
    /// Serve composefs images and backing objects via a read-only OCI registry.
    Serve(ServeArgs),
    /// Prune retained OCI metadata while the registry is stopped.
    PruneOciCache(PruneOciCacheArgs),
}

#[derive(Args)]
struct InitArgs {
    /// Pre-populate `remote = <REMOTE>` in a newly created config file.
    #[arg(long)]
    remote: Option<String>,

    /// Pre-populate `pub_key = <KEY_OR_PATH>` in a newly created config (repeatable).
    #[arg(long = "pub-key", value_name = "KEY_OR_PATH", action = ArgAction::Append)]
    pub_keys: Vec<String>,

    /// Pre-populate `cert = <PATH>` in a newly created config (repeatable).
    #[arg(long = "cert", value_name = "PATH", action = ArgAction::Append)]
    certs: Vec<PathBuf>,

    /// Pre-populate `sign_keys = <DIR>` in a newly created config.
    #[arg(long)]
    sign_keys: Option<PathBuf>,

    /// Skip generating `<cas>/keys/builder.key` and `<cas>/builder.pub`.
    #[arg(long)]
    no_key: bool,
}

#[derive(Args)]
struct BuildArgs {
    /// Store path, symlink (e.g. `target/app`), or directory tree to pack into `<TARGET>.cfs`.
    #[arg(value_name = "TARGET", conflicts_with_all = ["paths", "source"])]
    target: Option<PathBuf>,

    /// Name of the composefs image reference created in `<cas>/images/refs` (default: `<TARGET>.cfs`).
    #[arg(long)]
    image: Option<String>,

    /// Nix store root.
    #[arg(long, default_value = "/nix/store")]
    store: PathBuf,

    /// Completion file, or - for standard input (default: -).
    #[arg(long, conflicts_with = "source")]
    paths: Option<PathBuf>,

    /// Pack an arbitrary source directory instead of a Nix closure completion.
    #[arg(long, conflicts_with = "paths")]
    source: Option<PathBuf>,

    /// Scanner worker threads (default: one per CPU).
    #[arg(long)]
    threads: Option<usize>,

    /// Strictly require in-place fs-verity and CAS hardlinks (same FS only).
    #[arg(long, conflicts_with_all = ["copy", "no_copy"])]
    in_place: bool,

    /// Populate CAS via copy/CoW reflink without mutating source files.
    #[arg(long, conflicts_with_all = ["in_place", "no_copy"])]
    copy: bool,

    /// Index source paths in `<cas>/sources.fval` without copying object files into `<cas>/objects`.
    #[arg(long, visible_alias = "direct", conflicts_with_all = ["in_place", "copy"])]
    no_copy: bool,

    /// Emit native tree-relative `trusted.overlay.redirect` paths (`/<path>`), storing the
    /// EROFS image directly in `<cas>/images/<hex>` with virtual `objects/xx/` (implies `--no-copy` unless `--copy`).
    #[arg(long)]
    native: bool,

    /// Skip automatic builder Ed25519 signing after building.
    #[arg(long)]
    no_sign: bool,

    /// Explicit Ed25519 builder private key path for signing the built image.
    #[arg(long, value_name = "PATH", conflicts_with = "no_sign")]
    sign_key: Option<PathBuf>,
}

#[derive(Args)]
struct CheckoutArgs {
    /// Image ref name (`app` -> `app.cfs`), digest, or EROFS path (positional), or DEST if `--image` is set.
    #[arg(value_name = "IMAGE_OR_DEST")]
    pos1: Option<String>,

    /// Destination directory (or target file path for single-file `--subpath`). Defaults to `--store` when `--import` is used.
    #[arg(value_name = "DEST")]
    pos2: Option<PathBuf>,

    /// Legacy explicit image ref name under `<cas>/images/refs/`, digest under `<cas>/images/`, or path to an EROFS image.
    #[arg(long = "image", value_name = "IMAGE")]
    image_opt: Option<String>,

    /// Destination directory (alternative to positional DEST).
    #[arg(long = "dest", value_name = "DIR")]
    dest_opt: Option<PathBuf>,

    /// Optional subpath within the EROFS image to check out.
    #[arg(long)]
    subpath: Option<PathBuf>,

    /// Require kernel fs-verity to be enabled on every checked-out external file.
    #[arg(long)]
    require_verity: bool,

    /// Register checked-out Nix store paths in the Nix DB via `nix-store --load-db`.
    #[arg(long, visible_alias = "load-db")]
    import: bool,

    /// Print the `nix-store --load-db` registration manifest to stdout.
    #[arg(long)]
    print_db: bool,

    /// Nix store prefix used for DB registration and reference scanning.
    #[arg(long, default_value = "/nix/store")]
    store: PathBuf,
}

#[derive(Args)]
struct ImportArgs {
    /// Directory tree to import into `<cas>/objects` and pack into an EROFS image.
    #[arg(value_name = "DIR")]
    source: Option<PathBuf>,

    /// Source directory tree (alternative to positional DIR).
    #[arg(long = "source", value_name = "DIR", conflicts_with = "source")]
    source_opt: Option<PathBuf>,

    /// Name of the composefs image reference created in `<cas>/images/refs` (default: `<DIR>.cfs`).
    #[arg(long)]
    image: Option<String>,

    /// Scanner worker threads (default: one per CPU).
    #[arg(long)]
    threads: Option<usize>,

    /// Strictly require in-place fs-verity and CAS hardlinks (same FS only).
    #[arg(long, conflicts_with_all = ["copy", "no_copy"])]
    in_place: bool,

    /// Populate CAS via copy/CoW reflink without mutating source files (default for `import`).
    #[arg(long, conflicts_with_all = ["in_place", "no_copy"])]
    copy: bool,

    /// Index source paths in `<cas>/sources.fval` without copying object files into `<cas>/objects`.
    #[arg(long, visible_alias = "direct", conflicts_with_all = ["in_place", "copy"])]
    no_copy: bool,

    /// Emit native tree-relative `trusted.overlay.redirect` paths (`/<path>`), storing the
    /// EROFS image directly in `<cas>/images/<hex>` with virtual `objects/xx/` (implies `--no-copy` unless `--copy`).
    #[arg(long)]
    native: bool,

    /// Skip automatic builder Ed25519 signing after importing.
    #[arg(long)]
    no_sign: bool,

    /// Explicit Ed25519 builder private key path for signing the built image.
    #[arg(long, value_name = "PATH", conflicts_with = "no_sign")]
    sign_key: Option<PathBuf>,
}

#[derive(Args)]
struct GcArgs {
    /// Preview what would be deleted without modifying the repository.
    #[arg(short = 'n', long)]
    dry_run: bool,

    /// Delete unreferenced objects (default behavior; accepted for compatibility).
    #[arg(long, conflicts_with = "dry_run")]
    delete: bool,
}

#[derive(Args)]
struct ServeArgs {
    /// Explicit TCP listen address; when omitted, claims `mesh-init`/`systemd` socket activation
    /// (`LISTEN_FD`/`LISTEN_FDS`), falling back to `127.0.0.1:5000`.
    #[arg(long)]
    listen: Option<SocketAddr>,

    /// Exit cleanly after this many idle seconds with zero active requests (`0` = never exit;
    /// defaults to `30` when socket-activated, `0` otherwise).
    #[arg(long)]
    idle_timeout: Option<u64>,

    /// Directory for retained OCI layers and tag history (default: <cas>/cache/oci).
    #[arg(long)]
    cache_dir: Option<PathBuf>,
}

#[derive(Args)]
struct PruneOciCacheArgs {
    /// Retain this many recent publications per ref, plus this many latest releases.
    #[arg(long)]
    keep_releases: NonZeroUsize,

    /// Cache directory used by the registry (default: <cas>/cache/oci).
    #[arg(long)]
    cache_dir: Option<PathBuf>,
}

fn main() -> ExitCode {
    if let Err(e) = run() {
        eprintln!("nix-cfs: {e:#}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn ensure_no_top_level_flags(has_top_level: bool, subcommand: &str) -> Result<()> {
    if has_top_level {
        bail!("top-level build/gc flags cannot be combined with the `{subcommand}` subcommand");
    }
    Ok(())
}

fn select_build_mode(
    in_place: bool,
    copy: bool,
    no_copy: bool,
    native: bool,
    default_copy: bool,
) -> BuildMode {
    if in_place {
        BuildMode::InPlace
    } else if no_copy || (native && !copy) {
        BuildMode::Direct
    } else if copy || default_copy {
        BuildMode::Copy
    } else {
        BuildMode::Auto
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let has_top_level = cli.gc
        || cli.image.is_some()
        || cli.dry_run
        || cli.delete
        || cli.source.is_some()
        || cli.paths.is_some()
        || cli.in_place
        || cli.copy
        || cli.no_copy
        || cli.native
        || cli.no_sign
        || cli.sign_key.is_some();
    let cas = resolve_cas_dir(cli.cas);

    match cli.command {
        Some(Commands::Init(args)) => {
            ensure_no_top_level_flags(has_top_level, "init")?;
            run_init(cas, args)
        }
        Some(Commands::Build(args)) => {
            ensure_no_top_level_flags(has_top_level, "build")?;
            let mode =
                select_build_mode(args.in_place, args.copy, args.no_copy, args.native, false);
            if let Some(target) = args.target {
                run_build_target(
                    target,
                    args.image,
                    args.store,
                    cas,
                    args.threads,
                    mode,
                    args.native,
                    args.no_sign,
                    args.sign_key,
                )
            } else {
                let image = match args.image {
                    Some(img) => normalize_ref_name(&img),
                    None => match args.source.as_deref() {
                        Some(src) => derive_image_name(src),
                        None => bail!(
                            "either positional TARGET, `--source <DIR>`, or `--image <IMAGE>` is required"
                        ),
                    },
                };
                run_build(
                    image,
                    args.store,
                    cas,
                    args.paths,
                    args.source,
                    args.threads,
                    mode,
                    args.native,
                    args.no_sign,
                    args.sign_key,
                )
            }
        }
        Some(Commands::Import(args)) => {
            ensure_no_top_level_flags(has_top_level, "import")?;
            run_import(cas, args)
        }
        Some(Commands::Checkout(args)) => {
            ensure_no_top_level_flags(has_top_level, "checkout")?;
            run_checkout(cas, args)
        }
        Some(Commands::Gc(args)) => {
            ensure_no_top_level_flags(has_top_level, "gc")?;
            run_gc(cas, args.dry_run)
        }
        Some(Commands::Serve(args)) => {
            ensure_no_top_level_flags(has_top_level, "serve")?;
            let cache = args.cache_dir.unwrap_or_else(|| cas.join("cache/oci"));
            oci::serve(cas, cache, args.listen, args.idle_timeout)
        }
        Some(Commands::PruneOciCache(args)) => {
            ensure_no_top_level_flags(has_top_level, "prune-oci-cache")?;
            let cache = args.cache_dir.unwrap_or_else(|| cas.join("cache/oci"));
            let removed = oci::prune::run(&cache, args.keep_releases.get())?;
            println!("OCI cache: pruned {removed} publication records");
            Ok(())
        }
        None => {
            if cli.gc {
                return run_gc(cas, cli.dry_run);
            }
            if cli.dry_run || cli.delete {
                bail!("--dry-run and --delete require `gc` or `--gc`");
            }
            if let Some(image) = cli.image {
                let mode = select_build_mode(
                    cli.in_place,
                    cli.copy,
                    cli.no_copy,
                    cli.native,
                    cli.source.is_some(),
                );
                return run_build(
                    normalize_ref_name(&image),
                    cli.store,
                    cas,
                    cli.paths,
                    cli.source,
                    cli.threads,
                    mode,
                    cli.native,
                    cli.no_sign,
                    cli.sign_key,
                );
            }
            Cli::command()
                .error(
                    clap::error::ErrorKind::MissingRequiredArgument,
                    "either `--image <IMAGE>` or a subcommand (`init`, `build`, `import`, `checkout`, `gc`, `serve`, `prune-oci-cache`) is required",
                )
                .exit();
        }
    }
}

fn run_init(cas: PathBuf, args: InitArgs) -> Result<()> {
    let _ = CasStore::open_or_create(&cas)?;
    let (cfg_path, created) = ensure_default_config(
        &cas,
        &InitConfigOverrides {
            remote: args.remote,
            pub_keys: args.pub_keys,
            certs: args.certs,
            sign_keys: args.sign_keys,
            builder_key: None,
            builder_pub: None,
        },
    )?;
    println!(
        "init:    cas={:?} config={:?} ({})",
        cas,
        cfg_path,
        if created { "created" } else { "existing" }
    );
    if !args.no_key {
        let cfg = CfsConfig::load_for_cas(&cas)?;
        let (priv_path, pub_b64) = ensure_builder_keypair(&cas, &cfg)?;
        println!(
            "keypair: priv={:?} pub={:?} pub_b64={}",
            priv_path,
            cfg.builder_pub.unwrap_or_else(|| cas.join("builder.pub")),
            pub_b64
        );
    }
    Ok(())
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

enum BuildInput {
    Completion(Vec<StorePath>),
    Source(PathBuf),
}

#[allow(clippy::too_many_arguments)]
fn run_build_target(
    target: PathBuf,
    image: Option<String>,
    store: PathBuf,
    cas: PathBuf,
    threads: Option<usize>,
    mode: BuildMode,
    native: bool,
    no_sign: bool,
    sign_key: Option<PathBuf>,
) -> Result<()> {
    let image = match image {
        Some(img) => normalize_ref_name(&img),
        None => derive_image_name(&target),
    };
    let resolved = std::fs::canonicalize(&target)
        .with_context(|| format!("resolving target {:?}", target))?;
    let canonical_store = std::fs::canonicalize(&store).unwrap_or_else(|_| store.clone());

    if let Ok(rel) = resolved.strip_prefix(&canonical_store) {
        let Some(Component::Normal(first)) = rel.components().next() else {
            bail!(
                "resolved target {:?} ({:?}) is inside store {:?} without a store entry",
                target,
                resolved,
                store
            );
        };
        let entry = first
            .to_str()
            .with_context(|| format!("non-UTF-8 store entry in {:?}", resolved))?;
        let top_sp = StorePath::parse(entry).with_context(|| {
            format!(
                "resolved path {:?} under store {:?} is not a valid Nix store path",
                resolved, store
            )
        })?;
        let logical_path = format!("/nix/store/{}", top_sp.entry());
        let completion = query_nix_closure(&logical_path)?;
        if completion.is_empty() {
            bail!("nix-store -qR returned an empty closure for {logical_path}");
        }
        return execute_build(
            image,
            store,
            cas,
            threads,
            mode,
            native,
            BuildInput::Completion(completion),
            no_sign,
            sign_key,
        );
    }

    if resolved.is_dir() {
        return execute_build(
            image,
            store,
            cas,
            threads,
            mode,
            native,
            BuildInput::Source(resolved),
            no_sign,
            sign_key,
        );
    }

    bail!(
        "target {:?} resolved to {:?}, which is neither a directory nor inside Nix store {:?}",
        target,
        resolved,
        store
    );
}

fn run_import(cas: PathBuf, args: ImportArgs) -> Result<()> {
    let source = match (args.source, args.source_opt) {
        (Some(d), _) | (_, Some(d)) => d,
        (None, None) => bail!("source directory DIR (or `--source <DIR>`) is required"),
    };
    let image = match args.image {
        Some(img) => normalize_ref_name(&img),
        None => derive_image_name(&source),
    };
    let mode = select_build_mode(args.in_place, args.copy, args.no_copy, args.native, true);
    run_build(
        image,
        PathBuf::from("/nix/store"),
        cas,
        None,
        Some(source),
        args.threads,
        mode,
        args.native,
        args.no_sign,
        args.sign_key,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_build(
    image: String,
    store: PathBuf,
    cas: PathBuf,
    paths: Option<PathBuf>,
    source: Option<PathBuf>,
    threads: Option<usize>,
    mode: BuildMode,
    native: bool,
    no_sign: bool,
    sign_key: Option<PathBuf>,
) -> Result<()> {
    let input = if let Some(source_dir) = source {
        BuildInput::Source(source_dir)
    } else {
        let paths = paths.unwrap_or_else(|| PathBuf::from("-"));
        let completion = read_completion(&paths)?;
        if completion.is_empty() {
            anyhow::bail!("completion is empty: {:?}", paths);
        }
        BuildInput::Completion(completion)
    };
    execute_build(
        image, store, cas, threads, mode, native, input, no_sign, sign_key,
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_build(
    image: String,
    store: PathBuf,
    cas: PathBuf,
    threads: Option<usize>,
    mode: BuildMode,
    native_redirects: bool,
    input: BuildInput,
    no_sign: bool,
    sign_key: Option<PathBuf>,
) -> Result<()> {
    let threads = threads
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
        })
        .clamp(1, 64);

    let opts = BuildOptions {
        store,
        cas: cas.clone(),
        image: image.clone(),
        threads,
        mode,
        native_redirects,
    };

    let report = match input {
        BuildInput::Source(source_dir) => build_source_dir(&source_dir, &opts)?,
        BuildInput::Completion(completion) => build(&completion, &opts)?,
    };

    let _ = ensure_default_config(&cas, &InitConfigOverrides::default())?;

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
            "direct:  indexed={} cache_hits={} (sources.fval, zero CAS object copies)",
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

    let skip_sign = no_sign || env_bool(&["CFS_NO_SIGN"])?.unwrap_or(false);
    if !skip_sign {
        let cfg = CfsConfig::load_for_cas(&cas)?;
        let (key_path, pub_note) = if let Some(k) = sign_key {
            (k, String::new())
        } else {
            let (k, pub_b64) = ensure_builder_keypair(&cas, &cfg)?;
            (k, format!(" (builder_pub={})", pub_b64))
        };
        let sign_report = sign_ref_in_cas(
            &cas,
            &image,
            &SignOptions {
                sign_keys_dir: None,
                db_key: None,
                db_cert: None,
                ed25519_key: Some(key_path),
                replace_sigs: false,
            },
        )?;
        if let Some(sc) = sign_report.written_sidecars.first() {
            println!("signed:  {:?}{}", sc, pub_note);
        }
    }

    Ok(())
}

fn run_checkout(cas: PathBuf, args: CheckoutArgs) -> Result<()> {
    let (image, dest_pos) = match args.image_opt {
        Some(img) => {
            if args.pos2.is_some() {
                bail!("unexpected extra positional argument when `--image` is set");
            }
            (img, args.pos1.map(PathBuf::from))
        }
        None => {
            let img = args
                .pos1
                .context("IMAGE argument (positional or `--image <IMAGE>`) is required")?;
            (img, args.pos2)
        }
    };
    let dest = match (dest_pos, args.dest_opt) {
        (Some(_), Some(_)) => bail!("cannot specify both positional DEST and `--dest <DIR>`"),
        (Some(d), None) | (None, Some(d)) => d,
        (None, None) => {
            if args.import {
                args.store.clone()
            } else {
                bail!("destination directory DEST (or `--dest <DIR>`) is required");
            }
        }
    };

    let nix_store_prefix = args.store.to_string_lossy().into_owned();
    let report = checkout(&CheckoutOptions {
        cas,
        image,
        dest: dest.clone(),
        subpath: args.subpath,
        require_verity: args.require_verity,
        register_nix_db: args.import,
        print_nix_db: args.print_db,
        nix_store_prefix,
    })?;

    if args.print_db && !report.registration.is_empty() {
        print!("{}", report.registration);
    } else {
        println!(
            "checkout: dest={:?} dirs={} hardlinked={} inline={} symlinks={} verity={} nix_db={}",
            dest,
            report.directories,
            report.hardlinked_files,
            report.inlined_files,
            report.symlinks,
            report.verity_enabled,
            report.nix_registered_paths
        );
    }
    Ok(())
}

fn run_gc(cas: PathBuf, dry_run: bool) -> Result<()> {
    let report = gc(&GcOptions { cas, dry_run })?;
    println!(
        "gc: reachable={} hardlinked_kept={} ({} bytes) removed={} ({} bytes) images_pruned={} dry_run={}",
        report.objects_reachable,
        report.objects_hardlinked_kept,
        report.hardlinked_bytes,
        report.objects_removed,
        report.bytes_removed,
        report.images_pruned,
        dry_run
    );
    Ok(())
}
