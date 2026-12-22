//! Build, inspect, and check out composefs V1 EROFS images for Nix closures
//! and directory trees (`nix-cfs`).

#![forbid(unsafe_code)]

use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitCode};

use anyhow::{bail, ensure, Context, Result};
use clap::{ArgAction, Args, Parser, Subcommand};

use cfs_cas::config::{
    ensure_default_config, env_bool, normalize_ref_name, resolve_cas_dir, CfsConfig,
    InitConfigOverrides,
};
use cfs_cas::sign::{ensure_builder_keypair, sign_ref_in_cas, SignOptions};
use cfs_cas::slots::{
    next_version_ref, parse_app_ref, parse_versioned_ref, set_active_ref_alias, AppRef,
};
use cfs_cas::store::CasStore;
use nix_composefs::build::{
    build_closure, build_pack, build_source_dir, BuildMode, BuildOptions, BuildReport, PackOptions,
};
use nix_composefs::checkout::{
    checkout, checkout_opt, export, CheckoutOptions, ExportOptions, OptCheckoutOptions,
};
use nix_composefs::gc::{gc, GcOptions};
use nix_composefs::inspect::{diff_images, inspect_image, list_cas_refs};
use nix_composefs::store::{read_completion, read_completion_reader, StorePath};

#[derive(Parser)]
#[command(name = "nix-cfs", version, about)]
struct Cli {
    /// Composefs repository root (default: $CFS_CAS or /nix/var/cfs).
    #[arg(long, global = true)]
    cas: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize `/nix/var/cfs`, default `/nix/var/cfs/config`, and a builder keypair.
    Init(InitArgs),
    /// Build a composefs EROFS image from a Nix closure or source directory.
    Build(BuildArgs),
    /// Zero-copy commit into CAS: hardlink source files in-place, deduplicate, and enable fs-verity (same FS).
    Commit(CommitArgs),
    /// Zero-copy checkout from CAS: hardlink verified read-only objects into a destination directory or `/nix/store`.
    Checkout(CheckoutArgs),
    /// Copy/CoW (`FICLONE`) a directory tree into CAS without mutating source files (source remains R/W).
    Import(ImportArgs),
    /// Assemble a flat non-Nix bundle (`bin/`, `etc/`, `opt/<NAME> -> ..`) from files/binaries/dirs without a staging dir.
    Pack(PackArgs),
    /// Copy/CoW (`FICLONE`) an image (or subpath) out of CAS as independent writable R/W files.
    Export(ExportArgs),
    /// Garbage-collect unreferenced objects while keeping anchored images and hardlinked checkouts.
    Gc(GcArgs),
    /// List local composefs refs, digests, sizes, signatures, and slot state.
    Ls(LsArgs),
    /// Show metadata, signatures, stem, object counts, and missing objects for a composefs image.
    Info(InfoArgs),
    /// Show added/removed/changed paths and size delta between two composefs images.
    Diff(DiffArgs),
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
struct TargetSourceArgs {
    /// Store path, symlink (e.g. `target/app`), or directory tree to pack into `<TARGET>.cfs`.
    #[arg(value_name = "TARGET", conflicts_with_all = ["paths", "source"])]
    target: Option<PathBuf>,

    /// Name of the composefs image reference created in `<cas>/images/refs` (default: `<TARGET>.cfs`).
    #[arg(long)]
    image: Option<String>,

    /// Auto-increment `<name>-<N>.cfs` from existing versions in CAS and point `<name>.cfs` at it.
    #[arg(long)]
    versioned: bool,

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

    /// Skip automatic builder Ed25519 signing after building.
    #[arg(long)]
    no_sign: bool,

    /// Explicit Ed25519 builder private key path for signing the built image.
    #[arg(long, value_name = "PATH", conflicts_with = "no_sign")]
    sign_key: Option<PathBuf>,
}

#[derive(Args)]
struct BuildArgs {
    #[command(flatten)]
    common: TargetSourceArgs,

    /// Strictly require in-place fs-verity and CAS hardlinks (same FS only).
    #[arg(long, conflicts_with_all = ["copy", "no_copy"])]
    in_place: bool,

    /// Populate CAS via copy/CoW reflink without mutating source files.
    #[arg(long, conflicts_with_all = ["in_place", "no_copy"])]
    copy: bool,

    /// Index source paths in `<cas>/sources.redb` without copying object files into `<cas>/objects`.
    #[arg(long, visible_alias = "direct", conflicts_with_all = ["in_place", "copy"])]
    no_copy: bool,

    /// Emit native tree-relative `trusted.overlay.redirect` paths (`/<path>`), storing the
    /// EROFS image directly in `<cas>/images/<hex>` with virtual `objects/xx/` (implies `--no-copy` unless `--copy`).
    #[arg(long)]
    native: bool,

    /// Re-hash existing CAS objects in userspace when kernel fs-verity is not enabled.
    #[arg(long)]
    verify_existing: bool,
}

#[derive(Args)]
struct CommitArgs {
    #[command(flatten)]
    common: TargetSourceArgs,
}

#[derive(Args)]
struct CheckoutArgs {
    /// Image ref name (`app` -> `app.cfs`), digest under `<cas>/images/`, or path to an EROFS image.
    #[arg(value_name = "IMAGE")]
    image: String,

    /// Destination directory (defaults to `--store` with Nix DB registration enabled).
    #[arg(value_name = "DEST")]
    dest: Option<PathBuf>,

    /// Optional subpath within the EROFS image to check out.
    #[arg(long)]
    subpath: Option<PathBuf>,

    /// Require kernel fs-verity to be enabled on every checked-out external file.
    #[arg(long)]
    require_verity: bool,

    /// Register checked-out Nix store paths in the Nix DB via `nix-store --load-db` (default when DEST is omitted).
    #[arg(long, visible_alias = "load-db")]
    import: bool,

    /// Skip Nix DB registration when DEST is omitted.
    #[arg(long, conflicts_with = "import")]
    no_import: bool,

    /// Re-materialize and re-register all paths even if already valid in the Nix DB.
    #[arg(long)]
    force: bool,

    /// Print the `nix-store --load-db` registration manifest to stdout.
    #[arg(long)]
    print_db: bool,

    /// Nix store prefix used for DB registration and reference scanning.
    #[arg(long, default_value = "/nix/store")]
    store: PathBuf,

    /// Install an unprivileged atomic checkout slot under `$HOME/opt` (or positional `DEST`) with hardlinks and `-stable` fallback.
    #[arg(long, conflicts_with_all = ["import", "no_import", "print_db", "subpath"])]
    opt: bool,

    /// Override symlink name under `--opt` directory (defaults to image opt stem / leaf).
    #[arg(long, value_name = "NAME", requires = "opt")]
    name: Option<String>,

    /// Copy/reflink instead of hardlinking when `--opt` destination and CAS are on different filesystems.
    #[arg(long, requires = "opt")]
    copy: bool,

    /// Prune superseded `.cfs/<name>-*` checkout directories older than active and `-stable` (with `--opt`).
    #[arg(long, requires = "opt")]
    prune: bool,
}

#[derive(Args)]
struct ImportArgs {
    /// Directory tree to import into `<cas>/objects` and pack into an EROFS image.
    #[arg(value_name = "DIR")]
    source: PathBuf,

    /// Name of the composefs image reference created in `<cas>/images/refs` (default: `<DIR>.cfs`).
    #[arg(long)]
    image: Option<String>,

    /// Auto-increment `<name>-<N>.cfs` from existing versions in CAS and point `<name>.cfs` at it.
    #[arg(long)]
    versioned: bool,

    /// Normalize uid/gid to 0, mode to 0755/0644/0777, uniform mtime, and strip xattrs for reproducible builds.
    #[arg(long)]
    normalize: bool,

    /// Override normalized modification timestamp in epoch seconds (requires `--normalize`; default: $SOURCE_DATE_EPOCH or 0).
    #[arg(long, value_name = "SECS", requires = "normalize")]
    mtime: Option<i64>,

    /// Scanner worker threads (default: one per CPU).
    #[arg(long)]
    threads: Option<usize>,

    /// Populate CAS via copy/CoW reflink without mutating source files (default for `import`).
    #[arg(long, conflicts_with = "no_copy")]
    copy: bool,

    /// Index source paths in `<cas>/sources.redb` without copying object files into `<cas>/objects`.
    #[arg(long, visible_alias = "direct", conflicts_with = "copy")]
    no_copy: bool,

    /// Emit native tree-relative `trusted.overlay.redirect` paths (`/<path>`), storing the
    /// EROFS image directly in `<cas>/images/<hex>` with virtual `objects/xx/` (implies `--no-copy` unless `--copy`).
    #[arg(long)]
    native: bool,

    /// Re-hash existing CAS objects in userspace when kernel fs-verity is not enabled.
    #[arg(long)]
    verify_existing: bool,

    /// Skip automatic builder Ed25519 signing after importing.
    #[arg(long)]
    no_sign: bool,

    /// Explicit Ed25519 builder private key path for signing the built image.
    #[arg(long, value_name = "PATH", conflicts_with = "no_sign")]
    sign_key: Option<PathBuf>,
}

#[derive(Args)]
struct PackArgs {
    /// Image reference name under `<cas>/images/refs` (e.g. `myapp` or `costinm/nix-composefs/nix-composefs`).
    #[arg(value_name = "IMAGE")]
    image: String,

    /// Auto-increment `<name>-<N>.cfs` from existing versions in CAS and point `<name>.cfs` at it.
    #[arg(long)]
    versioned: bool,

    /// Create `/opt/<NAME> -> ..` inside the image for Option B `--link-opt` (default: leaf app name).
    #[arg(long, value_name = "NAME", conflicts_with = "no_opt")]
    opt: Option<String>,

    /// Omit `/opt/<name> -> ..` from the packed image.
    #[arg(long, conflicts_with = "opt")]
    no_opt: bool,

    /// Add an executable file to `/bin/<NAME>` (`SRC` or `SRC:NAME`; repeatable).
    #[arg(long = "bin", value_name = "SRC[:NAME]", action = ArgAction::Append)]
    bins: Vec<String>,

    /// Add a file at `/<DEST>` (`SRC:DEST`; repeatable).
    #[arg(long = "file", value_name = "SRC:DEST", action = ArgAction::Append)]
    files: Vec<String>,

    /// Merge a host directory into `/` or `/<DEST>` (`SRC` or `SRC:DEST`; repeatable).
    #[arg(long = "dir", value_name = "SRC[:DEST]", action = ArgAction::Append)]
    dirs: Vec<String>,

    /// Create a symlink at `/<DEST>` pointing to `TARGET` (`DEST:TARGET`; repeatable).
    #[arg(long = "symlink", value_name = "DEST:TARGET", action = ArgAction::Append)]
    symlinks: Vec<String>,

    /// Preserve original uid/gid/mtime/xattrs instead of normalizing metadata for reproducibility.
    #[arg(long)]
    preserve_meta: bool,

    /// Override normalized modification timestamp in epoch seconds (default: $SOURCE_DATE_EPOCH or 0).
    #[arg(long, value_name = "SECS", conflicts_with = "preserve_meta")]
    mtime: Option<i64>,

    /// Populate CAS via copy/CoW reflink (default for `pack`).
    #[arg(long, conflicts_with = "no_copy")]
    copy: bool,

    /// Index source paths in `<cas>/sources.redb` without copying object files into `<cas>/objects`.
    #[arg(long, visible_alias = "direct", conflicts_with = "copy")]
    no_copy: bool,

    /// Emit native tree-relative `trusted.overlay.redirect` paths (`/<path>`).
    #[arg(long)]
    native: bool,

    /// Re-hash existing CAS objects in userspace when kernel fs-verity is not enabled.
    #[arg(long)]
    verify_existing: bool,

    /// Scanner worker threads (default: one per CPU).
    #[arg(long)]
    threads: Option<usize>,

    /// Skip automatic builder Ed25519 signing after packing.
    #[arg(long)]
    no_sign: bool,

    /// Explicit Ed25519 builder private key path for signing the packed image.
    #[arg(long, value_name = "PATH", conflicts_with = "no_sign")]
    sign_key: Option<PathBuf>,
}

#[derive(Args)]
struct ExportArgs {
    /// Image ref name (`app` -> `app.cfs`), digest under `<cas>/images/`, or path to an EROFS image.
    #[arg(value_name = "IMAGE")]
    image: String,

    /// Destination directory (or file path when exporting a single-file `--subpath`) for independent R/W copies.
    #[arg(value_name = "DEST")]
    dest: PathBuf,

    /// Optional subpath within the EROFS image to export.
    #[arg(long)]
    subpath: Option<PathBuf>,

    /// Require kernel fs-verity to be enabled on every backing CAS object.
    #[arg(long)]
    require_verity: bool,
}

#[derive(Args)]
struct GcArgs {
    /// Preview what would be deleted without modifying the repository.
    #[arg(short = 'n', long)]
    dry_run: bool,
}

#[derive(Args)]
struct LsArgs {
    /// Optional ref prefix filter (e.g. `app` or `costinm/ssh-mesh`).
    #[arg(value_name = "PREFIX")]
    prefix: Option<String>,

    /// Output JSON instead of a formatted table.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct InfoArgs {
    /// Image ref name (`app` -> `app.cfs`), digest under `<cas>/images/`, or EROFS file path.
    #[arg(value_name = "REF")]
    image: String,

    /// Output JSON instead of a formatted summary.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct DiffArgs {
    /// Baseline image ref name, digest, or EROFS file path.
    #[arg(value_name = "REF_A")]
    ref_a: String,

    /// Target image ref name, digest, or EROFS file path.
    #[arg(value_name = "REF_B")]
    ref_b: String,

    /// Output JSON instead of a formatted diff.
    #[arg(long)]
    json: bool,
}

fn main() -> ExitCode {
    if let Err(e) = run() {
        eprintln!("nix-cfs: {e:#}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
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
    let cas = resolve_cas_dir(cli.cas);

    match cli.command {
        Commands::Init(args) => run_init(cas, args),
        Commands::Build(args) => {
            let mode =
                select_build_mode(args.in_place, args.copy, args.no_copy, args.native, false);
            dispatch_build_or_commit(
                args.common,
                cas,
                mode,
                args.native,
                args.verify_existing,
            )
        }
        Commands::Commit(args) => dispatch_build_or_commit(
            args.common,
            cas,
            BuildMode::InPlace,
            false,
            false,
        ),
        Commands::Checkout(args) => run_checkout(cas, args),
        Commands::Import(args) => run_import(cas, args),
        Commands::Pack(args) => run_pack(cas, args),
        Commands::Export(args) => run_export(cas, args),
        Commands::Gc(args) => run_gc(cas, args.dry_run),
        Commands::Ls(args) => run_ls(cas, args),
        Commands::Info(args) => run_info(cas, args),
        Commands::Diff(args) => run_diff(cas, args),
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
    Completion(Vec<StorePath>, Option<StorePath>),
    Source(PathBuf),
}

fn resolve_build_image(
    cas: &Path,
    base_image: String,
    versioned: bool,
) -> Result<(String, Option<(AppRef, String)>)> {
    if !versioned {
        return Ok((base_image, None));
    }
    let app = parse_app_ref(&base_image)?;
    let ver_ref = next_version_ref(cas, &base_image)?;
    let ver_leaf = Path::new(&ver_ref)
        .file_name()
        .and_then(|n| n.to_str())
        .context("versioned ref filename is not UTF-8")?
        .to_owned();
    Ok((ver_ref, Some((app, ver_leaf))))
}

#[allow(clippy::too_many_arguments)]
fn run_build_target(
    target: PathBuf,
    image: Option<String>,
    versioned: bool,
    store: PathBuf,
    cas: PathBuf,
    threads: Option<usize>,
    mode: BuildMode,
    native: bool,
    verify_existing: bool,
    no_sign: bool,
    sign_key: Option<PathBuf>,
) -> Result<()> {
    let base_image = match image {
        Some(img) => normalize_ref_name(&img),
        None => derive_image_name(&target),
    };
    let (image, version_alias) = resolve_build_image(&cas, base_image, versioned)?;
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
            version_alias,
            store,
            cas,
            threads,
            mode,
            native,
            verify_existing,
            BuildInput::Completion(completion, Some(top_sp)),
            false,
            None,
            no_sign,
            sign_key,
        );
    }

    if resolved.is_dir() {
        return execute_build(
            image,
            version_alias,
            store,
            cas,
            threads,
            mode,
            native,
            verify_existing,
            BuildInput::Source(resolved),
            false,
            None,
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

fn resolve_thread_count(threads: Option<usize>) -> usize {
    threads
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
        })
        .clamp(1, 64)
}

fn dispatch_build_or_commit(
    common: TargetSourceArgs,
    cas: PathBuf,
    mode: BuildMode,
    native: bool,
    verify_existing: bool,
) -> Result<()> {
    if let Some(target) = common.target {
        return run_build_target(
            target,
            common.image,
            common.versioned,
            common.store,
            cas,
            common.threads,
            mode,
            native,
            verify_existing,
            common.no_sign,
            common.sign_key,
        );
    }
    let base_image = match common.image {
        Some(img) => normalize_ref_name(&img),
        None => match common.source.as_deref() {
            Some(src) => derive_image_name(src),
            None => bail!(
                "either positional TARGET, `--source <DIR>`, or `--image <IMAGE>` is required"
            ),
        },
    };
    let (image, version_alias) = resolve_build_image(&cas, base_image, common.versioned)?;
    run_build(
        image,
        version_alias,
        common.store,
        cas,
        common.paths,
        common.source,
        common.threads,
        mode,
        native,
        verify_existing,
        false,
        None,
        common.no_sign,
        common.sign_key,
    )
}

fn run_import(cas: PathBuf, args: ImportArgs) -> Result<()> {
    let base_image = match args.image {
        Some(img) => normalize_ref_name(&img),
        None => derive_image_name(&args.source),
    };
    let (image, version_alias) = resolve_build_image(&cas, base_image, args.versioned)?;
    let mode = select_build_mode(false, args.copy, args.no_copy, args.native, true);
    run_build(
        image,
        version_alias,
        PathBuf::from("/nix/store"),
        cas,
        None,
        Some(args.source),
        args.threads,
        mode,
        args.native,
        args.verify_existing,
        args.normalize,
        args.mtime,
        args.no_sign,
        args.sign_key,
    )
}

fn parse_bin_spec(spec: &str) -> Result<(PathBuf, String)> {
    if let Some((src, name)) = spec.split_once(':') {
        ensure!(!src.is_empty() && !name.is_empty(), "invalid --bin spec {:?}", spec);
        return Ok((PathBuf::from(src), name.to_owned()));
    }
    let src = PathBuf::from(spec);
    let name = src
        .file_name()
        .and_then(|n| n.to_str())
        .with_context(|| format!("cannot derive binary name from --bin {:?}", spec))?
        .to_owned();
    Ok((src, name))
}

fn parse_file_spec(spec: &str) -> Result<(PathBuf, PathBuf)> {
    let (src, dest) = spec
        .split_once(':')
        .with_context(|| format!("--file spec must be SRC:DEST, got {:?}", spec))?;
    ensure!(!src.is_empty() && !dest.is_empty(), "invalid --file spec {:?}", spec);
    Ok((PathBuf::from(src), PathBuf::from(dest)))
}

fn parse_dir_spec(spec: &str) -> Result<(PathBuf, PathBuf)> {
    if let Some((src, dest)) = spec.split_once(':') {
        ensure!(!src.is_empty(), "invalid --dir spec {:?}", spec);
        return Ok((PathBuf::from(src), PathBuf::from(dest)));
    }
    ensure!(!spec.is_empty(), "empty --dir spec");
    Ok((PathBuf::from(spec), PathBuf::new()))
}

fn parse_symlink_spec(spec: &str) -> Result<(PathBuf, String)> {
    let (dest, target) = spec
        .split_once(':')
        .with_context(|| format!("--symlink spec must be DEST:TARGET, got {:?}", spec))?;
    ensure!(!dest.is_empty() && !target.is_empty(), "invalid --symlink spec {:?}", spec);
    Ok((PathBuf::from(dest), target.to_owned()))
}

fn default_opt_name_from_ref(base_image: &str) -> Result<String> {
    if let Some(vr) = parse_versioned_ref(base_image)? {
        return Ok(vr.app_name);
    }
    Ok(parse_app_ref(base_image)?.app_name)
}

fn run_pack(cas: PathBuf, args: PackArgs) -> Result<()> {
    let base_image = normalize_ref_name(&args.image);
    let opt_name = if args.no_opt {
        None
    } else if let Some(name) = args.opt {
        Some(name)
    } else {
        Some(default_opt_name_from_ref(&base_image)?)
    };
    let (image, version_alias) = resolve_build_image(&cas, base_image, args.versioned)?;
    let bins = args
        .bins
        .iter()
        .map(|s| parse_bin_spec(s))
        .collect::<Result<Vec<_>>>()?;
    let files = args
        .files
        .iter()
        .map(|s| parse_file_spec(s))
        .collect::<Result<Vec<_>>>()?;
    let dirs = args
        .dirs
        .iter()
        .map(|s| parse_dir_spec(s))
        .collect::<Result<Vec<_>>>()?;
    let symlinks = args
        .symlinks
        .iter()
        .map(|s| parse_symlink_spec(s))
        .collect::<Result<Vec<_>>>()?;
    let mode = select_build_mode(false, args.copy, args.no_copy, args.native, true);

    let report = build_pack(&PackOptions {
        cas: cas.clone(),
        image: image.clone(),
        bins,
        files,
        dirs,
        symlinks,
        opt_name,
        threads: resolve_thread_count(args.threads),
        mode,
        native_redirects: args.native,
        verify_existing: args.verify_existing,
        normalize: !args.preserve_meta,
        mtime: args.mtime,
    })?;

    finalize_built_ref(
        &cas,
        &image,
        &report,
        args.no_sign,
        args.sign_key,
        version_alias,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_build(
    image: String,
    version_alias: Option<(AppRef, String)>,
    store: PathBuf,
    cas: PathBuf,
    paths: Option<PathBuf>,
    source: Option<PathBuf>,
    threads: Option<usize>,
    mode: BuildMode,
    native: bool,
    verify_existing: bool,
    normalize: bool,
    mtime: Option<i64>,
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
        let top = (completion.len() == 1).then(|| completion[0].clone());
        BuildInput::Completion(completion, top)
    };
    execute_build(
        image,
        version_alias,
        store,
        cas,
        threads,
        mode,
        native,
        verify_existing,
        input,
        normalize,
        mtime,
        no_sign,
        sign_key,
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_build(
    image: String,
    version_alias: Option<(AppRef, String)>,
    store: PathBuf,
    cas: PathBuf,
    threads: Option<usize>,
    mode: BuildMode,
    native_redirects: bool,
    verify_existing: bool,
    input: BuildInput,
    normalize: bool,
    mtime: Option<i64>,
    no_sign: bool,
    sign_key: Option<PathBuf>,
) -> Result<()> {
    let opts = BuildOptions {
        store,
        cas: cas.clone(),
        image: image.clone(),
        threads: resolve_thread_count(threads),
        mode,
        native_redirects,
        verify_existing,
        normalize,
        mtime,
    };

    let report = match input {
        BuildInput::Source(source_dir) => build_source_dir(&source_dir, &opts)?,
        BuildInput::Completion(completion, top) => {
            build_closure(&completion, top.as_ref(), &opts)?
        }
    };

    finalize_built_ref(&cas, &image, &report, no_sign, sign_key, version_alias)
}

fn finalize_built_ref(
    cas: &Path,
    image: &str,
    report: &BuildReport,
    no_sign: bool,
    sign_key: Option<PathBuf>,
    version_alias: Option<(AppRef, String)>,
) -> Result<()> {
    let _ = ensure_default_config(cas, &InitConfigOverrides::default())?;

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

    let skip_sign = no_sign || env_bool(&["CFS_NO_SIGN"])?.unwrap_or(false);
    if !skip_sign {
        let cfg = CfsConfig::load_for_cas(cas)?;
        let (key_path, pub_note) = if let Some(k) = sign_key {
            (k, String::new())
        } else {
            let (k, pub_b64) = ensure_builder_keypair(cas, &cfg)?;
            (k, format!(" (builder_pub={})", pub_b64))
        };
        let sign_report = sign_ref_in_cas(
            cas,
            image,
            &SignOptions {
                sign_keys_dir: None,
                db_key: None,
                db_cert: None,
                ed25519_key: Some(key_path),
                replace_sigs: true,
            },
        )?;
        if let Some(sc) = sign_report.written_sidecars.first() {
            println!("signed:  {:?}{}", sc, pub_note);
        }
    }

    if let Some((ref base_app, ref ver_leaf)) = version_alias {
        set_active_ref_alias(cas, base_app, ver_leaf)?;
        println!("alias:   {:?} -> {:?}", base_app.active_ref(), ver_leaf);
    }

    Ok(())
}

fn run_checkout(cas: PathBuf, args: CheckoutArgs) -> Result<()> {
    if args.opt {
        let opt_dir = match args.dest {
            Some(d) => d,
            None => std::env::var_os("HOME")
                .filter(|h| !h.is_empty())
                .map(|h| PathBuf::from(h).join("opt"))
                .context("HOME is not set; pass explicit DEST directory with `checkout --opt`")?,
        };
        let rep = checkout_opt(&OptCheckoutOptions {
            cas,
            image: args.image,
            opt_dir,
            name: args.name,
            require_verity: args.require_verity,
            copy: args.copy,
            prune: args.prune,
        })?;
        let stable_note = rep
            .stable_link
            .as_ref()
            .and_then(|p| std::fs::read_link(p).ok())
            .map(|t| format!(" stable={:?}", t))
            .unwrap_or_default();
        let prune_note = if rep.pruned.is_empty() {
            String::new()
        } else {
            format!(" pruned={}", rep.pruned.len())
        };
        println!(
            "checkout-opt: link={:?} -> {:?}{} reused={} digest={}{}",
            rep.link_path,
            rep.slot_dir.file_name().unwrap_or_default(),
            stable_note,
            rep.reused,
            rep.digest,
            prune_note
        );
        return Ok(());
    }
    let (dest, default_import) = match args.dest {
        Some(d) => (d, false),
        None => (args.store.clone(), !args.print_db),
    };
    let register_nix_db = if args.no_import {
        false
    } else {
        args.import || default_import
    };

    let nix_store_prefix = args.store.to_string_lossy().into_owned();
    let report = checkout(&CheckoutOptions {
        cas,
        image: args.image,
        dest: dest.clone(),
        subpath: args.subpath,
        require_verity: args.require_verity,
        register_nix_db,
        force: args.force,
        print_nix_db: args.print_db,
        nix_store_prefix,
    })?;

    if args.print_db && !report.registration.is_empty() {
        print!("{}", report.registration);
    } else if report.skipped_valid_paths > 0 {
        println!(
            "checkout: dest={:?} dirs={} hardlinked={} inline={} symlinks={} verity={} nix_db={} skipped_valid={}",
            dest,
            report.directories,
            report.hardlinked_files,
            report.inlined_files,
            report.symlinks,
            report.verity_enabled,
            report.nix_registered_paths,
            report.skipped_valid_paths
        );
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

fn run_export(cas: PathBuf, args: ExportArgs) -> Result<()> {
    let report = export(&ExportOptions {
        cas,
        image: args.image,
        dest: args.dest.clone(),
        subpath: args.subpath,
        require_verity: args.require_verity,
    })?;
    println!(
        "export:  dest={:?} dirs={} copied={} reflinked={} inline={} symlinks={} verity={}",
        args.dest,
        report.directories,
        report.copied_files,
        report.reflinked_files,
        report.inlined_files,
        report.symlinks,
        report.verity_enabled
    );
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
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn opt_json_str(val: Option<&str>) -> String {
    match val {
        Some(s) => json_escape(s),
        None => "null".to_owned(),
    }
}

fn run_ls(cas: PathBuf, args: LsArgs) -> Result<()> {
    let items = list_cas_refs(&cas, args.prefix.as_deref())?;
    if args.json {
        println!("[");
        for (i, it) in items.iter().enumerate() {
            let comma = if i + 1 == items.len() { "" } else { "," };
            let sc: Vec<String> = it.sidecars.iter().map(|s| json_escape(s)).collect();
            let size_s = it
                .size
                .map(|v| v.to_string())
                .unwrap_or_else(|| "null".to_owned());
            println!(
                "  {{\"ref\":{},\"slot\":{},\"leaf\":{},\"digest\":{},\"size\":{},\"sidecars\":[{}],\"broken\":{}}}{}",
                json_escape(&it.ref_name),
                json_escape(&it.slot),
                json_escape(&it.leaf_ref),
                opt_json_str(it.digest.as_deref()),
                size_s,
                sc.join(","),
                it.broken,
                comma
            );
        }
        println!("]");
        return Ok(());
    }

    if items.is_empty() {
        println!("no refs found in {:?}", cas.join("images/refs"));
        return Ok(());
    }
    for it in items {
        let dig = it.digest.as_deref().unwrap_or("<broken>");
        let size_str = it
            .size
            .map(|s| s.to_string())
            .unwrap_or_else(|| "-".to_owned());
        let sigs = if it.sidecars.is_empty() {
            "-".to_owned()
        } else {
            it.sidecars.join(",")
        };
        let target_note = if it.leaf_ref != it.ref_name {
            format!(" -> {}", it.leaf_ref)
        } else {
            String::new()
        };
        println!(
            "{}  slot=[{}]  {:>10}  {}  sigs=[{}]{}",
            it.ref_name, it.slot, size_str, dig, sigs, target_note
        );
    }
    Ok(())
}

fn run_info(cas: PathBuf, args: InfoArgs) -> Result<()> {
    let info = inspect_image(&cas, &args.image)?;
    if args.json {
        let sc: Vec<String> = info.sidecars.iter().map(|s| json_escape(s)).collect();
        let ol: Vec<String> = info.opt_links.iter().map(|s| json_escape(s)).collect();
        let miss: Vec<String> = info.missing_objects.iter().map(|s| json_escape(s)).collect();
        let cf_ver = info
            .composefs_version
            .map(|v| v.to_string())
            .unwrap_or_else(|| "null".to_owned());
        let cf_flags = info
            .composefs_flags
            .map(|v| v.to_string())
            .unwrap_or_else(|| "null".to_owned());
        println!(
            "{{\"spec\":{},\"image_path\":{},\"ref\":{},\"leaf\":{},\"slot\":{},\"stem\":{},\"container_opt_stem\":{},\"opt_links\":[{}],\"digest\":{},\"image_size\":{},\"block_size\":{},\"inodes\":{},\"composefs_version\":{},\"composefs_flags\":{},\"uuid\":{},\"redirect_mode\":{},\"sidecars\":[{}],\"directories\":{},\"regular_external\":{},\"regular_inline\":{},\"regular_sparse\":{},\"symlinks\":{},\"other_inodes\":{},\"logical_bytes\":{},\"unique_objects\":{},\"unique_object_bytes\":{},\"missing_count\":{},\"missing_objects\":[{}]}}",
            json_escape(&info.spec),
            json_escape(&info.image_path),
            opt_json_str(info.ref_name.as_deref()),
            opt_json_str(info.leaf_ref.as_deref()),
            opt_json_str(info.slot.as_deref()),
            opt_json_str(info.stem.as_deref()),
            opt_json_str(info.container_opt_stem.as_deref()),
            ol.join(","),
            json_escape(&info.digest),
            info.image_size,
            info.block_size,
            info.inodes,
            cf_ver,
            cf_flags,
            json_escape(&info.uuid),
            json_escape(&info.redirect_mode),
            sc.join(","),
            info.directories,
            info.regular_external,
            info.regular_inline,
            info.regular_sparse,
            info.symlinks,
            info.other_inodes,
            info.logical_bytes,
            info.unique_object_count,
            info.unique_object_bytes,
            info.missing_objects.len(),
            miss.join(","),
        );
        return Ok(());
    }

    println!("spec:            {}", info.spec);
    if let Some(r) = &info.ref_name {
        println!("ref:             {}", r);
    }
    if let Some(l) = &info.leaf_ref {
        if info.ref_name.as_deref() != Some(l.as_str()) {
            println!("leaf:            {}", l);
        }
    }
    if let Some(sl) = &info.slot {
        println!("slot:            {}", sl);
    }
    if let Some(st) = &info.stem {
        println!("stem:            {}", st);
    }
    if !info.opt_links.is_empty() {
        println!("opt_links:       {}", info.opt_links.join(", "));
    }
    println!("path:            {}", info.image_path);
    println!("digest:          {}", info.digest);
    println!("image_size:      {} bytes", info.image_size);
    println!(
        "erofs:           blksz={} inodes={} uuid={} redirect={}",
        info.block_size, info.inodes, info.uuid, info.redirect_mode
    );
    if let Some(v) = info.composefs_version {
        println!(
            "composefs:       version={} flags=0x{:x}",
            v,
            info.composefs_flags.unwrap_or(0)
        );
    }
    println!(
        "signatures:      {}",
        if info.sidecars.is_empty() {
            "none".to_owned()
        } else {
            info.sidecars.join(", ")
        }
    );
    println!(
        "tree:            dirs={} ext_files={} inline_files={} sparse={} symlinks={} other={} logical_bytes={}",
        info.directories,
        info.regular_external,
        info.regular_inline,
        info.regular_sparse,
        info.symlinks,
        info.other_inodes,
        info.logical_bytes
    );
    println!(
        "objects:         unique={} total_bytes={} missing={}",
        info.unique_object_count,
        info.unique_object_bytes,
        info.missing_objects.len()
    );
    for m in info.missing_objects.iter().take(20) {
        println!("  missing: {}", m);
    }
    if info.missing_objects.len() > 20 {
        println!("  ... and {} more", info.missing_objects.len() - 20);
    }
    Ok(())
}

fn format_signed_delta(delta: i128) -> String {
    if delta >= 0 {
        format!("+{delta}")
    } else {
        delta.to_string()
    }
}

fn run_diff(cas: PathBuf, args: DiffArgs) -> Result<()> {
    let diff = diff_images(&cas, &args.ref_a, &args.ref_b)?;
    if args.json {
        let added_s: Vec<String> = diff
            .added
            .iter()
            .map(|a| {
                format!(
                    "{{\"path\":{},\"kind\":{},\"size\":{}}}",
                    json_escape(&a.path),
                    json_escape(&a.kind),
                    a.size
                )
            })
            .collect();
        let removed_s: Vec<String> = diff
            .removed
            .iter()
            .map(|r| {
                format!(
                    "{{\"path\":{},\"kind\":{},\"size\":{}}}",
                    json_escape(&r.path),
                    json_escape(&r.kind),
                    r.size
                )
            })
            .collect();
        let changed_s: Vec<String> = diff
            .changed
            .iter()
            .map(|c| {
                format!(
                    "{{\"path\":{},\"detail\":{},\"old_size\":{},\"new_size\":{}}}",
                    json_escape(&c.path),
                    json_escape(&c.detail),
                    c.old_size,
                    c.new_size
                )
            })
            .collect();
        println!(
            "{{\"ref_a\":{},\"ref_b\":{},\"digest_a\":{},\"digest_b\":{},\"image_size_a\":{},\"image_size_b\":{},\"image_size_delta\":{},\"logical_bytes_a\":{},\"logical_bytes_b\":{},\"logical_bytes_delta\":{},\"object_count_a\":{},\"object_count_b\":{},\"objects_added\":{},\"objects_removed\":{},\"object_bytes_a\":{},\"object_bytes_b\":{},\"object_bytes_delta\":{},\"added\":[{}],\"removed\":[{}],\"changed\":[{}]}}",
            json_escape(&diff.ref_a),
            json_escape(&diff.ref_b),
            json_escape(&diff.digest_a),
            json_escape(&diff.digest_b),
            diff.image_size_a,
            diff.image_size_b,
            diff.image_size_delta,
            diff.logical_bytes_a,
            diff.logical_bytes_b,
            diff.logical_bytes_delta,
            diff.object_count_a,
            diff.object_count_b,
            diff.objects_added,
            diff.objects_removed,
            diff.object_bytes_a,
            diff.object_bytes_b,
            diff.object_bytes_delta,
            added_s.join(","),
            removed_s.join(","),
            changed_s.join(","),
        );
        return Ok(());
    }

    println!("from: {} ({})", diff.ref_a, diff.digest_a);
    println!("to:   {} ({})", diff.ref_b, diff.digest_b);
    println!(
        "delta: image={} bytes ({} -> {}) logical={} bytes ({} -> {}) objects={} bytes (+{} / -{} unique objs)",
        format_signed_delta(diff.image_size_delta),
        diff.image_size_a,
        diff.image_size_b,
        format_signed_delta(diff.logical_bytes_delta),
        diff.logical_bytes_a,
        diff.logical_bytes_b,
        format_signed_delta(diff.object_bytes_delta),
        diff.objects_added,
        diff.objects_removed,
    );
    for r in &diff.removed {
        println!("- {} ({}, {} bytes)", r.path, r.kind, r.size);
    }
    for a in &diff.added {
        println!("+ {} ({}, {} bytes)", a.path, a.kind, a.size);
    }
    for c in &diff.changed {
        let delta = format_signed_delta(c.new_size as i128 - c.old_size as i128);
        println!(
            "~ {} [{}] ({} -> {}, {} bytes)",
            c.path, c.detail, c.old_size, c.new_size, delta
        );
    }
    Ok(())
}
