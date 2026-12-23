//! Read-only OCI Distribution HTTP server and pull/import CLI (`cfs-oci`) for composefs CAS.

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{bail, ensure, Context, Result};
use clap::{Args, Parser, Subcommand};

use cfs_cas::config::{
    ensure_default_config_for_mode, env_string, normalize_ref_name, resolve_cas, CfsConfig,
    InitConfigOverrides,
};
use cfs_cas::slots::resolve_next_pull_dest;
use cfs_cas::verify::{resolve_trust_dir_for_mode, resolve_unverified, VerifyConfig};
use cfs_cas::PullOptions;
use cfs_oci::pull::{
    is_oci_remote, normalize_oci_image_spec, pull_oci, pull_oci_multi, split_image_tag,
    split_oci_target,
};

#[derive(Parser)]
#[command(
    name = "cfs-oci",
    version,
    about = "Read-only OCI Distribution server and pull CLI for composefs CAS"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Serve composefs images and backing objects via a read-only OCI Distribution registry.
    Serve(ServeArgs),
    /// Pull composefs image ref(s), detached signatures, and missing CAS objects from an OCI remote or `ocidir://`.
    Pull(PullArgs),
    /// Prune retained OCI metadata while the registry is stopped.
    PruneCache(PruneCacheArgs),
}

#[derive(Args)]
struct ServeArgs {
    /// Explicit TCP listen address; when omitted, serves HTTP/1.1 on stdin/stdout
    /// (`mesh-init` / `xinetd` `Accept = true` mode).
    #[arg(long)]
    listen: Option<SocketAddr>,
}

#[derive(Args)]
struct PullArgs {
    /// OCI target `<BASE>/<REF>[:TAG]` (repeatable to cross-check matching digests),
    /// or `<REF>[:TAG]` when `--remote` / config `remote` is set.
    #[arg(value_name = "TARGET", required = true)]
    targets: Vec<String>,

    /// Local destination image ref name under `<cas>/images/refs/` (defaults to normalized source ref).
    #[arg(long)]
    dest_image: Option<String>,

    /// Materialize a native-redirect image's files directly under DIR (virtual `objects/xx/`),
    /// recording them in `<cas>/sources.redb`.
    #[arg(long = "native", value_name = "DIR")]
    native_dir: Option<PathBuf>,

    /// Override OCI pull remote (`oci://`, `http(s)://`, `ocidir://`, `[host.domain]/prefix`).
    #[arg(long)]
    remote: Option<String>,

    /// Skip signature verification, kernel fs-verity, and per-object fsync (dev/unverified pull).
    #[arg(long, conflicts_with = "require_verity")]
    unverified: bool,

    /// Require signature verification and download-time digest checks (overrides user-mode/config/env defaults).
    #[arg(long, conflicts_with = "unverified")]
    verify: bool,

    /// Require kernel fs-verity to be supported and enabled on every CAS object.
    #[arg(long)]
    require_verity: bool,

    /// Stage the pulled ref into `<name>-next.cfs` (auto-assigns `<name>-<N>.cfs` locally if unversioned).
    #[arg(long)]
    next: bool,
}

#[derive(Args)]
struct PruneCacheArgs {
    /// Retain this many recent publications per ref, plus this many latest releases.
    #[arg(long)]
    keep_releases: NonZeroUsize,
}

fn main() -> ExitCode {
    if let Err(e) = run() {
        eprintln!("cfs-oci: {e:#}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let resolved = resolve_cas();
    let cas = resolved.path;
    let user_mode = resolved.user_mode;
    match cli.command {
        Commands::Serve(args) => {
            let cache = cas.join("cache/oci");
            cfs_oci::serve(cas, cache, args.listen)
        }
        Commands::Pull(args) => run_pull(cas, user_mode, args),
        Commands::PruneCache(args) => {
            let cache = cas.join("cache/oci");
            let removed = cfs_oci::prune::run(&cache, args.keep_releases.get())?;
            println!("OCI cache: pruned {removed} publication records");
            Ok(())
        }
    }
}

fn ensure_oci_remote(spec: &str) -> Result<String> {
    if spec.starts_with("ssh://") || spec.starts_with("tcp://") || spec.starts_with("unix://") {
        bail!("non-OCI remote {spec:?} is not supported by `cfs-oci pull`; use `cfs-sync pull`");
    }
    ensure!(
        is_oci_remote(spec),
        "remote {spec:?} is not an OCI base (`oci://`, `http(s)://`, `ocidir://`, or `host.domain/prefix`); use `cfs-sync pull` for SSH/peer remotes"
    );
    Ok(spec.to_owned())
}

fn split_oci_target_spec(
    spec: &str,
    explicit_remote: Option<&str>,
    default_remote: Option<&str>,
) -> Result<(String, String)> {
    if let Some(remote) = explicit_remote {
        return Ok((ensure_oci_remote(remote)?, normalize_oci_image_spec(spec)));
    }
    if spec.starts_with("ssh://") || spec.starts_with("tcp://") || spec.starts_with("unix://") {
        bail!("non-OCI target {spec:?} is not supported by `cfs-oci pull`; use `cfs-sync pull`");
    }
    if let Some(split) = split_oci_target(spec)? {
        return Ok(split);
    }

    let remote = default_remote.with_context(|| {
        format!(
            "no OCI pull remote specified for {spec:?}; pass `<OCI_BASE>/{spec}`, `--remote <BASE>`, or set an OCI `remote = ...` in config"
        )
    })?;
    Ok((ensure_oci_remote(remote)?, normalize_oci_image_spec(spec)))
}

fn run_pull(cas: PathBuf, user_mode: bool, args: PullArgs) -> Result<()> {
    let cfg = CfsConfig::load_for_mode(&cas, user_mode)?;
    let explicit_remote = args.remote.as_deref();
    let default_remote = explicit_remote
        .map(str::to_owned)
        .or_else(|| env_string(&["CFS_REMOTE"]))
        .or_else(|| cfg.remote.clone());

    let mut parsed_targets = Vec::with_capacity(args.targets.len());
    for spec in &args.targets {
        parsed_targets.push(split_oci_target_spec(
            spec,
            explicit_remote,
            default_remote.as_deref(),
        )?);
    }

    let unverified_mode = resolve_unverified(args.verify, args.unverified, &cfg, false)?;
    let skip_verity = !args.require_verity && (unverified_mode || user_mode);
    let skip_hash = user_mode && unverified_mode && !args.require_verity;
    let verify = if unverified_mode {
        VerifyConfig::default()
    } else {
        VerifyConfig::for_dir(resolve_trust_dir_for_mode(&cas, user_mode))
    };

    let (primary_base, primary_image) = &parsed_targets[0];
    let mut dest_image = args.dest_image.map(|d| normalize_ref_name(&d));
    if args.next {
        let (raw_source_ref, _) = split_image_tag(primary_image);
        dest_image = resolve_next_pull_dest(&cas, dest_image, raw_source_ref)?;
    }
    let opts = PullOptions {
        cas,
        image: primary_image.clone(),
        dest_image,
        native_dir: args.native_dir,
        require_verity: args.require_verity,
        verify_existing: false,
        unverified: skip_verity,
        skip_hash,
        verify,
    };

    let cas_for_cfg = opts.cas.clone();
    let report = if parsed_targets.len() > 1 {
        pull_oci_multi(primary_base, &parsed_targets[1..], &opts)?
    } else {
        pull_oci(primary_base, &opts)?
    };
    let _ = ensure_default_config_for_mode(&cas_for_cfg, user_mode, &InitConfigOverrides::default())?;
    println!(
        "pull: ref={:?} digest={} required={} transferred={} bytes={} sigs={}",
        report.ref_name,
        report.erofs_digest,
        report.objects_required,
        report.objects_transferred,
        report.bytes_transferred,
        report.sidecars_transferred
    );
    if args.next {
        let status = cfs_cas::slots::stage_next_slot(&cas_for_cfg, &report.ref_name)?;
        println!(
            "slot: app={:?} next={:?} version={}",
            status.app.stem(),
            status.next.leaf.as_deref().unwrap_or(""),
            status
                .next
                .version
                .map(|v| v.to_string())
                .unwrap_or_else(|| "none".to_owned())
        );
    }
    Ok(())
}
