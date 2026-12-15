//! Read-only OCI Distribution HTTP server and pull/import CLI (`cfs-oci`) for composefs CAS.

use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{bail, ensure, Context, Result};
use clap::{ArgAction, Args, Parser, Subcommand};

use cfs_cas::config::{
    ensure_default_config, env_bool, env_string, normalize_ref_name, resolve_cas_dir, CfsConfig,
    InitConfigOverrides,
};
use cfs_cas::verify::{resolve_verify_config, VerifyInput};
use cfs_cas::PullOptions;
use cfs_oci_pull::{pull_oci, pull_oci_multi};

#[derive(Parser)]
#[command(
    name = "cfs-oci",
    version,
    about = "Read-only OCI Distribution server and pull CLI for composefs CAS"
)]
struct Cli {
    /// Composefs repository root (default: $CFS_CAS, $COMPOSEFS_CAS, or /nix/var/cfs).
    #[arg(long, visible_alias = "repo", global = true)]
    cas: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Serve composefs images and backing objects via a read-only OCI Distribution registry.
    Serve(ServeArgs),
    /// Pull composefs image ref(s), sidecars, and missing CAS objects from an OCI remote or `ocidir://`.
    Pull(PullArgs),
    /// Prune retained OCI metadata while the registry is stopped.
    #[command(visible_alias = "prune-oci-cache")]
    PruneCache(PruneCacheArgs),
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

    /// Directory for retained OCI layers and tag history (default: `<cas>/cache/oci`).
    #[arg(long)]
    cache_dir: Option<PathBuf>,
}

#[derive(Args, Default)]
struct VerifyArgs {
    /// Base64-encoded 32-byte Ed25519 public key or key file path (repeatable; verifies `.sig`).
    #[arg(long = "pub-key", value_name = "KEY_OR_PATH", action = ArgAction::Append)]
    pub_keys: Vec<String>,

    /// Verify `.<key-id>.db.sig` against X.509 RSA certificates in UEFI `db`.
    #[arg(long)]
    verify_db: bool,

    /// EFI variables directory used with `--verify-db` or `--verify-initos`.
    #[arg(long, value_name = "DIR")]
    efi_path: Option<PathBuf>,

    /// X.509 certificate file (DER or PEM) to verify `.<key-id>.db.sig` or `.db.sig` (repeatable).
    #[arg(long = "cert", value_name = "PATH", action = ArgAction::Append)]
    certs: Vec<PathBuf>,

    /// Run `initos verify` on the staged EROFS image and sidecars before accepting objects.
    #[arg(long)]
    verify_initos: bool,

    /// Path to the `initos` binary (implies `--verify-initos`).
    #[arg(long, value_name = "PATH")]
    initos_bin: Option<PathBuf>,

    /// External verification command invoked on staged EROFS + sidecars.
    #[arg(long)]
    verify_cmd: Option<String>,
}

impl From<&VerifyArgs> for VerifyInput {
    fn from(args: &VerifyArgs) -> Self {
        Self {
            pub_keys: args.pub_keys.clone(),
            verify_db: args.verify_db,
            efi_path: args.efi_path.clone(),
            certs: args.certs.clone(),
            verify_initos: args.verify_initos,
            initos_bin: args.initos_bin.clone(),
            verify_cmd: args.verify_cmd.clone(),
        }
    }
}

#[derive(Args)]
struct PullArgs {
    /// OCI target `<BASE>/<REF>[:TAG]` (repeatable to cross-check matching digests),
    /// `<REF>[:TAG]` using default OCI `remote`, or `REMOTE` when `--image` is given.
    #[arg(value_name = "TARGET")]
    targets: Vec<String>,

    /// Explicit source image ref name (`cfs-oci pull REMOTE --image REF`).
    #[arg(long)]
    image: Option<String>,

    /// Local destination image ref name under `<cas>/images/refs/` (defaults to normalized source ref).
    #[arg(long)]
    dest_image: Option<String>,

    /// Materialize a native-redirect image's files directly under DIR (virtual `objects/xx/`),
    /// recording them in `<cas>/sources.fval` and writing `<ref>.basedir`.
    #[arg(long = "native", value_name = "DIR")]
    native_dir: Option<PathBuf>,

    /// Override OCI pull remote (`oci://`, `http(s)://`, `ocidir://`, `[host.domain]/prefix`).
    #[arg(long)]
    remote: Option<String>,

    /// Skip signature verification, kernel fs-verity, and per-object fsync (dev/trusted-transport pull).
    #[arg(long, alias = "insecure", conflicts_with = "require_verity")]
    unsigned: bool,

    /// Require kernel fs-verity to be supported and enabled on every CAS object.
    #[arg(long)]
    require_verity: bool,

    /// Re-hash existing CAS objects in userspace when kernel fs-verity is unsupported.
    #[arg(long)]
    verify_existing: bool,

    #[command(flatten)]
    verify: VerifyArgs,
}

#[derive(Args)]
struct PruneCacheArgs {
    /// Retain this many recent publications per ref, plus this many latest releases.
    #[arg(long)]
    keep_releases: NonZeroUsize,

    /// Cache directory used by the registry (default: `<cas>/cache/oci`).
    #[arg(long)]
    cache_dir: Option<PathBuf>,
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
    let cas = resolve_cas_dir(cli.cas);
    match cli.command {
        Commands::Serve(args) => {
            let cache = args.cache_dir.unwrap_or_else(|| cas.join("cache/oci"));
            cfs_oci::serve(cas, cache, args.listen, args.idle_timeout)
        }
        Commands::Pull(args) => run_pull(cas, args),
        Commands::PruneCache(args) => {
            let cache = args.cache_dir.unwrap_or_else(|| cas.join("cache/oci"));
            let removed = cfs_oci::prune::run(&cache, args.keep_releases.get())?;
            println!("OCI cache: pruned {removed} publication records");
            Ok(())
        }
    }
}

fn normalize_oci_image(spec: &str) -> String {
    if let Some((name, tag)) = spec.rsplit_once(':') {
        if !tag.is_empty() && !tag.contains('/') {
            return format!("{}:{tag}", normalize_ref_name(name));
        }
    }
    normalize_ref_name(spec)
}

fn is_bare_oci_base(spec: &str) -> bool {
    if spec.starts_with('/') || spec.starts_with("./") || spec.starts_with("../") {
        return false;
    }
    let Some((head, tail)) = spec.split_once('/') else {
        return false;
    };
    !head.is_empty()
        && !tail.is_empty()
        && !head.contains('@')
        && (head.contains('.') || head.contains(':'))
}

fn is_oci_remote(spec: &str) -> bool {
    spec.starts_with("ocidir://")
        || spec.starts_with("http://")
        || spec.starts_with("https://")
        || spec.starts_with("oci://")
        || spec.starts_with("oci+http://")
        || spec.starts_with("oci+https://")
        || spec.starts_with("docker://")
        || is_bare_oci_base(spec)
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
        return Ok((ensure_oci_remote(remote)?, normalize_oci_image(spec)));
    }
    if spec.starts_with("ssh://") || spec.starts_with("tcp://") || spec.starts_with("unix://") {
        bail!("non-OCI target {spec:?} is not supported by `cfs-oci pull`; use `cfs-sync pull`");
    }
    if spec.starts_with("http://")
        || spec.starts_with("https://")
        || spec.starts_with("oci://")
        || spec.starts_with("oci+http://")
        || spec.starts_with("oci+https://")
        || spec.starts_with("docker://")
        || spec.starts_with("ocidir://")
    {
        let (base, ref_part) = spec.rsplit_once('/').with_context(|| {
            format!("OCI target {spec:?} must include an image name (`<base>/<image>[:tag]`)")
        })?;
        ensure!(
            !ref_part.is_empty() && !base.ends_with(":/") && base != "ocidir://",
            "OCI target {spec:?} must include an image name (`<base>/<image>[:tag]`)"
        );
        return Ok((base.to_owned(), normalize_oci_image(ref_part)));
    }
    if is_bare_oci_base(spec) {
        let (base, ref_part) = spec.rsplit_once('/').expect("checked `/`");
        return Ok((base.to_owned(), normalize_oci_image(ref_part)));
    }

    let remote = default_remote.with_context(|| {
        format!(
            "no OCI pull remote specified for {spec:?}; pass `<OCI_BASE>/{spec}`, `--remote <BASE>`, or set an OCI `remote = ...` in config"
        )
    })?;
    Ok((ensure_oci_remote(remote)?, normalize_oci_image(spec)))
}

fn run_pull(cas: PathBuf, args: PullArgs) -> Result<()> {
    let cfg = CfsConfig::load_for_cas(&cas)?;
    let explicit_remote = args.remote.as_deref();
    let default_remote = explicit_remote
        .map(str::to_owned)
        .or_else(|| env_string(&["CFS_REMOTE"]))
        .or_else(|| cfg.remote.clone());

    let parsed_targets: Vec<(String, String)> = if let Some(img) = &args.image {
        ensure!(
            args.targets.len() <= 1,
            "`--image` accepts at most one positional REMOTE target"
        );
        let remote = args
            .targets
            .first()
            .map(String::as_str)
            .or(default_remote.as_deref())
            .context("no OCI remote specified for `--image`; pass `REMOTE`, `--remote <BASE>`, or set `remote = ...` in config")?;
        vec![(ensure_oci_remote(remote)?, normalize_oci_image(img))]
    } else {
        ensure!(
            !args.targets.is_empty(),
            "at least one TARGET (`<BASE>/<REF>[:TAG]` or `<REF>[:TAG]`) or `--image <REF>` is required"
        );
        let mut list = Vec::with_capacity(args.targets.len());
        for spec in &args.targets {
            list.push(split_oci_target_spec(
                spec,
                explicit_remote,
                default_remote.as_deref(),
            )?);
        }
        list
    };

    let verify_input = VerifyInput::from(&args.verify);
    let env_unsigned = env_bool(&["CFS_UNSIGNED"])?.unwrap_or(false);
    let unsigned_mode = args.unsigned
        || (!verify_input.has_explicit_verifier() && (env_unsigned || cfg.unsigned.unwrap_or(false)));
    let insecure = !args.require_verity && (unsigned_mode || cfg.insecure.unwrap_or(false));
    let verify = resolve_verify_config(&cas, &verify_input, &cfg, args.unsigned, true)?;

    let (primary_base, primary_image) = &parsed_targets[0];
    let dest_image = args.dest_image.map(|d| normalize_ref_name(&d));
    let opts = PullOptions {
        cas,
        image: primary_image.clone(),
        dest_image,
        native_dir: args.native_dir,
        require_verity: args.require_verity,
        verify_existing: args.verify_existing,
        insecure,
        verify,
        compress: false,
    };

    let cas_for_cfg = opts.cas.clone();
    let report = if parsed_targets.len() > 1 {
        pull_oci_multi(primary_base, &parsed_targets[1..], &opts)?
    } else {
        pull_oci(primary_base, &opts)?
    };
    let _ = ensure_default_config(&cas_for_cfg, &InitConfigOverrides::default())?;
    println!(
        "pull: ref={:?} digest={} required={} transferred={} bytes={} sidecars={}",
        report.ref_name,
        report.erofs_digest,
        report.objects_required,
        report.objects_transferred,
        report.bytes_transferred,
        report.sidecars_transferred
    );
    Ok(())
}
