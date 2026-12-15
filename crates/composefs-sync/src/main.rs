//! Standalone serverless CLI for sync, signing, and verification of composefs
//! EROFS images and CAS objects (zero OpenSSL).

use std::fs;
use std::net::{SocketAddr, TcpListener};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use clap::{ArgAction, Args, Parser, Subcommand};

use composefs_sync::activate::{prepare_listener_fd, serve_listeners, take_activated_listeners};
use composefs_sync::config::{
    ensure_default_config, env_bool, env_list, env_path, env_string, normalize_ref_name, parse_bool,
    resolve_cas_dir, CfsConfig, InitConfigOverrides, DEFAULT_CAS_DIR,
};
use composefs_sync::mount::{
    mount_image, umount_image, validate_mount_name, MountOptions,
};
use composefs_sync::proto::{is_valid_sidecar_suffix, Sidecar, MAX_SIDECAR_SIZE};
use composefs_sync::sign::{sign_ref_in_cas, SignOptions};
use composefs_sync::store::{CasStore, RefBundle};
use composefs_sync::verify::{default_efi_db_exists, verify_bundle, VerifyConfig};
use composefs_sync::verity::compute_verity;
use composefs_sync::{
    pull, pull_multi, push, serve_stdio, PullOptions, PushOptions, RemoteTarget, ServeOptions,
};

#[derive(Parser)]
#[command(
    name = "cfs-sync",
    version,
    about = "Serverless, OpenSSL-free sync, signing, and verification for composefs CAS"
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
    /// Serve composefs CAS refs and objects over stdio, Unix/TCP sockets, or socket activation.
    Serve(ServeArgs),
    /// Pull composefs image ref(s), sidecars, and missing CAS objects from a remote peer or OCI registry.
    Pull(PullArgs),
    /// Push a composefs image ref, sidecars, and missing CAS objects to a remote peer.
    Push(PushArgs),
    /// Sign a composefs EROFS image in CAS (or by file path) using UEFI db RSA and/or Ed25519 keys.
    Sign(SignArgs),
    /// Verify a composefs EROFS image in CAS (or by file path) against trusted keys / UEFI db.
    Verify(VerifyCmdArgs),
    /// Verify and mount a composefs image read-only (`/mnt/<NAME>` or `MOUNTPOINT`).
    Mount(MountArgs),
    /// Unmount a composefs mountpoint (`/mnt/<NAME>` or `MOUNTPOINT`).
    #[command(visible_alias = "unmount")]
    Umount(UmountArgs),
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

impl VerifyArgs {
    fn has_explicit_cli_verifier(&self) -> bool {
        !self.pub_keys.is_empty()
            || self.verify_db
            || !self.certs.is_empty()
            || self.verify_initos
            || self.initos_bin.is_some()
            || self.verify_cmd.is_some()
    }
}

#[derive(Args)]
struct ServeArgs {
    /// Allow push mutations (`REQ_STAGE_REF` / `REQ_PUT_OBJECTS`). Serves read-only by default.
    #[arg(long)]
    allow_push: bool,

    /// Serve read-only (default; accepted for compatibility).
    #[arg(long, hide = true, conflicts_with = "allow_push")]
    read_only: bool,

    /// Require kernel fs-verity to be supported and enabled on every CAS object.
    #[arg(long)]
    require_verity: bool,

    /// Re-hash existing CAS objects in userspace when kernel fs-verity is unsupported.
    #[arg(long)]
    verify_existing: bool,

    /// Skip enabling/checking kernel fs-verity and per-object fsync on CAS objects (mount without `verity`).
    #[arg(long, alias = "insecure", conflicts_with = "require_verity")]
    unsigned: bool,

    #[command(flatten)]
    verify: VerifyArgs,

    /// Speak CFSSYNC1 directly on stdin/stdout (forced, ignoring socket activation).
    #[arg(long, conflicts_with_all = ["listen_unix", "listen_tcp"])]
    stdio: bool,

    /// Bind and serve on a Unix-domain stream socket.
    #[arg(long, value_name = "PATH", conflicts_with_all = ["stdio", "listen_tcp"])]
    listen_unix: Option<PathBuf>,

    /// Bind and serve on a TCP socket address.
    #[arg(long, value_name = "ADDR", conflicts_with_all = ["stdio", "listen_unix"])]
    listen_tcp: Option<SocketAddr>,

    /// Exit cleanly after this many idle seconds with zero active connections (0 = never exit).
    #[arg(long, default_value_t = 30)]
    idle_timeout: u64,

    /// Maximum concurrent client sessions in listener mode.
    #[arg(long, default_value_t = 16)]
    max_connections: usize,
}

#[derive(Args)]
struct PullArgs {
    /// Target `[HOST/]REF` (repeatable to cross-check matching digests across builders),
    /// bare `REF` using default `remote`, or `REMOTE` when `--image` is given.
    #[arg(value_name = "TARGET")]
    targets: Vec<String>,

    /// Legacy explicit source image ref name (`cfs-sync pull REMOTE --image REF`).
    #[arg(long)]
    image: Option<String>,

    /// Local destination image ref name under `<cas>/images/refs/` (defaults to normalized source ref).
    #[arg(long)]
    dest_image: Option<String>,

    /// Materialize a native-redirect image's files directly under DIR (virtual `objects/xx/`),
    /// recording them in `<cas>/sources.fval` and writing `<ref>.basedir`.
    #[arg(long = "native", value_name = "DIR")]
    native_dir: Option<PathBuf>,

    /// Override pull remote (`ssh://`, `[user@]host`, `unix://`, `tcp://`, `oci://`, `http(s)://`, `ocidir://`).
    #[arg(long)]
    remote: Option<String>,

    /// Override remote CAS root passed over SSH (default: server's own CAS root).
    #[arg(long)]
    remote_cas: Option<PathBuf>,

    /// Override the remote command executed over SSH.
    #[arg(long)]
    remote_cmd: Option<String>,

    /// Run an explicit local transport command (`/bin/sh -c <CMD>`) instead of SSH/socket.
    #[arg(long)]
    exec: Option<String>,

    /// Extra option passed to `ssh` (repeatable).
    #[arg(long = "ssh-opt", action = ArgAction::Append)]
    ssh_opts: Vec<String>,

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

    /// Disable zstd stream compression for transferable objects.
    #[arg(long)]
    no_compress: bool,
}

#[derive(Args)]
struct PushArgs {
    /// Target `REMOTE/REF`, bare `REF` (using config `remote`), or `REMOTE` when `--image` is given.
    #[arg(value_name = "TARGET", required_unless_present_any = ["exec", "image"])]
    target: Option<String>,

    /// Legacy explicit local image ref name (`cfs-sync push REMOTE --image REF`).
    #[arg(long)]
    image: Option<String>,

    /// Remote destination image ref name under `<remote-cas>/images/refs/`.
    #[arg(long)]
    dest_image: Option<String>,

    /// Override push remote (`ssh://`, `[user@]host`, `unix://`, `tcp://`).
    #[arg(long)]
    remote: Option<String>,

    /// Override remote CAS root passed over SSH (default: server's own CAS root).
    #[arg(long)]
    remote_cas: Option<PathBuf>,

    /// Override the remote command executed over SSH.
    #[arg(long)]
    remote_cmd: Option<String>,

    /// Run an explicit local transport command (`/bin/sh -c <CMD>`) instead of SSH/socket.
    #[arg(long)]
    exec: Option<String>,

    /// Extra option passed to `ssh` (repeatable).
    #[arg(long = "ssh-opt", action = ArgAction::Append)]
    ssh_opts: Vec<String>,

    /// Pass `--unsigned` to remote `cfs-sync serve` over SSH (skip kernel fs-verity and per-object fsync).
    #[arg(long, alias = "insecure", conflicts_with = "remote_cmd")]
    unsigned: bool,

    /// Disable zstd stream compression for transferable objects.
    #[arg(long)]
    no_compress: bool,
}

#[derive(Args)]
struct SignArgs {
    /// Composefs ref name in `<cas>/images/refs` (`.cfs` optional) or direct path to an EROFS image.
    #[arg(value_name = "REF_OR_PATH")]
    target: String,

    /// Directory containing `db.key`/`db.crt` (and optional `<key-id>/db.{key,crt}` rotation subdirs)
    /// and/or `image_key.pem`/`image_key.raw`/`builder.key`.
    #[arg(long = "keys", value_name = "DIR")]
    sign_keys: Option<PathBuf>,

    /// Explicit RSA private key (`db.key`, PEM or DER). Requires `--db-cert`.
    #[arg(long, value_name = "PATH")]
    db_key: Option<PathBuf>,

    /// Explicit X.509 certificate (`db.crt`, PEM or DER) matching `--db-key`.
    #[arg(long, value_name = "PATH")]
    db_cert: Option<PathBuf>,

    /// Explicit Ed25519 private key (32-byte raw, base64 seed, or PKCS#8 PEM).
    #[arg(long, value_name = "PATH")]
    ed25519_key: Option<PathBuf>,

    /// Remove existing `.sig` / `*.db.sig` sidecars before writing new signatures.
    #[arg(long)]
    replace_sigs: bool,
}

#[derive(Args)]
struct VerifyCmdArgs {
    /// Composefs ref name in `<cas>/images/refs` (`.cfs` optional) or direct path to an EROFS image.
    #[arg(value_name = "REF_OR_PATH")]
    target: String,

    #[command(flatten)]
    verify: VerifyArgs,
}

#[derive(Args)]
struct MountArgs {
    /// Composefs ref name under `<cas>/images/refs` (`.cfs` optional).
    #[arg(value_name = "NAME")]
    name: String,

    /// Destination mountpoint (defaults to `/mnt/<NAME>`; disallowed with `--restricted`).
    #[arg(value_name = "MOUNTPOINT")]
    mountpoint: Option<PathBuf>,

    /// Service-restricted mode: require signature verification + kernel fs-verity,
    /// force `/nix/var/cfs` + `<cas>/config`, force `/mnt/<NAME>`, and ignore `--cas`/`CFS_*`.
    #[arg(long)]
    restricted: bool,

    /// Skip signature verification and kernel fs-verity enforcement on mount.
    #[arg(long, alias = "insecure", conflicts_with = "restricted")]
    unsigned: bool,

    #[command(flatten)]
    verify: VerifyArgs,
}

#[derive(Args)]
struct UmountArgs {
    /// Composefs ref name (`/mnt/<NAME>`) or absolute mountpoint path.
    #[arg(value_name = "NAME_OR_MOUNTPOINT")]
    target: String,

    /// Service-restricted mode: accept only short ref `<NAME>` under `/mnt/<NAME>`.
    #[arg(long)]
    restricted: bool,

    /// Lazy detach unmount (`MNT_DETACH`).
    #[arg(long, short = 'l')]
    lazy: bool,
}

fn main() -> ExitCode {
    if let Err(e) = run() {
        eprintln!("cfs-sync: {e:#}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Mount(args) => run_mount(cli.cas, args),
        Commands::Umount(args) => run_umount(cli.cas, args),
        cmd => {
            let cas = resolve_cas_dir(cli.cas);
            match cmd {
                Commands::Serve(args) => run_serve(cas, args),
                Commands::Pull(args) => run_pull(cas, args),
                Commands::Push(args) => run_push(cas, args),
                Commands::Sign(args) => run_sign(cas, args),
                Commands::Verify(args) => run_verify(cas, args),
                Commands::Mount(_) | Commands::Umount(_) => unreachable!(),
            }
        }
    }
}

fn build_verify_config(
    cas: &Path,
    args: &VerifyArgs,
    cfg: &CfsConfig,
    cli_unsigned: bool,
    enforce_default_verify: bool,
) -> Result<VerifyConfig> {
    if cli_unsigned {
        return Ok(VerifyConfig::default());
    }
    let env_unsigned = env_bool(&["CFS_UNSIGNED"])?.unwrap_or(false);
    if !args.has_explicit_cli_verifier() && (env_unsigned || cfg.unsigned.unwrap_or(false)) {
        return Ok(VerifyConfig::default());
    }

    let initos_bin = args
        .initos_bin
        .clone()
        .or_else(|| args.verify_initos.then(|| PathBuf::from("initos")));

    let mut pub_keys = args.pub_keys.clone();
    if pub_keys.is_empty() {
        pub_keys.extend(env_list(&["CFS_PUB_KEY"], ','));
    }
    if pub_keys.is_empty() {
        pub_keys.extend(cfg.pub_keys.iter().cloned());
    }
    if pub_keys.is_empty() && initos_bin.is_none() {
        pub_keys.extend(env_list(&["INITOS_PUB_KEY"], ','));
    }

    let mut certs = args.certs.clone();
    if certs.is_empty() {
        certs.extend(cfg.certs.iter().cloned());
    }

    let efi_path = args
        .efi_path
        .clone()
        .or_else(|| env_path(&["CFS_EFI_PATH", "INITOS_EFI_PATH"]))
        .or_else(|| cfg.efi_path.clone());

    let verify_cmd = args.verify_cmd.clone();

    let mut verify_db = args.verify_db || cfg.verify_db.unwrap_or(false);

    let mut vcfg = VerifyConfig {
        pub_key_b64: None,
        pub_keys_b64: pub_keys,
        verify_db,
        efi_path: efi_path.clone(),
        certs,
        initos_bin,
        verify_cmd,
    };

    if enforce_default_verify && !vcfg.is_enabled() {
        if default_efi_db_exists(efi_path.as_deref()) {
            verify_db = true;
            vcfg.verify_db = true;
        } else {
            let cfg_path = CfsConfig::path_for_cas(cas);
            bail!(
                "no signing key configured for verification (UEFI db absent at {:?}; configure `pub_key`/`cert`/`verify_db` in {:?}, pass `--pub-key`/`--cert`/`--verify-db`, or pass `--unsigned` for dev/unverified pull)",
                efi_path.as_deref().unwrap_or_else(|| Path::new("/sys/firmware/efi/efivars")),
                cfg_path
            );
        }
    }
    let _ = verify_db;
    Ok(vcfg)
}

fn merged_ssh_opts(cli_opts: &[String], cfg: &CfsConfig) -> Vec<String> {
    if !cli_opts.is_empty() {
        return cli_opts.to_vec();
    }
    cfg.ssh_opts.clone()
}

fn run_serve(cas: PathBuf, args: ServeArgs) -> Result<()> {
    let cfg = CfsConfig::load_for_cas(&cas)?;
    let insecure = args.unsigned || cfg.unsigned.unwrap_or(false) || cfg.insecure.unwrap_or(false);
    let verify = build_verify_config(&cas, &args.verify, &cfg, false, false)?;
    let read_only = !args.allow_push;

    let opts = ServeOptions {
        cas,
        read_only,
        require_verity: args.require_verity,
        verify_existing: args.verify_existing,
        insecure,
        verify,
        idle_timeout: (args.idle_timeout > 0).then(|| Duration::from_secs(args.idle_timeout)),
        max_connections: args.max_connections,
    };

    if args.stdio {
        return serve_stdio(opts);
    }
    if let Some(path) = args.listen_unix {
        let listener = UnixListener::bind(&path)
            .with_context(|| format!("binding unix socket {:?}", path))?;
        let fd = prepare_listener_fd(OwnedFd::from(listener))?;
        return serve_listeners(vec![fd], opts);
    }
    if let Some(addr) = args.listen_tcp {
        let listener =
            TcpListener::bind(addr).with_context(|| format!("binding tcp address {addr}"))?;
        let fd = prepare_listener_fd(OwnedFd::from(listener))?;
        return serve_listeners(vec![fd], opts);
    }

    let listeners = take_activated_listeners()?;
    if !listeners.is_empty() {
        return serve_listeners(listeners, opts);
    }
    serve_stdio(opts)
}

fn normalize_pull_image(spec: &str, is_oci: bool) -> String {
    if is_oci {
        if let Some((name, tag)) = spec.rsplit_once(':') {
            if !tag.is_empty() && !tag.contains('/') {
                return format!("{}:{tag}", normalize_ref_name(name));
            }
        }
    }
    normalize_ref_name(spec)
}

fn split_target_spec(
    spec: &str,
    explicit_remote: Option<&str>,
    default_remote: Option<&str>,
    exec_cmd: Option<&str>,
    remote_cas: Option<PathBuf>,
    remote_cmd: Option<String>,
    ssh_opts: Vec<String>,
) -> Result<(RemoteTarget, String)> {
    if exec_cmd.is_some() || explicit_remote.is_some() {
        let target =
            RemoteTarget::parse(explicit_remote, exec_cmd, remote_cas, remote_cmd, ssh_opts)?;
        let is_oci = matches!(target, RemoteTarget::Oci { .. });
        return Ok((target, normalize_pull_image(spec, is_oci)));
    }

    if spec.starts_with("http://")
        || spec.starts_with("https://")
        || spec.starts_with("oci://")
        || spec.starts_with("oci+http://")
        || spec.starts_with("oci+https://")
        || spec.starts_with("docker://")
    {
        let (base, ref_part) = spec.rsplit_once('/').with_context(|| {
            format!("OCI target {spec:?} must include an image name (`<base>/<image>[:tag]`)")
        })?;
        ensure!(
            !ref_part.is_empty() && !base.ends_with(":/"),
            "OCI target {spec:?} must include an image name (`<base>/<image>[:tag]`)"
        );
        let target = RemoteTarget::parse(Some(base), None, remote_cas, remote_cmd, ssh_opts)?;
        return Ok((target, normalize_pull_image(ref_part, true)));
    }

    if let Some(after) = spec.strip_prefix("ssh://") {
        let (authority, ref_part) = after.split_once('/').with_context(|| {
            format!("ssh:// target without `--image` must be `ssh://[user@]host[:port]/<ref>`: {spec:?}")
        })?;
        let remote = format!("ssh://{authority}");
        let target = RemoteTarget::parse(Some(&remote), None, remote_cas, remote_cmd, ssh_opts)?;
        return Ok((target, normalize_pull_image(ref_part, false)));
    }

    if let Some(after) = spec.strip_prefix("tcp://") {
        let (authority, ref_part) = after.split_once('/').with_context(|| {
            format!("tcp:// target without `--image` must be `tcp://host:port/<ref>`: {spec:?}")
        })?;
        let remote = format!("tcp://{authority}");
        let target = RemoteTarget::parse(Some(&remote), None, remote_cas, remote_cmd, ssh_opts)?;
        return Ok((target, normalize_pull_image(ref_part, false)));
    }

    if let Some((head, tail)) = spec.split_once('/') {
        ensure!(!head.is_empty() && !tail.is_empty(), "invalid target {spec:?}");
        if (head.contains('.') || head.contains(':')) && !head.contains('@') && tail.contains('/') {
            let (base, ref_part) = spec.rsplit_once('/').expect("checked `/`");
            let target = RemoteTarget::parse(Some(base), None, remote_cas, remote_cmd, ssh_opts)?;
            return Ok((target, normalize_pull_image(ref_part, true)));
        }
        let target = RemoteTarget::parse(Some(head), None, remote_cas, remote_cmd, ssh_opts)?;
        return Ok((target, normalize_pull_image(tail, false)));
    }

    let remote = default_remote.with_context(|| {
        format!(
            "no pull remote specified for {spec:?}; pass `HOST/{spec}`, `--remote <REMOTE>`, or set `remote = ...` in config"
        )
    })?;
    let target = RemoteTarget::parse(Some(remote), None, remote_cas, remote_cmd, ssh_opts)?;
    let is_oci = matches!(target, RemoteTarget::Oci { .. });
    Ok((target, normalize_pull_image(spec, is_oci)))
}

fn run_pull(cas: PathBuf, args: PullArgs) -> Result<()> {
    let cfg = CfsConfig::load_for_cas(&cas)?;
    let ssh_opts = merged_ssh_opts(&args.ssh_opts, &cfg);
    let remote_cas = args.remote_cas;
    let explicit_remote = args.remote.as_deref();
    let default_remote = explicit_remote
        .map(str::to_owned)
        .or_else(|| env_string(&["CFS_REMOTE"]))
        .or_else(|| cfg.remote.clone());

    let parsed_targets: Vec<(RemoteTarget, String)> = if let Some(img) = &args.image {
        ensure!(
            args.targets.len() <= 1,
            "`--image` accepts at most one positional REMOTE target"
        );
        let remote = args
            .targets
            .first()
            .map(String::as_str)
            .or(default_remote.as_deref());
        let target = RemoteTarget::parse(
            remote,
            args.exec.as_deref(),
            remote_cas,
            args.remote_cmd.clone(),
            ssh_opts,
        )?;
        let is_oci = matches!(target, RemoteTarget::Oci { .. });
        vec![(target, normalize_pull_image(img, is_oci))]
    } else {
        ensure!(
            !args.targets.is_empty(),
            "at least one TARGET (`[HOST/]REF` or `REF`) or `--image <REF>` is required"
        );
        let mut list = Vec::with_capacity(args.targets.len());
        for spec in &args.targets {
            list.push(split_target_spec(
                spec,
                explicit_remote,
                default_remote.as_deref(),
                args.exec.as_deref(),
                remote_cas.clone(),
                args.remote_cmd.clone(),
                ssh_opts.clone(),
            )?);
        }
        list
    };

    let env_unsigned = env_bool(&["CFS_UNSIGNED"])?.unwrap_or(false);
    let unsigned_mode = args.unsigned
        || (!args.verify.has_explicit_cli_verifier()
            && (env_unsigned || cfg.unsigned.unwrap_or(false)));
    let insecure = !args.require_verity && (unsigned_mode || cfg.insecure.unwrap_or(false));
    let verify = build_verify_config(&cas, &args.verify, &cfg, args.unsigned, true)?;

    let (primary_target, primary_image) = &parsed_targets[0];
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
        compress: !args.no_compress,
    };

    let cas_for_cfg = opts.cas.clone();
    let report = if parsed_targets.len() > 1 {
        pull_multi(primary_target, &parsed_targets[1..], &opts)?
    } else {
        pull(primary_target, &opts)?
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

fn run_push(cas: PathBuf, args: PushArgs) -> Result<()> {
    let cfg = CfsConfig::load_for_cas(&cas)?;
    let ssh_opts = merged_ssh_opts(&args.ssh_opts, &cfg);
    let remote_cas = args.remote_cas;
    let explicit_remote = args.remote.as_deref();
    let default_remote = explicit_remote
        .map(str::to_owned)
        .or_else(|| env_string(&["CFS_REMOTE"]))
        .or_else(|| cfg.remote.clone());

    let (target, raw_image) = if let Some(img) = &args.image {
        let remote = args.target.as_deref().or(default_remote.as_deref());
        let t = RemoteTarget::parse(
            remote,
            args.exec.as_deref(),
            remote_cas,
            args.remote_cmd,
            ssh_opts,
        )?;
        (t, img.clone())
    } else {
        let spec = args
            .target
            .as_deref()
            .context("a target (`REMOTE/REF` or `REF`) or `--image <REF>` is required")?;
        split_target_spec(
            spec,
            explicit_remote,
            default_remote.as_deref(),
            args.exec.as_deref(),
            remote_cas,
            args.remote_cmd,
            ssh_opts,
        )?
    };

    let store = CasStore::open_existing(&cas)?;
    let resolved_image = store
        .resolve_ref_name(&raw_image)?
        .unwrap_or_else(|| normalize_ref_name(&raw_image));
    let dest_image = args.dest_image.map(|d| normalize_ref_name(&d));
    let insecure = args.unsigned
        || env_bool(&["CFS_UNSIGNED"])?.unwrap_or(false)
        || cfg.unsigned.unwrap_or(false)
        || cfg.insecure.unwrap_or(false);

    let report = push(
        &target,
        &PushOptions {
            cas,
            image: resolved_image,
            dest_image,
            insecure,
            compress: !args.no_compress,
        },
    )?;
    println!(
        "push: ref={:?} digest={} required={} transferred={} wire_bytes={} sidecars={}",
        report.ref_name,
        report.erofs_digest,
        report.objects_required,
        report.objects_transferred,
        report.bytes_transferred,
        report.sidecars_transferred
    );
    Ok(())
}

fn run_sign(cas: PathBuf, args: SignArgs) -> Result<()> {
    let cfg = CfsConfig::load_for_cas(&cas)?;
    let db_key = args.db_key.or_else(|| cfg.db_key.clone());
    let db_cert = args.db_cert.or_else(|| cfg.db_cert.clone());

    let mut sign_keys_dir = args
        .sign_keys
        .or_else(|| env_path(&["CFS_SIGN_KEYS", "SECRETS"]))
        .or_else(|| cfg.sign_keys.clone());
    let explicit_ed25519 = args.ed25519_key;

    if sign_keys_dir.is_none() && db_key.is_none() && explicit_ed25519.is_none() {
        let default_dir = Path::new("/var/run/secrets/uefi-keys");
        if default_dir.is_dir() {
            sign_keys_dir = Some(default_dir.to_path_buf());
        }
    }

    let ed25519_key = explicit_ed25519
        .or_else(|| cfg.builder_key.clone().filter(|_| db_key.is_none() && sign_keys_dir.is_none()));

    let report = sign_ref_in_cas(
        &cas,
        &args.target,
        &SignOptions {
            sign_keys_dir,
            db_key,
            db_cert,
            ed25519_key,
            replace_sigs: args.replace_sigs,
        },
    )?;
    let sidecar_names: Vec<String> = report
        .written_sidecars
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    println!(
        "sign: image={:?} digest={} sidecars=[{}]",
        report.image_path,
        report.erofs_digest,
        sidecar_names.join(", ")
    );
    Ok(())
}

fn run_verify(cas: PathBuf, args: VerifyCmdArgs) -> Result<()> {
    let cfg = CfsConfig::load_for_cas(&cas)?;
    let vcfg = build_verify_config(&cas, &args.verify, &cfg, false, true)?;
    let direct = Path::new(&args.target);
    let (label, bundle) = if direct.components().count() > 1 && direct.is_file() {
        (args.target.clone(), read_file_bundle(direct)?)
    } else if let Ok(store) = CasStore::open_existing(&cas) {
        if let Some(b) = store.read_ref_bundle(&args.target)? {
            let resolved = store
                .resolve_ref_name(&args.target)?
                .unwrap_or_else(|| normalize_ref_name(&args.target));
            (resolved, b)
        } else if direct.is_file() {
            (args.target.clone(), read_file_bundle(direct)?)
        } else {
            bail!(
                "composefs ref {:?} not found under {:?}/images/refs",
                args.target,
                cas
            );
        }
    } else if direct.is_file() {
        (args.target.clone(), read_file_bundle(direct)?)
    } else {
        bail!("composefs ref or image {:?} not found", args.target);
    };

    verify_bundle(&vcfg, &label, &bundle, cas.is_dir().then_some(cas.as_path()))?;
    println!(
        "verify: ok ref={:?} digest={} sidecars={}",
        label,
        hex::encode(bundle.digest),
        bundle.sidecars.len()
    );
    Ok(())
}

fn run_mount(cli_cas: Option<PathBuf>, args: MountArgs) -> Result<()> {
    let report = if args.restricted {
        ensure!(cli_cas.is_none(), "--cas is disallowed with --restricted");
        ensure!(!args.unsigned, "--unsigned is disallowed with --restricted");
        ensure!(
            !args.verify.has_explicit_cli_verifier(),
            "verifier overrides are disallowed with --restricted"
        );
        ensure!(
            args.mountpoint.is_none(),
            "custom mountpoint is disallowed with --restricted"
        );
        let _ = validate_mount_name(&args.name)?;

        let cas = PathBuf::from(DEFAULT_CAS_DIR);
        let cfg = CfsConfig::load_from_path(&cas.join("config"))?;
        let mut verify = VerifyConfig {
            pub_key_b64: None,
            pub_keys_b64: cfg.pub_keys,
            verify_db: cfg.verify_db.unwrap_or(false),
            efi_path: cfg.efi_path,
            certs: cfg.certs,
            initos_bin: None,
            verify_cmd: None,
        };
        if !verify.is_enabled() {
            if default_efi_db_exists(verify.efi_path.as_deref()) {
                verify.verify_db = true;
            } else {
                bail!(
                    "no signing key configured for restricted mount (UEFI db absent at {:?}; configure `pub_key`/`cert`/`verify_db` in {:?})",
                    verify
                        .efi_path
                        .as_deref()
                        .unwrap_or_else(|| Path::new("/sys/firmware/efi/efivars")),
                    cas.join("config")
                );
            }
        }
        mount_image(&MountOptions {
            cas,
            name: args.name,
            mountpoint: None,
            restricted: true,
            require_verity: true,
            verify,
        })?
    } else {
        let cas = resolve_cas_dir(cli_cas);
        let cfg = CfsConfig::load_for_cas(&cas)?;
        let env_unsigned = env_bool(&["CFS_UNSIGNED"])?.unwrap_or(false);
        let unsigned_mode = args.unsigned
            || (!args.verify.has_explicit_cli_verifier()
                && (env_unsigned || cfg.unsigned.unwrap_or(false)));
        let verify = build_verify_config(&cas, &args.verify, &cfg, args.unsigned, true)?;
        let require_verity = !(unsigned_mode || cfg.insecure.unwrap_or(false));
        mount_image(&MountOptions {
            cas,
            name: args.name,
            mountpoint: args.mountpoint,
            restricted: false,
            require_verity,
            verify,
        })?
    };

    println!(
        "mount: ref={:?} digest={} basedir={:?} mountpoint={:?}",
        report.ref_name, report.erofs_digest, report.basedir, report.mountpoint
    );
    Ok(())
}

fn run_umount(cli_cas: Option<PathBuf>, args: UmountArgs) -> Result<()> {
    if args.restricted {
        ensure!(cli_cas.is_none(), "--cas is disallowed with --restricted");
    }
    let mp = umount_image(&args.target, args.restricted, args.lazy)?;
    println!("umount: mountpoint={:?}", mp);
    Ok(())
}

fn read_file_bundle(image_path: &Path) -> Result<RefBundle> {
    let erofs = fs::read(image_path).with_context(|| format!("reading {:?}", image_path))?;
    let digest = compute_verity(&erofs);
    let parent = image_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let leaf = image_path
        .file_name()
        .and_then(|n| n.to_str())
        .context("image filename is not UTF-8")?;
    let mut sidecars = Vec::new();
    for entry in fs::read_dir(parent)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(suffix) = name_str.strip_prefix(leaf) else {
            continue;
        };
        if !is_valid_sidecar_suffix(suffix) {
            continue;
        }
        let path = entry.path();
        if path.is_file() {
            let data = fs::read(&path)?;
            ensure!(
                data.len() <= MAX_SIDECAR_SIZE,
                "sidecar {:?} exceeds MAX_SIDECAR_SIZE",
                path
            );
            sidecars.push(Sidecar {
                suffix: suffix.to_owned(),
                data,
            });
        }
    }
    sidecars.sort_by(|a, b| a.suffix.cmp(&b.suffix));
    Ok(RefBundle {
        digest,
        erofs,
        sidecars,
    })
}

// Keep `parse_bool` imported even if helper usage changes.
const _: fn(&str) -> Result<bool> = parse_bool;
