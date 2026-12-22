//! Standalone serverless CLI for sync, signing, and verification of composefs
//! EROFS images and CAS objects.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{bail, ensure, Context, Result};
use clap::{ArgAction, Args, Parser, Subcommand};

use cfs_cas::config::{
    default_keygen_dir, default_sign_keys_dir, ensure_default_config, env_bool, env_path,
    env_string, normalize_ref_name, resolve_cas_dir, CfsConfig, InitConfigOverrides,
    DEFAULT_CAS_DIR,
};
use cfs_cas::mount::{mount_image, mount_image_with_opt, umount_image, validate_mount_name, MountOptions};
use cfs_cas::sign::{generate_ed25519_keypair, sign_ref_in_cas, SignOptions};
use cfs_cas::slots::{
    format_slot_status_json, list_slot_apps, mount_all_slots, parse_app_ref, promote_active,
    publish_versioned_signed_ref, resolve_next_pull_dest, rollback_to_stable, slot_status,
    stage_next_slot, switch_to_next, MountAllOptions, SlotActionOptions, SlotActionReport,
    SlotPromoteOptions, SlotPromoteReport, SlotStatus,
};
use cfs_cas::store::{is_valid_sidecar_suffix, CasStore, RefBundle, Sidecar, MAX_SIDECAR_SIZE};
use cfs_cas::verify::{
    resolve_restricted_verify_config, resolve_verify_config, verify_bundle, VerifyConfig,
    VerifyInput,
};
use composefs_sync::{
    list_refs, pull, pull_multi, push, serve_stdio, PullOptions, PushOptions, RemoteTarget,
    ServeOptions,
};
use fs_verity::compute_verity_sha256 as compute_verity;

#[derive(Parser)]
#[command(
    name = "cfs-sync",
    version,
    about = "Serverless, pure-Rust sync, signing, and verification for composefs CAS"
)]
struct Cli {
    /// Composefs repository root (default: $CFS_CAS or /nix/var/cfs).
    #[arg(long, global = true)]
    cas: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Serve composefs CAS refs and objects over stdin/stdout (SSH or xinetd/`mesh-init` `Accept = true`).
    Serve(ServeArgs),
    /// List available refs and versions on a remote `cfs-sync serve` peer.
    Ls(LsArgs),
    /// Pull composefs image ref(s), sidecars, and missing CAS objects from a remote peer.
    Pull(PullArgs),
    /// Push a composefs image ref, sidecars, and missing CAS objects to a remote peer.
    Push(PushArgs),
    /// Generate an Ed25519 signing keypair (`image_key.raw` + `image_key.pub`) for `cfs-sync sign`.
    Keygen(KeygenArgs),
    /// Sign a composefs EROFS image in CAS (or by file path) using UEFI db RSA and/or Ed25519 keys.
    Sign(SignArgs),
    /// Verify a composefs EROFS image in CAS (or by file path) against trusted keys / UEFI db.
    Verify(VerifyCmdArgs),
    /// Verify and mount a composefs image read-only (`/mnt/<NAME>` or `/mnt/cfs/<NAME>` or `MOUNTPOINT`).
    Mount(MountArgs),
    /// Unmount a composefs mountpoint (`/mnt/<NAME>`, `/mnt/cfs/<NAME>`, or `MOUNTPOINT`).
    #[command(visible_alias = "unmount")]
    Umount(UmountArgs),
    /// Manage A/B (`stable`/`next`) versioned image slots.
    Slot(SlotArgs),
    /// Restricted service entrypoint for `mesh-init` (`cfs-mount`): mount, umount, switch, rollback, promote, mount-all.
    #[command(hide = true)]
    Ctl(CtlArgs),
}

#[derive(Args, Default)]
struct VerifyArgs {
    /// Base64-encoded 32-byte Ed25519 public key or key file path (repeatable; verifies `.sig`).
    #[arg(long = "pub-key", value_name = "KEY_OR_PATH", action = ArgAction::Append)]
    pub_keys: Vec<String>,

    /// Verify `.<key-id>.db.sig` against X.509 RSA certificates in UEFI `db`.
    #[arg(long)]
    verify_db: bool,

    /// EFI variables directory used with `--verify-db`.
    #[arg(long, value_name = "DIR")]
    efi_path: Option<PathBuf>,

    /// X.509 certificate file (DER or PEM) to verify `.<key-id>.db.sig` or `.db.sig` (repeatable).
    #[arg(long = "cert", value_name = "PATH", action = ArgAction::Append)]
    certs: Vec<PathBuf>,
}

impl VerifyArgs {
    fn has_explicit_cli_verifier(&self) -> bool {
        !self.pub_keys.is_empty() || self.verify_db || !self.certs.is_empty()
    }
}

#[derive(Args)]
struct LsArgs {
    /// Remote peer (`ssh://`, `[user@]host`, `unix://`, `tcp://`, or prefix when `--remote` / default `remote` is used).
    #[arg(value_name = "REMOTE")]
    remote_or_prefix: Option<String>,

    /// Optional ref prefix filter (e.g. `remote-unlock` or `costinm/ssh-mesh`).
    #[arg(long)]
    prefix: Option<String>,

    /// Override remote peer (`ssh://`, `[user@]host`, `unix://`, `tcp://`).
    #[arg(long)]
    remote: Option<String>,

    /// Override remote CAS root passed over SSH (default: server's own CAS root).
    #[arg(long)]
    remote_cas: Option<PathBuf>,

    /// Override the remote command executed over SSH.
    #[arg(long)]
    remote_cmd: Option<String>,

    /// Override the transport command (`ssh` for `ssh://`, `mesh` for `mux://`), e.g. `ssh -i ~/.ssh/key` or `mesh -S /run/mux.sock` (default: $CFS_SYNC_SSH).
    #[arg(long = "ssh", alias = "rsh", value_name = "CMD")]
    ssh_cmd: Option<String>,

    /// Extra option passed to `ssh` (repeatable).
    #[arg(long = "ssh-opt", action = ArgAction::Append)]
    ssh_opts: Vec<String>,

    /// Output JSON instead of a formatted table.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct ServeArgs {
    /// Allow push mutations (`REQ_STAGE_REF` / `REQ_PUT_OBJECTS`). Serves read-only by default.
    #[arg(long)]
    allow_push: bool,

    /// Require kernel fs-verity to be supported and enabled on every CAS object.
    #[arg(long)]
    require_verity: bool,

    /// Re-hash existing CAS objects in userspace when kernel fs-verity is unsupported.
    #[arg(long)]
    verify_existing: bool,

    /// Skip enabling/checking kernel fs-verity and per-object fsync on CAS objects (mount without `verity`).
    #[arg(long, conflicts_with = "require_verity")]
    unsigned: bool,

    #[command(flatten)]
    verify: VerifyArgs,

    /// Speak CFSSYNC1 directly on stdin/stdout (default; accepted for SSH compatibility).
    #[arg(long)]
    stdio: bool,
}

#[derive(Args)]
struct PullArgs {
    /// Target `[HOST/]REF` (repeatable to cross-check matching digests across builders),
    /// or `REF` when `--remote` / config `remote` is used.
    #[arg(value_name = "TARGET", required = true)]
    targets: Vec<String>,

    /// Local destination image ref name under `<cas>/images/refs/` (defaults to normalized source ref).
    #[arg(long)]
    dest_image: Option<String>,

    /// Materialize a native-redirect image's files directly under DIR (virtual `objects/xx/`),
    /// recording them in `<cas>/sources.redb`.
    #[arg(long = "native", value_name = "DIR")]
    native_dir: Option<PathBuf>,

    /// Override pull remote (`ssh://`, `[user@]host`, `unix://`, `tcp://`).
    #[arg(long)]
    remote: Option<String>,

    /// Override remote CAS root passed over SSH (default: server's own CAS root).
    #[arg(long)]
    remote_cas: Option<PathBuf>,

    /// Override the remote command executed over SSH.
    #[arg(long)]
    remote_cmd: Option<String>,

    /// Override the transport command (`ssh` for `ssh://`, `mesh` for `mux://`), e.g. `ssh -i ~/.ssh/key` or `mesh -S /run/mux.sock` (default: $CFS_SYNC_SSH).
    #[arg(long = "ssh", alias = "rsh", value_name = "CMD")]
    ssh_cmd: Option<String>,

    /// Extra option passed to `ssh` (repeatable).
    #[arg(long = "ssh-opt", action = ArgAction::Append)]
    ssh_opts: Vec<String>,

    /// Skip signature verification, kernel fs-verity, and per-object fsync (dev/trusted-transport pull).
    #[arg(long, conflicts_with = "require_verity")]
    unsigned: bool,

    /// Require kernel fs-verity to be supported and enabled on every CAS object.
    #[arg(long)]
    require_verity: bool,

    /// Re-hash existing CAS objects in userspace when kernel fs-verity is unsupported.
    #[arg(long)]
    verify_existing: bool,

    #[command(flatten)]
    verify: VerifyArgs,

    /// Stage the pulled ref into `<name>-next.cfs` (auto-assigns `<name>-<N>.cfs` locally if unversioned).
    #[arg(long)]
    next: bool,
}

#[derive(Args)]
struct PushArgs {
    /// Target `REMOTE/REF`, or bare `REF` (using `--remote` or config `remote`).
    #[arg(value_name = "TARGET")]
    target: String,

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

    /// Override the transport command (`ssh` for `ssh://`, `mesh` for `mux://`), e.g. `ssh -i ~/.ssh/key` or `mesh -S /run/mux.sock` (default: $CFS_SYNC_SSH).
    #[arg(long = "ssh", alias = "rsh", value_name = "CMD")]
    ssh_cmd: Option<String>,

    /// Extra option passed to `ssh` (repeatable).
    #[arg(long = "ssh-opt", action = ArgAction::Append)]
    ssh_opts: Vec<String>,

    /// Pass `--unsigned` to remote `cfs-sync serve` over SSH (skip kernel fs-verity and per-object fsync).
    #[arg(long, conflicts_with = "remote_cmd")]
    unsigned: bool,
}

#[derive(Args)]
struct KeygenArgs {
    /// Output directory for `image_key.raw` (0600) and `image_key.pub` (0644)
    /// (default: $XDG_CONFIG_HOME/cfs/keys or $HOME/.config/cfs/keys).
    #[arg(value_name = "DIR")]
    dir: Option<PathBuf>,

    /// Overwrite existing `image_key.raw` / `image_key.pub` if present.
    #[arg(long)]
    force: bool,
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

    /// Publish as auto-incremented `<name>-<N>.cfs`, sign it, and point `<name>.cfs` at it.
    #[arg(long)]
    versioned: bool,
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
    #[arg(long, conflicts_with = "restricted")]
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

#[derive(Args)]
struct SlotArgs {
    #[command(subcommand)]
    command: SlotSubcommand,
}

#[derive(Subcommand)]
enum SlotSubcommand {
    /// Show active, stable, and next slot targets for one app or all slotted apps.
    Status(SlotStatusArgs),
    /// Verify `-next` and atomically switch active `<name>.cfs` to `-next`.
    Switch(SlotSwitchArgs),
    /// Verify `-stable` and atomically roll active `<name>.cfs` back to `-stable`.
    Rollback(SlotSwitchArgs),
    /// Promote active `<name>.cfs` into `-stable` and prune superseded versions unless `--keep-old`.
    Promote(SlotPromoteArgs),
    /// Verify and idempotently mount all slotted active/stable/next releases.
    MountAll(SlotMountAllArgs),
}

#[derive(Args)]
struct SlotStatusArgs {
    /// Base app ref (e.g. `app` or `costinm/ssh-mesh/ssh-mesh`); lists all slotted apps when omitted.
    #[arg(value_name = "APP")]
    app: Option<String>,

    /// Output JSON instead of human-readable summary.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct SlotSwitchArgs {
    /// Base app ref (e.g. `app` or `costinm/ssh-mesh/ssh-mesh`).
    #[arg(value_name = "APP")]
    app: String,

    /// Verify and idempotently mount target/stable versions and update runtime mount symlinks.
    #[arg(long)]
    mount: bool,

    /// Also create/update `/mnt/<name>` convenience symlink for nested refs when mounting.
    #[arg(long)]
    link_mnt: bool,

    /// Create/update `/opt/<name>` symlinks when top-level `opt/` is present in a non-rootfs image.
    #[arg(long)]
    link_opt: bool,

    /// Service-restricted mode (requires signature verification + fs-verity, forces `/nix/var/cfs`).
    #[arg(long)]
    restricted: bool,

    /// Skip signature verification and kernel fs-verity checks.
    #[arg(long, conflicts_with = "restricted")]
    unsigned: bool,

    #[command(flatten)]
    verify: VerifyArgs,
}

#[derive(Args)]
struct SlotPromoteArgs {
    /// Base app ref (e.g. `app` or `costinm/ssh-mesh/ssh-mesh`).
    #[arg(value_name = "APP")]
    app: String,

    /// Update mount slot symlinks and lazily unmount superseded version mountpoints.
    #[arg(long)]
    mount: bool,

    /// Also update `/mnt/<name>` convenience symlink for nested refs when mounting.
    #[arg(long)]
    link_mnt: bool,

    /// Update `/opt/<name>` symlinks when top-level `opt/` is present in a non-rootfs image.
    #[arg(long)]
    link_opt: bool,

    /// Retain superseded `<name>-<old>.cfs` refs and sidecars instead of unlinking them.
    #[arg(long)]
    keep_old: bool,

    /// Service-restricted mode (requires signature verification + fs-verity, forces `/nix/var/cfs`).
    #[arg(long)]
    restricted: bool,

    /// Skip signature verification and kernel fs-verity checks.
    #[arg(long, conflicts_with = "restricted")]
    unsigned: bool,

    #[command(flatten)]
    verify: VerifyArgs,
}

#[derive(Args)]
struct SlotMountAllArgs {
    /// Also create/update `/mnt/<name>` convenience symlinks for nested refs.
    #[arg(long)]
    link_mnt: bool,

    /// Create/update `/opt/<name>` symlinks for non-rootfs images declaring top-level `opt/`.
    #[arg(long)]
    link_opt: bool,

    /// Service-restricted mode (requires signature verification + fs-verity, forces `/nix/var/cfs`).
    #[arg(long)]
    restricted: bool,

    /// Skip signature verification and kernel fs-verity checks.
    #[arg(long, conflicts_with = "restricted")]
    unsigned: bool,

    #[command(flatten)]
    verify: VerifyArgs,
}

#[derive(Args)]
struct CtlArgs {
    /// Enforce restricted service policy (always active for `ctl`; accepted for explicit unit clarity).
    #[arg(long)]
    restricted: bool,

    /// Operation and optional target ref (`mount <NAME>`, `<NAME>`, `umount <NAME>`, `switch <APP>`, `rollback <APP>`, `promote <APP>`, `mount-all`).
    #[arg(
        value_name = "ARGS",
        num_args = 1..=2,
        trailing_var_arg = true,
        allow_hyphen_values = true
    )]
    args: Vec<String>,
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
        Commands::Keygen(args) => run_keygen(args),
        Commands::Mount(args) => run_mount(cli.cas, args),
        Commands::Umount(args) => run_umount(cli.cas, args),
        Commands::Slot(args) => run_slot(cli.cas, args),
        Commands::Ctl(args) => run_ctl(cli.cas, args),
        cmd => {
            let cas = resolve_cas_dir(cli.cas);
            match cmd {
                Commands::Serve(args) => run_serve(cas, args),
                Commands::Ls(args) => run_ls(cas, args),
                Commands::Pull(args) => run_pull(cas, args),
                Commands::Push(args) => run_push(cas, args),
                Commands::Sign(args) => run_sign(cas, args),
                Commands::Verify(args) => run_verify(cas, args),
                Commands::Keygen(_)
                | Commands::Mount(_)
                | Commands::Umount(_)
                | Commands::Slot(_)
                | Commands::Ctl(_) => {
                    unreachable!()
                }
            }
        }
    }
}

fn run_keygen(args: KeygenArgs) -> Result<()> {
    let dir = match args.dir {
        Some(d) => d,
        None => default_keygen_dir()?,
    };
    let priv_path = dir.join("image_key.raw");
    let pub_path = dir.join("image_key.pub");
    if !args.force && (priv_path.exists() || pub_path.exists()) {
        bail!(
            "signing key already exists in {:?} (pass --force to overwrite)",
            dir
        );
    }
    let pub_b64 = generate_ed25519_keypair(&priv_path, &pub_path)?;
    println!("private: {}", priv_path.display());
    println!("public:  {}", pub_path.display());
    println!("sign_keys = {}", dir.display());
    println!("pub_key = {pub_b64}");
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

fn run_ls(cas: PathBuf, args: LsArgs) -> Result<()> {
    let cfg = CfsConfig::load_for_cas(&cas)?;
    let ssh_cmd = merged_ssh_cmd(args.ssh_cmd.as_deref(), &cfg);
    let ssh_opts = merged_ssh_opts(&args.ssh_opts, &cfg);
    let config_or_env_remote = env_string(&["CFS_REMOTE"]).or(cfg.remote);

    let (remote_spec, prefix) = match (args.remote, args.remote_or_prefix) {
        (Some(r), Some(pos)) => (r, Some(args.prefix.unwrap_or(pos))),
        (Some(r), None) => (r, args.prefix),
        (None, Some(pos)) => (pos, args.prefix),
        (None, None) => {
            let fallback = config_or_env_remote
                .context("remote target is required (`cfs-sync ls <REMOTE>`, `--remote`, or config `remote`)")?;
            (fallback, args.prefix)
        }
    };

    let target = RemoteTarget::parse(
        Some(&remote_spec),
        args.remote_cas,
        args.remote_cmd,
        ssh_opts,
    )?
    .with_ssh_cmd(ssh_cmd);
    let entries = list_refs(&target, prefix.as_deref())?;

    if args.json {
        println!("[");
        for (i, e) in entries.iter().enumerate() {
            let comma = if i + 1 == entries.len() { "" } else { "," };
            let leaf_json = match &e.leaf_ref {
                Some(l) => json_escape(l),
                None => "null".to_owned(),
            };
            let sc_json: Vec<String> = e.sidecars.iter().map(|s| json_escape(s)).collect();
            println!(
                "  {{\"ref\":{},\"leaf\":{},\"digest\":{},\"size\":{},\"sidecars\":[{}]}}{}",
                json_escape(&e.ref_name),
                leaf_json,
                json_escape(&hex::encode(e.erofs_digest)),
                e.erofs_size,
                sc_json.join(","),
                comma
            );
        }
        println!("]");
        return Ok(());
    }

    if entries.is_empty() {
        println!("no refs found on remote");
        return Ok(());
    }
    for e in entries {
        let sigs = if e.sidecars.is_empty() {
            "-".to_owned()
        } else {
            e.sidecars.join(",")
        };
        let target_note = e
            .leaf_ref
            .as_deref()
            .map(|l| format!(" -> {l}"))
            .unwrap_or_default();
        println!(
            "{}  {:>10}  {}  sigs=[{}]{}",
            e.ref_name,
            e.erofs_size,
            hex::encode(e.erofs_digest),
            sigs,
            target_note
        );
    }
    Ok(())
}

fn build_verify_config(
    cas: &Path,
    args: &VerifyArgs,
    cfg: &CfsConfig,
    cli_unsigned: bool,
    enforce_default_verify: bool,
) -> Result<VerifyConfig> {
    let input = VerifyInput {
        pub_keys: args.pub_keys.clone(),
        verify_db: args.verify_db,
        efi_path: args.efi_path.clone(),
        certs: args.certs.clone(),
    };
    resolve_verify_config(cas, &input, cfg, cli_unsigned, enforce_default_verify)
}

fn merged_ssh_opts(cli_opts: &[String], cfg: &CfsConfig) -> Vec<String> {
    if !cli_opts.is_empty() {
        return cli_opts.to_vec();
    }
    cfg.ssh_opts.clone()
}

fn merged_ssh_cmd(cli_cmd: Option<&str>, cfg: &CfsConfig) -> Option<String> {
    cli_cmd
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| env_string(&["CFS_SYNC_SSH"]))
        .or_else(|| cfg.ssh_cmd.clone())
}

fn run_serve(cas: PathBuf, args: ServeArgs) -> Result<()> {
    let cfg = CfsConfig::load_for_cas(&cas)?;
    let unsigned = args.unsigned || cfg.unsigned.unwrap_or(false);
    let verify = build_verify_config(&cas, &args.verify, &cfg, false, false)?;
    let read_only = !args.allow_push;
    let _ = args.stdio;

    let opts = ServeOptions {
        cas,
        read_only,
        require_verity: args.require_verity,
        verify_existing: args.verify_existing,
        unsigned,
        verify,
    };

    serve_stdio(opts)
}

fn split_target_spec(
    spec: &str,
    explicit_remote: Option<&str>,
    default_remote: Option<&str>,
    remote_cas: Option<PathBuf>,
    remote_cmd: Option<String>,
    ssh_opts: Vec<String>,
) -> Result<(RemoteTarget, String)> {
    if let Some(remote) = explicit_remote {
        let target = RemoteTarget::parse(Some(remote), remote_cas, remote_cmd, ssh_opts)?;
        return Ok((target, normalize_ref_name(spec)));
    }

    if let Some(after) = spec.strip_prefix("ssh://") {
        let (authority, ref_part) = after.split_once('/').with_context(|| {
            format!("ssh:// target must be `ssh://[user@]host[:port]/<ref>`: {spec:?}")
        })?;
        let remote = format!("ssh://{authority}");
        let target = RemoteTarget::parse(Some(&remote), remote_cas, remote_cmd, ssh_opts)?;
        return Ok((target, normalize_ref_name(ref_part)));
    }

    if let Some(after) = spec.strip_prefix("tcp://") {
        let (authority, ref_part) = after.split_once('/').with_context(|| {
            format!("tcp:// target must be `tcp://host:port/<ref>`: {spec:?}")
        })?;
        let remote = format!("tcp://{authority}");
        let target = RemoteTarget::parse(Some(&remote), remote_cas, remote_cmd, ssh_opts)?;
        return Ok((target, normalize_ref_name(ref_part)));
    }

    if !spec.contains("://") {
        if let Some((host, ref_part)) = spec.split_once(':') {
            let looks_like_host_port = ref_part
                .split_once('/')
                .is_some_and(|(port, _)| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()));
            if !host.is_empty()
                && !host.contains('/')
                && !ref_part.is_empty()
                && !ref_part.starts_with('/')
                && !looks_like_host_port
            {
                let target = RemoteTarget::parse(Some(host), remote_cas, remote_cmd, ssh_opts)?;
                return Ok((target, normalize_ref_name(ref_part)));
            }
        }
    }

    if let Some((head, tail)) = spec.split_once('/') {
        ensure!(!head.is_empty() && !tail.is_empty(), "invalid target {spec:?}");
        if tail.contains('/') && !head.contains('.') && !head.contains('@') {
            if let Some(remote) = default_remote {
                let target = RemoteTarget::parse(Some(remote), remote_cas, remote_cmd, ssh_opts)?;
                return Ok((target, normalize_ref_name(spec)));
            }
        }
        let target = RemoteTarget::parse(Some(head), remote_cas, remote_cmd, ssh_opts)?;
        return Ok((target, normalize_ref_name(tail)));
    }

    let remote = default_remote.with_context(|| {
        format!(
            "no pull remote specified for {spec:?}; pass `HOST/{spec}`, `--remote <REMOTE>`, or set `remote = ...` in config"
        )
    })?;
    let target = RemoteTarget::parse(Some(remote), remote_cas, remote_cmd, ssh_opts)?;
    Ok((target, normalize_ref_name(spec)))
}

fn run_pull(cas: PathBuf, args: PullArgs) -> Result<()> {
    let cfg = CfsConfig::load_for_cas(&cas)?;
    let ssh_cmd = merged_ssh_cmd(args.ssh_cmd.as_deref(), &cfg);
    let ssh_opts = merged_ssh_opts(&args.ssh_opts, &cfg);
    let remote_cas = args.remote_cas;
    let explicit_remote = args.remote.as_deref();
    let default_remote = explicit_remote
        .map(str::to_owned)
        .or_else(|| env_string(&["CFS_REMOTE"]))
        .or_else(|| cfg.remote.clone());

    let mut parsed_targets = Vec::with_capacity(args.targets.len());
    for spec in &args.targets {
        let (target, image) = split_target_spec(
            spec,
            explicit_remote,
            default_remote.as_deref(),
            remote_cas.clone(),
            args.remote_cmd.clone(),
            ssh_opts.clone(),
        )?;
        parsed_targets.push((target.with_ssh_cmd(ssh_cmd.clone()), image));
    }

    let env_unsigned = env_bool(&["CFS_UNSIGNED"])?.unwrap_or(false);
    let unsigned_mode = args.unsigned
        || (!args.verify.has_explicit_cli_verifier()
            && (env_unsigned || cfg.unsigned.unwrap_or(false)));
    let unsigned = !args.require_verity && unsigned_mode;
    let verify = build_verify_config(&cas, &args.verify, &cfg, args.unsigned, true)?;

    let (primary_target, primary_image) = &parsed_targets[0];
    let mut dest_image = args.dest_image.map(|d| normalize_ref_name(&d));
    if args.next {
        dest_image = resolve_next_pull_dest(&cas, dest_image, primary_image)?;
    }
    let opts = PullOptions {
        cas,
        image: primary_image.clone(),
        dest_image,
        native_dir: args.native_dir,
        require_verity: args.require_verity,
        verify_existing: args.verify_existing,
        unsigned,
        verify,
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
    if args.next {
        let status = stage_next_slot(&cas_for_cfg, &report.ref_name)?;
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

fn run_push(cas: PathBuf, args: PushArgs) -> Result<()> {
    let cfg = CfsConfig::load_for_cas(&cas)?;
    let ssh_cmd = merged_ssh_cmd(args.ssh_cmd.as_deref(), &cfg);
    let ssh_opts = merged_ssh_opts(&args.ssh_opts, &cfg);
    let remote_cas = args.remote_cas;
    let explicit_remote = args.remote.as_deref();
    let default_remote = explicit_remote
        .map(str::to_owned)
        .or_else(|| env_string(&["CFS_REMOTE"]))
        .or_else(|| cfg.remote.clone());

    let (target, raw_image) = split_target_spec(
        &args.target,
        explicit_remote,
        default_remote.as_deref(),
        remote_cas,
        args.remote_cmd,
        ssh_opts,
    )?;
    let target = target.with_ssh_cmd(ssh_cmd);

    let store = CasStore::open_existing(&cas)?;
    let resolved_image = store
        .resolve_ref_name(&raw_image)?
        .unwrap_or_else(|| normalize_ref_name(&raw_image));
    let dest_image = args.dest_image.map(|d| normalize_ref_name(&d));
    let unsigned = args.unsigned
        || env_bool(&["CFS_UNSIGNED"])?.unwrap_or(false)
        || cfg.unsigned.unwrap_or(false);

    let report = push(
        &target,
        &PushOptions {
            cas,
            image: resolved_image,
            dest_image,
            unsigned,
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
        .or_else(|| env_path(&["CFS_SIGN_KEYS"]))
        .or_else(|| cfg.sign_keys.clone());
    let explicit_ed25519 = args.ed25519_key;

    if sign_keys_dir.is_none() && db_key.is_none() && explicit_ed25519.is_none() {
        sign_keys_dir = default_sign_keys_dir();
    }

    let ed25519_key = explicit_ed25519
        .or_else(|| cfg.builder_key.clone().filter(|_| db_key.is_none() && sign_keys_dir.is_none()));

    let sign_opts = SignOptions {
        sign_keys_dir,
        db_key,
        db_cert,
        ed25519_key,
        replace_sigs: true,
    };
    let report = if args.versioned {
        publish_versioned_signed_ref(&cas, &args.target, &sign_opts)?
    } else {
        sign_ref_in_cas(&cas, &args.target, &sign_opts)?
    };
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

    verify_bundle(&vcfg, &bundle)?;
    println!(
        "verify: ok ref={:?} digest={} sidecars={}",
        label,
        hex::encode(bundle.digest),
        bundle.sidecars.len()
    );
    Ok(())
}

fn resolve_runtime_policy(
    cli_cas: Option<PathBuf>,
    restricted: bool,
    unsigned: bool,
    verify_args: &VerifyArgs,
) -> Result<(PathBuf, VerifyConfig, bool)> {
    if restricted {
        ensure!(cli_cas.is_none(), "--cas is disallowed with --restricted");
        ensure!(!unsigned, "--unsigned is disallowed with --restricted");
        ensure!(
            !verify_args.has_explicit_cli_verifier(),
            "verifier overrides are disallowed with --restricted"
        );

        let cas = PathBuf::from(DEFAULT_CAS_DIR);
        let cfg = CfsConfig::load_from_path(&cas.join("config"))?;
        let verify = resolve_restricted_verify_config(&cas, &cfg)?;
        Ok((cas, verify, true))
    } else {
        let cas = resolve_cas_dir(cli_cas);
        let cfg = CfsConfig::load_for_cas(&cas)?;
        let env_unsigned = env_bool(&["CFS_UNSIGNED"])?.unwrap_or(false);
        let unsigned_mode = unsigned
            || (!verify_args.has_explicit_cli_verifier()
                && (env_unsigned || cfg.unsigned.unwrap_or(false)));
        let verify = build_verify_config(&cas, verify_args, &cfg, unsigned, true)?;
        let require_verity = !unsigned_mode;
        Ok((cas, verify, require_verity))
    }
}

fn run_mount(cli_cas: Option<PathBuf>, args: MountArgs) -> Result<()> {
    if args.restricted {
        ensure!(
            args.mountpoint.is_none(),
            "custom mountpoint is disallowed with --restricted"
        );
    }
    let _ = validate_mount_name(&args.name)?;
    let (cas, verify, require_verity) =
        resolve_runtime_policy(cli_cas, args.restricted, args.unsigned, &args.verify)?;
    let report = mount_image(&MountOptions {
        cas,
        name: args.name,
        mountpoint: if args.restricted { None } else { args.mountpoint },
        restricted: args.restricted,
        require_verity,
        verify,
    })?;

    println!(
        "mount: ref={:?} digest={} basedir={:?} mountpoint={:?}",
        report.ref_name, report.erofs_digest, report.basedir, report.mountpoint
    );
    Ok(())
}

fn print_slot_statuses(statuses: &[SlotStatus], json: bool) {
    if json {
        println!("{}", format_slot_status_json(statuses));
        return;
    }
    if statuses.is_empty() {
        println!("no slotted apps found");
        return;
    }
    let fmt_slot = |t: &cfs_cas::slots::SlotTarget| -> String {
        match (&t.leaf, t.version) {
            (Some(leaf), Some(ver)) => format!("{ver} ({leaf})"),
            (Some(leaf), None) => leaf.clone(),
            (None, _) => "none".to_owned(),
        }
    };
    for st in statuses {
        let vers: Vec<String> = st.versions.iter().map(|(v, _)| v.to_string()).collect();
        println!(
            "app={:?} active={} stable={} next={} versions=[{}]",
            st.app.stem(),
            fmt_slot(&st.active),
            fmt_slot(&st.stable),
            fmt_slot(&st.next),
            vers.join(",")
        );
    }
}

fn format_opt_note(opt_links: &[PathBuf]) -> String {
    if opt_links.is_empty() {
        String::new()
    } else {
        format!(
            " opt_links={}",
            opt_links
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(",")
        )
    }
}

fn print_slot_action_report(op: &str, rep: &SlotActionReport) {
    println!(
        "slot {op}: app={:?} active={:?} version={} digest={} active_mount={}{}",
        rep.app.stem(),
        rep.target_leaf,
        rep.target_version
            .map(|v| v.to_string())
            .unwrap_or_else(|| "none".to_owned()),
        rep.erofs_digest,
        rep.active_mount
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "none".to_owned()),
        format_opt_note(&rep.opt_links)
    );
}

fn print_slot_promote_report(rep: &SlotPromoteReport) {
    println!(
        "slot promote: app={:?} stable={:?} version={} digest={} cleared_next={} pruned={}",
        rep.app.stem(),
        rep.active_leaf,
        rep.active_version
            .map(|v| v.to_string())
            .unwrap_or_else(|| "none".to_owned()),
        rep.erofs_digest,
        rep.cleared_next,
        rep.pruned_refs.join(",")
    );
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CtlAction {
    Mount(String),
    Umount(String),
    Switch(String),
    Rollback(String),
    Promote(String),
    MountAll,
}

fn parse_ctl_action(args: &[String]) -> Result<CtlAction> {
    if args.is_empty() || args.len() > 2 {
        bail!("ctl expects `mount <NAME> | <NAME> | umount <NAME> | switch <APP> | rollback <APP> | promote <APP> | mount-all`");
    }
    if args.iter().any(|a| a.starts_with('-')) {
        bail!("flags are disallowed in restricted ctl mode");
    }
    match args {
        [verb] if verb == "mount-all" => Ok(CtlAction::MountAll),
        [verb] if matches!(
            verb.as_str(),
            "mount" | "umount" | "unmount" | "switch" | "rollback" | "promote"
        ) =>
        {
            bail!("ctl `{verb}` requires a target ref argument");
        }
        [name] => Ok(CtlAction::Mount(name.clone())),
        [verb, target] => match verb.as_str() {
            "mount" => Ok(CtlAction::Mount(target.clone())),
            "umount" | "unmount" => Ok(CtlAction::Umount(target.clone())),
            "switch" => Ok(CtlAction::Switch(target.clone())),
            "rollback" => Ok(CtlAction::Rollback(target.clone())),
            "promote" => Ok(CtlAction::Promote(target.clone())),
            _ => bail!(
                "unknown ctl operation {:?}; expected mount, umount, switch, rollback, promote, or mount-all",
                verb
            ),
        },
        _ => unreachable!(),
    }
}

fn run_ctl(cli_cas: Option<PathBuf>, args: CtlArgs) -> Result<()> {
    let _ = args.restricted;
    let action = parse_ctl_action(&args.args)?;
    match action {
        CtlAction::Umount(name) => {
            ensure!(cli_cas.is_none(), "--cas is disallowed with --restricted");
            let _ = validate_mount_name(&name)?;
            let mp = umount_image(&name, true, false)?;
            println!("umount: mountpoint={:?}", mp);
            Ok(())
        }
        action => {
            // `ctl` is unconditionally restricted regardless of whether `--restricted` was passed.
            let (cas, verify, require_verity) =
                resolve_runtime_policy(cli_cas, true, false, &VerifyArgs::default())?;
            match action {
                CtlAction::Mount(name) => {
                    let _ = validate_mount_name(&name)?;
                    let (report, opt_links) = mount_image_with_opt(
                        &MountOptions {
                            cas,
                            name,
                            mountpoint: None,
                            restricted: true,
                            require_verity,
                            verify,
                        },
                        Some(Path::new("/opt")),
                    )?;
                    println!(
                        "mount: ref={:?} digest={} basedir={:?} mountpoint={:?}{}",
                        report.ref_name,
                        report.erofs_digest,
                        report.basedir,
                        report.mountpoint,
                        format_opt_note(&opt_links)
                    );
                    Ok(())
                }
                CtlAction::Switch(raw) => {
                    let app = parse_app_ref(&raw)?;
                    let rep = switch_to_next(&SlotActionOptions {
                        cas,
                        app,
                        verify,
                        mount: true,
                        link_mnt: true,
                        link_opt: true,
                        restricted: true,
                        require_verity,
                    })?;
                    print_slot_action_report("switch", &rep);
                    Ok(())
                }
                CtlAction::Rollback(raw) => {
                    let app = parse_app_ref(&raw)?;
                    let rep = rollback_to_stable(&SlotActionOptions {
                        cas,
                        app,
                        verify,
                        mount: true,
                        link_mnt: true,
                        link_opt: true,
                        restricted: true,
                        require_verity,
                    })?;
                    print_slot_action_report("rollback", &rep);
                    Ok(())
                }
                CtlAction::Promote(raw) => {
                    let app = parse_app_ref(&raw)?;
                    let rep = promote_active(&SlotPromoteOptions {
                        cas,
                        app,
                        verify,
                        mount: true,
                        link_mnt: true,
                        link_opt: true,
                        keep_old: false,
                        restricted: true,
                        require_verity,
                    })?;
                    print_slot_promote_report(&rep);
                    Ok(())
                }
                CtlAction::MountAll => {
                    let reps = mount_all_slots(&MountAllOptions {
                        cas,
                        verify,
                        link_mnt: true,
                        link_opt: true,
                        restricted: true,
                        require_verity,
                    })?;
                    println!("slot mount-all: apps={}", reps.len());
                    Ok(())
                }
                CtlAction::Umount(_) => unreachable!(),
            }
        }
    }
}

fn run_slot(cli_cas: Option<PathBuf>, args: SlotArgs) -> Result<()> {
    match args.command {
        SlotSubcommand::Status(a) => {
            let cas = resolve_cas_dir(cli_cas);
            let statuses = match a.app {
                Some(raw) => vec![slot_status(&cas, &parse_app_ref(&raw)?)?],
                None => {
                    let apps = list_slot_apps(&cas)?;
                    let mut out = Vec::with_capacity(apps.len());
                    for app in &apps {
                        out.push(slot_status(&cas, app)?);
                    }
                    out
                }
            };
            print_slot_statuses(&statuses, a.json);
            Ok(())
        }
        SlotSubcommand::Switch(a) => {
            let app = parse_app_ref(&a.app)?;
            let (cas, verify, require_verity) =
                resolve_runtime_policy(cli_cas, a.restricted, a.unsigned, &a.verify)?;
            let rep = switch_to_next(&SlotActionOptions {
                cas,
                app,
                verify,
                mount: a.mount,
                link_mnt: a.link_mnt,
                link_opt: a.link_opt,
                restricted: a.restricted,
                require_verity,
            })?;
            print_slot_action_report("switch", &rep);
            Ok(())
        }
        SlotSubcommand::Rollback(a) => {
            let app = parse_app_ref(&a.app)?;
            let (cas, verify, require_verity) =
                resolve_runtime_policy(cli_cas, a.restricted, a.unsigned, &a.verify)?;
            let rep = rollback_to_stable(&SlotActionOptions {
                cas,
                app,
                verify,
                mount: a.mount,
                link_mnt: a.link_mnt,
                link_opt: a.link_opt,
                restricted: a.restricted,
                require_verity,
            })?;
            print_slot_action_report("rollback", &rep);
            Ok(())
        }
        SlotSubcommand::Promote(a) => {
            let app = parse_app_ref(&a.app)?;
            let (cas, verify, require_verity) =
                resolve_runtime_policy(cli_cas, a.restricted, a.unsigned, &a.verify)?;
            let rep = promote_active(&SlotPromoteOptions {
                cas,
                app,
                verify,
                mount: a.mount,
                link_mnt: a.link_mnt,
                link_opt: a.link_opt,
                keep_old: a.keep_old,
                restricted: a.restricted,
                require_verity,
            })?;
            print_slot_promote_report(&rep);
            Ok(())
        }
        SlotSubcommand::MountAll(a) => {
            let (cas, verify, require_verity) =
                resolve_runtime_policy(cli_cas, a.restricted, a.unsigned, &a.verify)?;
            let reps = mount_all_slots(&MountAllOptions {
                cas,
                verify,
                link_mnt: a.link_mnt,
                link_opt: a.link_opt,
                restricted: a.restricted,
                require_verity,
            })?;
            println!("slot mount-all: apps={}", reps.len());
            Ok(())
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_target_spec_handles_peer_targets() {
        assert_eq!(
            split_target_spec("ssh://host/app", None, None, None, None, vec![]).unwrap(),
            (
                RemoteTarget::Ssh {
                    destination: "host".into(),
                    port: None,
                    remote_cas: None,
                    remote_cmd: None,
                    ssh_cmd: None,
                    ssh_opts: vec![],
                },
                "app.cfs".into(),
            )
        );
        assert_eq!(
            split_target_spec("ssh://cfs@host:15022/app", None, None, None, None, vec![])
                .unwrap(),
            (
                RemoteTarget::Ssh {
                    destination: "cfs@host".into(),
                    port: Some(15022),
                    remote_cas: None,
                    remote_cmd: None,
                    ssh_cmd: None,
                    ssh_opts: vec![],
                },
                "app.cfs".into(),
            )
        );
        assert_eq!(
            split_target_spec("tcp://127.0.0.1:4567/app", None, None, None, None, vec![]).unwrap(),
            (RemoteTarget::Tcp("127.0.0.1:4567".into()), "app.cfs".into())
        );
        assert_eq!(
            split_target_spec("builder.example/app", None, None, None, None, vec![]).unwrap(),
            (
                RemoteTarget::Ssh {
                    destination: "builder.example".into(),
                    port: None,
                    remote_cas: None,
                    remote_cmd: None,
                    ssh_cmd: None,
                    ssh_opts: vec![],
                },
                "app.cfs".into(),
            )
        );
        assert_eq!(
            split_target_spec(
                "signer:costinm/ssh-mesh/ssh-mesh-2",
                None,
                None,
                None,
                None,
                vec![]
            )
            .unwrap(),
            (
                RemoteTarget::Ssh {
                    destination: "signer".into(),
                    port: None,
                    remote_cas: None,
                    remote_cmd: None,
                    ssh_cmd: None,
                    ssh_opts: vec![],
                },
                "costinm/ssh-mesh/ssh-mesh-2.cfs".into(),
            )
        );
        assert_eq!(
            split_target_spec(
                "costinm/ssh-mesh/ssh-mesh-2",
                None,
                Some("signer"),
                None,
                None,
                vec![]
            )
            .unwrap(),
            (
                RemoteTarget::Ssh {
                    destination: "signer".into(),
                    port: None,
                    remote_cas: None,
                    remote_cmd: None,
                    ssh_cmd: None,
                    ssh_opts: vec![],
                },
                "costinm/ssh-mesh/ssh-mesh-2.cfs".into(),
            )
        );
        assert_eq!(
            split_target_spec(
                "builder/app",
                None,
                Some("signer"),
                None,
                None,
                vec![]
            )
            .unwrap(),
            (
                RemoteTarget::Ssh {
                    destination: "builder".into(),
                    port: None,
                    remote_cas: None,
                    remote_cmd: None,
                    ssh_cmd: None,
                    ssh_opts: vec![],
                },
                "app.cfs".into(),
            )
        );
    }

    #[test]
    fn parse_ctl_action_accepts_verbs_and_rejects_flags_or_bad_args() {
        let s = |vals: &[&str]| vals.iter().map(|v| (*v).to_owned()).collect::<Vec<_>>();
        assert_eq!(parse_ctl_action(&s(&["app"])).unwrap(), CtlAction::Mount("app".into()));
        assert_eq!(
            parse_ctl_action(&s(&["mount", "app"])).unwrap(),
            CtlAction::Mount("app".into())
        );
        assert_eq!(
            parse_ctl_action(&s(&["umount", "app"])).unwrap(),
            CtlAction::Umount("app".into())
        );
        assert_eq!(
            parse_ctl_action(&s(&["unmount", "app"])).unwrap(),
            CtlAction::Umount("app".into())
        );
        assert_eq!(
            parse_ctl_action(&s(&["switch", "costinm/nix-composefs/nix-composefs"])).unwrap(),
            CtlAction::Switch("costinm/nix-composefs/nix-composefs".into())
        );
        assert_eq!(
            parse_ctl_action(&s(&["rollback", "app"])).unwrap(),
            CtlAction::Rollback("app".into())
        );
        assert_eq!(
            parse_ctl_action(&s(&["promote", "app"])).unwrap(),
            CtlAction::Promote("app".into())
        );
        assert_eq!(parse_ctl_action(&s(&["mount-all"])).unwrap(), CtlAction::MountAll);

        assert!(parse_ctl_action(&s(&[])).is_err());
        assert!(parse_ctl_action(&s(&["switch"])).is_err());
        assert!(parse_ctl_action(&s(&["--unsigned", "app"])).is_err());
        assert!(parse_ctl_action(&s(&["mount", "-v"])).is_err());
        assert!(parse_ctl_action(&s(&["mount-all", "extra"])).is_err());
        assert!(parse_ctl_action(&s(&["bogus", "app"])).is_err());
    }
}
