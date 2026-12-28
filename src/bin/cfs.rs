//! Unified composefs CAS CLI (`cfs`): local image build/pack/import/commit/checkout/export/gc,
//! inspection, pull-only `9P2000.L` sync (`serve`/`ls`/`pull`), signing/verification, and mounts/slots.

#![forbid(unsafe_code)]

use std::fs;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use anyhow::{bail, ensure, Context, Result};
use clap::{ArgAction, Args, Parser, Subcommand};

use cfs_cas::config::{
    default_keygen_dir, default_sign_keys_dir, ensure_default_config_for_mode, env_string,
    normalize_ref_name, resolve_cas, CfsConfig, InitConfigOverrides, SignerConfig,
    DEFAULT_CAS_DIR, DEFAULT_TRUST_DIR_NAME,
};
use cfs_cas::mount::{
    mount_image, mount_image_with_opt, umount_image, validate_mount_name, MountOptions,
};
use cfs_cas::sign::{
    ed25519_key_id_from_b64, ensure_builder_keypair, generate_ed25519_keypair, sign_ref_in_cas,
    write_atomic_mode, SignOptions,
};
use cfs_cas::slots::{
    format_slot_status_json, list_slot_apps, mount_all_slots, parse_app_ref, parse_versioned_ref,
    promote_active, resolve_next_pull_dest, rollback_to_stable, slot_status, stage_next_slot,
    switch_to_next, MountAllOptions, SlotActionOptions, SlotActionReport, SlotPromoteOptions,
    SlotPromoteReport, SlotStatus,
};
use cfs_cas::store::{is_valid_sidecar_suffix, CasStore, RefBundle, Sidecar, MAX_SIDECAR_SIZE};
use cfs_cas::verify::{
    resolve_restricted_verify_config, resolve_trust_dir, resolve_trust_dir_for_mode,
    resolve_unverified, verify_bundle, VerifyConfig,
};
use composefs_sync::{
    find_cfs_oci_bin, list_refs, pull, pull_multi, pull_ref_for_checkout, push,
    serve_receive_stdio, serve_stdio, should_delegate_to_oci, split_target_spec, PullOptions,
    PushOptions, RemoteTarget, ServeOptions,
};
use fs_verity::{compute_verity_sha256 as compute_verity, FsVerityHashValue};
use nix_composefs::build::{
    build_pack, build_source_dir, build_standalone_image, BuildMode, BuildOptions, BuildReport,
    MkImageOptions, PackOptions,
};
use nix_composefs::checkout::{
    checkout, default_checkout_app_name, default_opt_base, export, is_cross_device_err,
    resolve_image_path, CheckoutOptions, ExportOptions,
};
use nix_composefs::gc::{gc, GcOptions};
use nix_composefs::inspect::{diff_images, inspect_image, list_cas_refs, list_image_objects};

#[derive(Parser)]
#[command(
    name = "cfs",
    version,
    about = "Build, sync, sign, verify, and mount deduplicated images"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Import a directory into the local store
    Import(ImportArgs),
    /// Assemble a bundle from files, binaries, and dirs
    Pack(PackArgs),
    /// Hardlink a directory in-place into the local store
    Commit(CommitArgs),
    /// Extract an image to ~/opt/<app> (/opt/<app> if writable) or <DEST>
    Checkout(CheckoutArgs),
    /// Copy an image out as independent writable files
    Export(ExportArgs),
    /// Pull an image and missing files from a remote host
    Pull(PullArgs),
    /// Push an image and missing files via reverse-pull 9P2000.L
    Push(PushArgs),
    /// Serve images read-only over stdin/stdout (9P2000.L, or --receive for reverse-pull)
    Serve(ServeArgs),
    /// List local or remote images
    Ls(LsArgs),
    /// Stream a raw 9P file to stdout or trust all published keys with `get pubkeys/ DIR`
    Get {
        /// Remote file, e.g. pubkeys/KEY_ID
        path: String,
        /// Install public keys here (only for pubkeys/)
        dest: Option<PathBuf>,
        /// Override the configured remote
        #[arg(long)]
        remote: Option<String>,
    },
    /// Show image metadata, signatures, and missing objects
    Info(InfoArgs),
    /// List external CAS objects referenced by an EROFS image (or those missing from a basedir)
    Objects(ObjectsArgs),
    /// Build a standalone composefs V1 EROFS image from a directory without a CAS repository
    Mkimage(MkimageArgs),
    /// Show changes between two images
    Diff(DiffArgs),
    /// Remove unreferenced objects and old images
    Gc(GcArgs),
    /// Sign an image (auto-generates a key on first run)
    Sign(SignArgs),
    /// Verify an image signature against trusted keys
    Verify(VerifyCmdArgs),
    /// Generate a signing keypair
    Keygen(KeygenArgs),
    /// Verify and mount an image read-only
    Mount(MountArgs),
    /// Unmount an image
    Umount(UmountArgs),
    /// Manage A/B versioned mount slots
    Slot(SlotArgs),
    /// Explicitly initialize the store and default config (optional)
    Init(InitArgs),
    /// Restricted service entrypoint for `mesh-init` (`cfs-mount`): mount, umount, switch, rollback, promote, mount-all.
    #[command(hide = true)]
    Ctl(CtlArgs),
}

#[derive(Args)]
struct InitArgs {
    /// Pre-populate `remote = <REMOTE>` in a newly created worker config file.
    #[arg(long)]
    remote: Option<String>,

    /// Skip generating `<cas>/keys/builder.key` and `<cas>/builder.pub`.
    #[arg(long)]
    no_key: bool,
}

#[derive(Args)]
struct ImportArgs {
    /// Directory tree to import into `<cas>/objects` and pack into an EROFS image.
    #[arg(value_name = "DIR")]
    source: PathBuf,

    /// Name of the composefs image reference created in `<cas>/images/refs` (default: `<DIR>.cfs`).
    #[arg(long)]
    image: Option<String>,

    /// Normalize uid/gid to 0, mode to 0755/0644/0777, uniform mtime, and strip xattrs for reproducible builds.
    #[arg(long)]
    normalize: bool,

    /// Override normalized modification timestamp in epoch seconds (requires `--normalize`; default: $SOURCE_DATE_EPOCH or 0).
    #[arg(long, value_name = "SECS", requires = "normalize")]
    mtime: Option<i64>,

    /// Index source paths in `<cas>/sources.redb` without copying object files into `<cas>/objects`.
    #[arg(long)]
    no_copy: bool,

    /// Emit native tree-relative `trusted.overlay.redirect` paths (`/<path>`), storing the
    /// EROFS image directly in `<cas>/images/<hex>` with virtual `objects/xx/` (implies `--no-copy`).
    #[arg(long)]
    native: bool,

    /// Skip automatic builder Ed25519 signing after importing.
    #[arg(long)]
    no_sign: bool,
}

#[derive(Args)]
struct PackArgs {
    /// Image reference name under `<cas>/images/refs` (e.g. `myapp` or `costinm/nix-composefs/nix-composefs`).
    #[arg(value_name = "IMAGE")]
    image: String,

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

    /// Index source paths in `<cas>/sources.redb` without copying object files into `<cas>/objects`.
    #[arg(long)]
    no_copy: bool,

    /// Emit native tree-relative `trusted.overlay.redirect` paths (`/<path>`).
    #[arg(long)]
    native: bool,

    /// Skip automatic builder Ed25519 signing after packing.
    #[arg(long)]
    no_sign: bool,
}

#[derive(Args)]
struct CommitArgs {
    /// Directory tree to hardlink in-place into CAS with `fs-verity` (same FS only).
    #[arg(value_name = "DIR")]
    dir: PathBuf,

    /// Name of the composefs image reference created in `<cas>/images/refs` (default: `<DIR>.cfs`).
    #[arg(long)]
    image: Option<String>,

    /// Skip automatic builder Ed25519 signing after committing.
    #[arg(long)]
    no_sign: bool,
}

#[derive(Args)]
struct CheckoutArgs {
    /// Pull IMAGE first via `CFS_REMOTE` / `worker.conf` `remote` (or peer URI/HOST/REF).
    #[arg(long)]
    pull: bool,

    /// Image ref name (`app` -> `app.cfs`), digest under `<cas>/images/`, or path to an EROFS image.
    #[arg(value_name = "IMAGE")]
    image: String,

    /// Destination directory (defaults to `/opt/<app>` when root or writable, else `$HOME/opt/<app>`).
    #[arg(value_name = "DEST")]
    dest: Option<PathBuf>,

    /// Optional subpath within the EROFS image to check out.
    #[arg(long)]
    subpath: Option<PathBuf>,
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
}

#[derive(Args)]
struct GcArgs {
    /// Preview what would be deleted without modifying the repository.
    #[arg(short = 'n', long)]
    dry_run: bool,
}

#[derive(Args)]
struct LsArgs {
    /// Local ref prefix, or remote URI (`ssh://`, `tcp://`, `unix://`, `mux://`), or prefix when `--remote` is set.
    #[arg(value_name = "PREFIX_OR_REMOTE")]
    first: Option<String>,

    /// Optional ref prefix filter when a remote URI is passed positionally.
    #[arg(value_name = "PREFIX", conflicts_with = "remote")]
    second: Option<String>,

    /// List refs on a remote peer (`ssh://`, `[user@]host`, `unix://`, `tcp://`, `mux://`).
    #[arg(long)]
    remote: Option<String>,

    /// Override the remote command executed over SSH.
    #[arg(long)]
    remote_cmd: Option<String>,

    /// Override the transport command (`ssh` for `ssh://`, `mesh` for `mux://`).
    #[arg(long = "ssh", value_name = "CMD")]
    ssh_cmd: Option<String>,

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
struct ObjectsArgs {
    /// Path to EROFS image file, or CAS image ref/digest.
    #[arg(value_name = "IMAGE")]
    image: String,

    /// Only print objects absent from `--basedir` (or `<cas>/objects`).
    #[arg(long)]
    missing: bool,

    /// Object store directory for `--missing`.
    #[arg(long, value_name = "DIR")]
    basedir: Option<PathBuf>,
}

#[derive(Args)]
struct MkimageArgs {
    /// Directory tree to scan into a composefs V1 EROFS image.
    #[arg(value_name = "DIR")]
    source: PathBuf,

    /// Output EROFS image file path.
    #[arg(value_name = "OUT")]
    output: PathBuf,

    /// Optional flat digest store (`<DIR>/xx/<62-hex>`).
    #[arg(long, value_name = "DIR")]
    digest_store: Option<PathBuf>,

    /// Normalize uid/gid to 0, mode to 0755/0644/0777, uniform mtime, and strip xattrs.
    #[arg(long)]
    normalize: bool,

    /// Override inode and superblock mtime in epoch seconds.
    #[arg(long, value_name = "SECS")]
    mtime: Option<i64>,

    /// Override scanner worker thread count.
    #[arg(long, value_name = "N")]
    threads: Option<usize>,

    /// Print the image's fs-verity SHA-256 digest to stdout.
    #[arg(long)]
    print_digest: bool,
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

#[derive(Args)]
struct ServeArgs {
    /// Receive one pushed image by acting as the 9P2000.L pull client over stdin/stdout.
    #[arg(long)]
    receive: bool,

    /// Skip signature verification, kernel fs-verity, and per-object fsync (dev/unverified mode).
    #[arg(long)]
    unverified: bool,

    /// Require signature verification and download-time digest checks (overrides user-mode/config/env defaults).
    #[arg(long, conflicts_with = "unverified")]
    verify: bool,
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

    /// Override the remote command executed over SSH.
    #[arg(long)]
    remote_cmd: Option<String>,

    /// Override the transport command (`ssh` for `ssh://`, `mesh` for `mux://`), e.g. `ssh -i ~/.ssh/key` or `mesh -S /run/mux.sock`.
    #[arg(long = "ssh", value_name = "CMD")]
    ssh_cmd: Option<String>,

    /// Skip signature verification, kernel fs-verity, and per-object fsync (dev/unverified pull).
    #[arg(long)]
    unverified: bool,

    /// Require signature verification and download-time digest checks (overrides user-mode/config/env defaults).
    #[arg(long, conflicts_with = "unverified")]
    verify: bool,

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

    /// Override push remote (`ssh://`, `[user@]host`, `mux://`, `unix://`, `tcp://`).
    #[arg(long)]
    remote: Option<String>,

    /// Override the remote command executed over SSH/mux.
    #[arg(long)]
    remote_cmd: Option<String>,

    /// Override the transport command (`ssh` for `ssh://`, `mesh` for `mux://`).
    #[arg(long = "ssh", value_name = "CMD")]
    ssh_cmd: Option<String>,

    /// Pass `--unverified` to remote `cfs serve --receive`.
    #[arg(long, conflicts_with = "remote_cmd")]
    unverified: bool,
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

    /// Directory containing Ed25519 keys (`image_key.{pem,raw}` plus `<subdir>/` rotation subdirs)
    /// and/or RSA X.509 pairs (`rsa.{key,crt}` plus `<subdir>/` rotation subdirs).
    #[arg(long = "keys", value_name = "DIR")]
    sign_keys: Option<PathBuf>,
}

#[derive(Args)]
struct VerifyCmdArgs {
    /// Composefs ref name in `<cas>/images/refs` (`.cfs` optional) or direct path to an EROFS image.
    #[arg(value_name = "REF_OR_PATH")]
    target: String,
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
    /// force `/nix/var/cfs`, force `/mnt/<NAME>`, and ignore `CFS_*`/`--unverified`.
    #[arg(long)]
    restricted: bool,

    /// Skip signature verification and kernel fs-verity enforcement on mount (dev only).
    #[arg(long, conflicts_with = "restricted")]
    unverified: bool,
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

    /// Skip signature verification and kernel fs-verity checks (dev only).
    #[arg(long, conflicts_with = "restricted")]
    unverified: bool,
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

    /// Retain superseded `<name>-<old>.cfs` refs and detached signatures instead of unlinking them.
    #[arg(long)]
    keep_old: bool,

    /// Service-restricted mode (requires signature verification + fs-verity, forces `/nix/var/cfs`).
    #[arg(long)]
    restricted: bool,

    /// Skip signature verification and kernel fs-verity checks (dev only).
    #[arg(long, conflicts_with = "restricted")]
    unverified: bool,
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

    /// Skip signature verification and kernel fs-verity checks (dev only).
    #[arg(long, conflicts_with = "restricted")]
    unverified: bool,
}

#[derive(Args)]
struct CtlArgs {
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
        eprintln!("cfs: {e:#}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Mount(args) => run_mount(args),
        Commands::Umount(args) => run_umount(args),
        Commands::Slot(args) => run_slot(args),
        Commands::Ctl(args) => run_ctl(args),
        Commands::Objects(args) => run_objects(args),
        Commands::Mkimage(args) => run_mkimage(args),
        cmd => {
            let resolved = resolve_cas();
            let cas = resolved.path;
            let user_mode = resolved.user_mode;
            match cmd {
                Commands::Init(args) => run_init(cas, user_mode, args),
                Commands::Import(args) => run_import(cas, args),
                Commands::Pack(args) => run_pack(cas, args),
                Commands::Commit(args) => run_commit(cas, args),
                Commands::Checkout(args) => run_checkout(cas, user_mode, args),
                Commands::Export(args) => run_export(cas, user_mode, args),
                Commands::Gc(args) => run_gc(cas, args.dry_run),
                Commands::Ls(args) => run_ls(cas, user_mode, args),
                Commands::Get { path, dest, remote } => {
                    let cfg = CfsConfig::load_for_mode(&cas, user_mode)?;
                    let remote = remote.or_else(|| env_string(&["CFS_REMOTE"])).or(cfg.remote)
                        .context("set remote in worker.conf or pass --remote")?;
                    let target = RemoteTarget::parse(Some(&remote), None)?.with_ssh_cmd(merged_ssh_cmd(None));
                    if matches!(path.as_str(), "pubkeys/" | "/pubkeys/") {
                        let dir = dest.context("usage: cfs get pubkeys/ DIR")?;
                        install_pubkeys(&dir, composefs_sync::get_pubkeys(&target)?)
                    } else {
                        ensure!(dest.is_none(), "destination is only supported for pubkeys/");
                        composefs_sync::get_file(&target, &path, std::io::stdout().lock())
                    }
                }
                Commands::Info(args) => run_info(cas, args),
                Commands::Diff(args) => run_diff(cas, args),
                Commands::Serve(args) => run_serve(cas, user_mode, args),
                Commands::Pull(args) => run_pull(cas, user_mode, args),
                Commands::Push(args) => run_push(cas, user_mode, args),
                Commands::Keygen(args) => run_keygen(&cas, args),
                Commands::Sign(args) => run_sign(cas, args),
                Commands::Verify(args) => run_verify(cas, user_mode, args),
                Commands::Mount(_)
                | Commands::Umount(_)
                | Commands::Slot(_)
                | Commands::Ctl(_)
                | Commands::Objects(_)
                | Commands::Mkimage(_) => unreachable!(),
            }
        }
    }
}

fn default_thread_count() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 64)
}

fn derive_image_name(path: &Path) -> String {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_owned)
        .or_else(|| {
            fs::canonicalize(path)
                .ok()
                .and_then(|p| p.file_name().and_then(|n| n.to_str()).map(str::to_owned))
        })
        .unwrap_or_else(|| "root".to_owned());
    normalize_ref_name(&name)
}

fn select_build_mode(no_copy: bool, native: bool) -> BuildMode {
    if no_copy || native {
        BuildMode::Direct
    } else {
        BuildMode::Copy
    }
}

fn run_init(cas: PathBuf, user_mode: bool, args: InitArgs) -> Result<()> {
    let _ = CasStore::open_or_create(&cas)?;
    let (cfg_path, created) = ensure_default_config_for_mode(
        &cas,
        user_mode,
        &InitConfigOverrides {
            remote: args.remote,
        },
    )?;
    println!(
        "init:    cas={:?} config={:?} ({})",
        cas,
        cfg_path,
        if created { "created" } else { "existing" }
    );
    if !args.no_key {
        let (priv_path, pub_b64) = ensure_builder_keypair(&cas)?;
        println!(
            "keypair: priv={:?} pub={:?} pub_b64={}",
            priv_path,
            cas.join("builder.pub"),
            pub_b64
        );
    }
    Ok(())
}

fn run_import(cas: PathBuf, args: ImportArgs) -> Result<()> {
    let image = match args.image {
        Some(img) => normalize_ref_name(&img),
        None => derive_image_name(&args.source),
    };
    let mode = select_build_mode(args.no_copy, args.native);
    let report = build_source_dir(
        &args.source,
        &BuildOptions {
            store: PathBuf::from("/nix/store"),
            cas: cas.clone(),
            image: image.clone(),
            threads: default_thread_count(),
            mode,
            native_redirects: args.native,
            verify_existing: false,
            skip_verity: true,
            normalize: args.normalize,
            mtime: args.mtime,
        },
    )?;
    finalize_built_ref(&cas, &image, &report, args.no_sign)
}

fn run_commit(cas: PathBuf, args: CommitArgs) -> Result<()> {
    let image = match args.image {
        Some(img) => normalize_ref_name(&img),
        None => derive_image_name(&args.dir),
    };
    let resolved =
        fs::canonicalize(&args.dir).with_context(|| format!("resolving {:?}", args.dir))?;
    ensure!(resolved.is_dir(), "{:?} is not a directory", args.dir);
    let report = build_source_dir(
        &resolved,
        &BuildOptions {
            store: PathBuf::from("/nix/store"),
            cas: cas.clone(),
            image: image.clone(),
            threads: default_thread_count(),
            mode: BuildMode::InPlace,
            native_redirects: false,
            verify_existing: false,
            skip_verity: false,
            normalize: false,
            mtime: None,
        },
    )?;
    finalize_built_ref(&cas, &image, &report, args.no_sign)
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
    let image = normalize_ref_name(&args.image);
    let opt_name = Some(default_opt_name_from_ref(&image)?);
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
    let mode = select_build_mode(args.no_copy, args.native);

    let report = build_pack(&PackOptions {
        cas: cas.clone(),
        image: image.clone(),
        bins,
        files,
        dirs,
        symlinks,
        opt_name,
        threads: default_thread_count(),
        mode,
        native_redirects: args.native,
        verify_existing: false,
        skip_verity: true,
        normalize: !args.preserve_meta,
        mtime: args.mtime,
    })?;

    finalize_built_ref(&cas, &image, &report, args.no_sign)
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

fn run_checkout(cas: PathBuf, user_mode: bool, mut args: CheckoutArgs) -> Result<()> {
    if args.pull {
        args.image = pull_ref_for_checkout(&cas, user_mode, &args.image)?;
    }
    let skip_verity = user_mode;
    let (dest, is_default_opt) = match args.dest {
        Some(d) => (d, false),
        None => {
            let app_name = default_checkout_app_name(&args.image)?;
            (default_opt_base()?.join(app_name), true)
        }
    };

    let result = checkout(&CheckoutOptions {
        cas: cas.clone(),
        image: args.image.clone(),
        dest: dest.clone(),
        subpath: args.subpath.clone(),
        require_verity: false,
        skip_verity,
        register_nix_db: false,
        force: false,
        print_nix_db: false,
        nix_store_prefix: String::new(),
    });

    match result {
        Ok(report) => {
            println!(
                "checkout: dest={:?} dirs={} hardlinked={} inline={} symlinks={} verity={}",
                dest,
                report.directories,
                report.hardlinked_files,
                report.inlined_files,
                report.symlinks,
                report.verity_enabled
            );
            Ok(())
        }
        Err(err) if is_default_opt && is_cross_device_err(&err) => {
            let report = export(&ExportOptions {
                cas,
                image: args.image,
                dest: dest.clone(),
                subpath: args.subpath,
                require_verity: false,
                skip_verity,
            })?;
            println!(
                "checkout: dest={:?} (copied across FS) dirs={} copied={} reflinked={} inline={} symlinks={} verity={}",
                dest,
                report.directories,
                report.copied_files,
                report.reflinked_files,
                report.inlined_files,
                report.symlinks,
                report.verity_enabled
            );
            Ok(())
        }
        Err(err) => Err(err),
    }
}

fn run_export(cas: PathBuf, user_mode: bool, args: ExportArgs) -> Result<()> {
    let report = export(&ExportOptions {
        cas,
        image: args.image,
        dest: args.dest.clone(),
        subpath: args.subpath,
        require_verity: false,
        skip_verity: user_mode,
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

fn is_remote_uri(s: &str) -> bool {
    s.starts_with("ssh://")
        || s.starts_with("tcp://")
        || s.starts_with("unix://")
        || s.starts_with("mux://")
}

fn install_pubkeys(dir: &Path, keys: std::collections::BTreeMap<String, Vec<u8>>) -> Result<()> {
    fs::create_dir_all(dir)?;
    for (id, key) in &keys {
        let path = dir.join(id);
        if path.try_exists()? {
            ensure!(path.symlink_metadata()?.is_file()
                && fs::read(&path)?.trim_ascii() == key.trim_ascii(),
                "refusing to replace {}", path.display());
        }
    }
    for (id, key) in keys {
        let path = dir.join(id);
        if !path.try_exists()? {
            write_atomic_mode(&path, &key, 0o644)?;
            eprintln!("Installed {}", path.display());
        }
    }
    Ok(())
}

fn run_ls(cas: PathBuf, user_mode: bool, args: LsArgs) -> Result<()> {
    let remote_spec = if let Some(r) = args.remote {
        Some((r, args.first.clone()))
    } else if let Some(first) = &args.first {
        if is_remote_uri(first) {
            Some((first.clone(), args.second.clone()))
        } else {
            ensure!(
                args.second.is_none(),
                "unexpected second argument {:?} for local `cfs ls` (use `--remote` or a transport URI to list remote refs)",
                args.second.unwrap_or_default()
            );
            None
        }
    } else {
        None
    };

    if let Some((remote, prefix)) = remote_spec {
        let _ = (user_mode, &cas);
        let ssh_cmd = merged_ssh_cmd(args.ssh_cmd.as_deref());
        let target = RemoteTarget::parse(Some(&remote), args.remote_cmd)?.with_ssh_cmd(ssh_cmd);
        let entries = list_refs(&target, prefix.as_deref())?;

        if args.json {
            println!("[");
            for (i, e) in entries.iter().enumerate() {
                let comma = if i + 1 == entries.len() { "" } else { "," };
                let sc_json: Vec<String> = e.sidecars.iter().map(|s| json_escape(s)).collect();
                println!(
                    "  {{\"ref\":{},\"size\":{},\"sidecars\":[{}]}}{}",
                    json_escape(&e.ref_name),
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
            if e.sidecars.is_empty() {
                println!("{}  {:>10}", e.ref_name, e.erofs_size);
            } else {
                println!(
                    "{}  {:>10}  sigs=[{}]",
                    e.ref_name,
                    e.erofs_size,
                    e.sidecars.join(",")
                );
            }
        }
        return Ok(());
    }

    let items = list_cas_refs(&cas, args.first.as_deref())?;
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

fn run_objects(args: ObjectsArgs) -> Result<()> {
    let image_path = if Path::new(&args.image).is_file() {
        PathBuf::from(&args.image)
    } else {
        resolve_image_path(&resolve_cas().path, &args.image)?
    };
    let objects = list_image_objects(&image_path)?;
    if args.missing {
        let basedir = args
            .basedir
            .unwrap_or_else(|| resolve_cas().path.join("objects"));
        for obj in objects {
            if !basedir.join(&obj).is_file() {
                println!("{obj}");
            }
        }
    } else {
        for obj in objects {
            println!("{obj}");
        }
    }
    Ok(())
}

fn run_mkimage(args: MkimageArgs) -> Result<()> {
    let digest = build_standalone_image(
        &args.source,
        &args.output,
        &MkImageOptions {
            digest_store: args.digest_store,
            threads: args.threads.unwrap_or_else(default_thread_count),
            normalize: args.normalize,
            mtime: args.mtime,
        },
    )?;
    if args.print_digest {
        println!("{}", digest.to_hex());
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

fn export_trust_key_best_effort(cas: &Path, key_id: &str, pub_b64: &str) -> Option<PathBuf> {
    let trust_dir = cas.join(DEFAULT_TRUST_DIR_NAME);
    let dest = trust_dir.join(key_id);
    if let Err(e) = fs::create_dir_all(&trust_dir)
        .and_then(|()| write_atomic_mode(&dest, format!("{pub_b64}\n").as_bytes(), 0o644).map_err(|e| std::io::Error::other(e.to_string())))
    {
        eprintln!("cfs: warning: could not export trust key {}: {e}", dest.display());
        return None;
    }
    Some(dest)
}

fn run_keygen(cas: &Path, args: KeygenArgs) -> Result<()> {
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
    let key_id = ed25519_key_id_from_b64(&pub_b64)?;
    let trust_path = export_trust_key_best_effort(cas, &key_id, &pub_b64);
    println!("private: {}", priv_path.display());
    println!("public:  {}", pub_path.display());
    println!("key_id:  {key_id}");
    if let Some(tp) = trust_path {
        println!("trust:   {}", tp.display());
    }
    println!(
        "config:  sign_keys = {} (default; or set in ~/.config/cfs/signer.conf)",
        dir.display()
    );
    Ok(())
}

fn merged_ssh_cmd(cli_cmd: Option<&str>) -> Option<String> {
    cli_cmd
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn run_serve(cas: PathBuf, user_mode: bool, args: ServeArgs) -> Result<()> {
    let cfg = CfsConfig::load_for_mode(&cas, user_mode)?;
    let unverified_mode = resolve_unverified(args.verify, args.unverified, &cfg, user_mode)?;
    let skip_verity = unverified_mode || user_mode;
    let skip_hash = user_mode && unverified_mode;
    let verify = if unverified_mode {
        VerifyConfig::default()
    } else {
        VerifyConfig::for_dir(resolve_trust_dir_for_mode(&cas, user_mode))
    };
    let opts = ServeOptions {
        cas,
        require_verity: false,
        verify_existing: false,
        unverified: skip_verity,
        skip_hash,
        verify,
    };

    if args.receive {
        let report = serve_receive_stdio(opts)?;
        eprintln!(
            "receive: ref={:?} digest={} required={} transferred={} bytes={} sigs={}",
            report.ref_name,
            report.erofs_digest,
            report.objects_required,
            report.objects_transferred,
            report.bytes_transferred,
            report.sidecars_transferred
        );
        return Ok(());
    }
    serve_stdio(opts)
}

fn exec_cfs_oci_pull(args: &PullArgs) -> Result<()> {
    ensure!(
        args.remote_cmd.is_none(),
        "--remote-cmd is not supported with OCI remotes"
    );
    ensure!(
        args.ssh_cmd.is_none(),
        "--ssh is not supported with OCI remotes"
    );

    let bin = find_cfs_oci_bin();
    let mut cmd = Command::new(&bin);
    cmd.arg("pull");
    if let Some(ref dest) = args.dest_image {
        cmd.args(["--dest-image", dest]);
    }
    if let Some(ref native_dir) = args.native_dir {
        cmd.arg("--native").arg(native_dir);
    }
    if let Some(ref remote) = args.remote {
        cmd.args(["--remote", remote]);
    }
    if args.unverified {
        cmd.arg("--unverified");
    }
    if args.verify {
        cmd.arg("--verify");
    }
    if args.next {
        cmd.arg("--next");
    }
    cmd.arg("--");
    cmd.args(&args.targets);

    let err = cmd.exec();
    Err(err).with_context(|| {
        format!(
            "exec {} for OCI remote (install `cfs-oci` beside `cfs` or on PATH)",
            bin.display()
        )
    })
}

fn run_pull(cas: PathBuf, user_mode: bool, args: PullArgs) -> Result<()> {
    let cfg = CfsConfig::load_for_mode(&cas, user_mode)?;
    let ssh_cmd = merged_ssh_cmd(args.ssh_cmd.as_deref());
    let explicit_remote = args.remote.as_deref();
    let default_remote = explicit_remote
        .map(str::to_owned)
        .or_else(|| env_string(&["CFS_REMOTE"]))
        .or_else(|| cfg.remote.clone());
    if should_delegate_to_oci(&args.targets, explicit_remote, default_remote.as_deref()) {
        return exec_cfs_oci_pull(&args);
    }

    let mut parsed_targets = Vec::with_capacity(args.targets.len());
    for spec in &args.targets {
        let (target, image) = split_target_spec(
            spec,
            explicit_remote,
            default_remote.as_deref(),
            args.remote_cmd.clone(),
        )?;
        parsed_targets.push((target.with_ssh_cmd(ssh_cmd.clone()), image));
    }

    let default_unverified = user_mode
        && parsed_targets
            .iter()
            .all(|(target, _)| target.is_authenticated_transport());
    let unverified_mode = resolve_unverified(args.verify, args.unverified, &cfg, default_unverified)?;
    let skip_verity = unverified_mode || user_mode;
    let skip_hash = user_mode && unverified_mode;
    let verify = if unverified_mode {
        VerifyConfig::default()
    } else {
        VerifyConfig::for_dir(resolve_trust_dir_for_mode(&cas, user_mode))
    };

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
        require_verity: false,
        verify_existing: false,
        unverified: skip_verity,
        skip_hash,
        verify,
    };

    let cas_for_cfg = opts.cas.clone();
    let report = if parsed_targets.len() > 1 {
        pull_multi(primary_target, &parsed_targets[1..], &opts)?
    } else {
        pull(primary_target, &opts)?
    };
    let _ = ensure_default_config_for_mode(
        &cas_for_cfg,
        user_mode,
        &InitConfigOverrides::default(),
    )?;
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

fn run_push(cas: PathBuf, user_mode: bool, args: PushArgs) -> Result<()> {
    let signer_cfg = SignerConfig::load()?;
    let worker_cfg = CfsConfig::load_for_mode(&cas, user_mode)?;
    let ssh_cmd = merged_ssh_cmd(args.ssh_cmd.as_deref());
    let explicit_remote = args.remote.as_deref();
    let default_remote = explicit_remote
        .map(str::to_owned)
        .or_else(|| env_string(&["CFS_REMOTE"]))
        .or_else(|| signer_cfg.remote.clone())
        .or_else(|| worker_cfg.remote.clone());

    let (target, raw_image) = split_target_spec(
        &args.target,
        explicit_remote,
        default_remote.as_deref(),
        args.remote_cmd,
    )?;
    let target = target.with_ssh_cmd(ssh_cmd);

    let store = CasStore::open_existing(&cas)?;
    let resolved_image = store
        .resolve_ref_name(&raw_image)?
        .unwrap_or_else(|| normalize_ref_name(&raw_image));
    let dest_image = args.dest_image.map(|d| normalize_ref_name(&d));
    let unverified = resolve_unverified(false, args.unverified, &worker_cfg, false)?;

    let report = push(
        &target,
        &PushOptions {
            cas,
            image: resolved_image,
            dest_image,
            unverified,
        },
    )?;
    println!(
        "push: ref={:?} digest={} required={} transferred={} bytes={} sigs={}",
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
    let signer_cfg = SignerConfig::load()?;
    let explicit_dir = args.sign_keys.or(signer_cfg.sign_keys);
    let sign_keys_dir = if let Some(dir) = explicit_dir {
        Some(dir)
    } else if let Some(dir) = default_sign_keys_dir() {
        Some(dir)
    } else {
        let dir = default_keygen_dir()?;
        let priv_path = dir.join("image_key.raw");
        let pub_path = dir.join("image_key.pub");
        let pub_b64 = generate_ed25519_keypair(&priv_path, &pub_path)?;
        let key_id = ed25519_key_id_from_b64(&pub_b64)?;
        let trust_path = export_trust_key_best_effort(&cas, &key_id, &pub_b64);
        println!("generated: {} (key_id={})", priv_path.display(), key_id);
        if let Some(tp) = trust_path {
            println!("trust:     {}", tp.display());
        }
        Some(dir)
    };

    let sign_opts = SignOptions {
        sign_keys_dir,
        rsa_key: None,
        rsa_cert: None,
        ed25519_key: None,
        replace_sigs: true,
    };
    let report = sign_ref_in_cas(&cas, &args.target, &sign_opts)?;
    let sig_names: Vec<String> = report
        .written_sidecars
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    println!(
        "sign: image={:?} digest={} sigs=[{}]",
        report.image_path,
        report.erofs_digest,
        sig_names.join(", ")
    );
    Ok(())
}

fn run_verify(cas: PathBuf, user_mode: bool, args: VerifyCmdArgs) -> Result<()> {
    let vcfg = VerifyConfig::for_dir(resolve_trust_dir_for_mode(&cas, user_mode));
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
        "verify: ok ref={:?} digest={} sigs={}",
        label,
        hex::encode(bundle.digest),
        bundle.sidecars.len()
    );
    Ok(())
}

fn resolve_runtime_policy(
    restricted: bool,
    unverified: bool,
) -> Result<(PathBuf, VerifyConfig, bool)> {
    if restricted {
        ensure!(!unverified, "--unverified is disallowed with --restricted");

        let cas = PathBuf::from(DEFAULT_CAS_DIR);
        let verify = resolve_restricted_verify_config(&cas);
        Ok((cas, verify, true))
    } else {
        let resolved = resolve_cas();
        let cas = resolved.path;
        let cfg = CfsConfig::load_for_mode(&cas, resolved.user_mode)?;
        let unverified_mode = resolve_unverified(false, unverified, &cfg, false)?;
        let verify = if unverified_mode {
            VerifyConfig::default()
        } else {
            VerifyConfig::for_dir(resolve_trust_dir(&cas))
        };
        let require_verity = !unverified_mode;
        Ok((cas, verify, require_verity))
    }
}

fn run_mount(args: MountArgs) -> Result<()> {
    if args.restricted {
        ensure!(
            args.mountpoint.is_none(),
            "custom mountpoint is disallowed with --restricted"
        );
    }
    let _ = validate_mount_name(&args.name)?;
    let (cas, verify, require_verity) =
        resolve_runtime_policy(args.restricted, args.unverified)?;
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
            "mount" | "umount" | "switch" | "rollback" | "promote"
        ) =>
        {
            bail!("ctl `{verb}` requires a target ref argument");
        }
        [name] => Ok(CtlAction::Mount(name.clone())),
        [verb, target] => match verb.as_str() {
            "mount" => Ok(CtlAction::Mount(target.clone())),
            "umount" => Ok(CtlAction::Umount(target.clone())),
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

fn run_ctl(args: CtlArgs) -> Result<()> {
    let action = parse_ctl_action(&args.args)?;
    match action {
        CtlAction::Umount(name) => {
            let _ = validate_mount_name(&name)?;
            let mp = umount_image(&name, true, false)?;
            println!("umount: mountpoint={:?}", mp);
            Ok(())
        }
        action => {
            let (cas, verify, require_verity) = resolve_runtime_policy(true, false)?;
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

fn run_slot(args: SlotArgs) -> Result<()> {
    match args.command {
        SlotSubcommand::Status(a) => {
            let cas = resolve_cas().path;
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
                resolve_runtime_policy(a.restricted, a.unverified)?;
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
                resolve_runtime_policy(a.restricted, a.unverified)?;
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
                resolve_runtime_policy(a.restricted, a.unverified)?;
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
                resolve_runtime_policy(a.restricted, a.unverified)?;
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

fn run_umount(args: UmountArgs) -> Result<()> {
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
                "detached signature {:?} exceeds MAX_SIDECAR_SIZE",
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
            split_target_spec("ssh://host/app", None, None, None).unwrap(),
            (
                RemoteTarget::Ssh {
                    destination: "host".into(),
                    port: None,
                    remote_cmd: None,
                    ssh_cmd: None,
                },
                "app.cfs".into(),
            )
        );
        assert_eq!(
            split_target_spec("ssh://cfs@host:15022/app", None, None, None).unwrap(),
            (
                RemoteTarget::Ssh {
                    destination: "cfs@host".into(),
                    port: Some(15022),
                    remote_cmd: None,
                    ssh_cmd: None,
                },
                "app.cfs".into(),
            )
        );
        assert_eq!(
            split_target_spec("tcp://127.0.0.1:4567/app", None, None, None).unwrap(),
            (RemoteTarget::Tcp("127.0.0.1:4567".into()), "app.cfs".into())
        );
        assert_eq!(
            split_target_spec("builder.example/app", None, None, None).unwrap(),
            (
                RemoteTarget::Ssh {
                    destination: "builder.example".into(),
                    port: None,
                    remote_cmd: None,
                    ssh_cmd: None,
                },
                "app.cfs".into(),
            )
        );
        assert_eq!(
            split_target_spec("signer:costinm/ssh-mesh/ssh-mesh-2", None, None, None).unwrap(),
            (
                RemoteTarget::Ssh {
                    destination: "signer".into(),
                    port: None,
                    remote_cmd: None,
                    ssh_cmd: None,
                },
                "costinm/ssh-mesh/ssh-mesh-2.cfs".into(),
            )
        );
        assert_eq!(
            split_target_spec("costinm/ssh-mesh/ssh-mesh-2", None, Some("signer"), None).unwrap(),
            (
                RemoteTarget::Ssh {
                    destination: "signer".into(),
                    port: None,
                    remote_cmd: None,
                    ssh_cmd: None,
                },
                "costinm/ssh-mesh/ssh-mesh-2.cfs".into(),
            )
        );
        assert_eq!(
            split_target_spec("builder/app", None, Some("signer"), None).unwrap(),
            (
                RemoteTarget::Ssh {
                    destination: "builder".into(),
                    port: None,
                    remote_cmd: None,
                    ssh_cmd: None,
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
        assert!(parse_ctl_action(&s(&["unmount", "app"])).is_err());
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
        assert!(parse_ctl_action(&s(&["--unverified", "app"])).is_err());
        assert!(parse_ctl_action(&s(&["mount", "-v"])).is_err());
        assert!(parse_ctl_action(&s(&["mount-all", "extra"])).is_err());
        assert!(parse_ctl_action(&s(&["bogus", "app"])).is_err());
    }
}
