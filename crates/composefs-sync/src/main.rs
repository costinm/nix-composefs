//! Standalone serverless sync CLI for composefs images and CAS objects (zero OpenSSL).

use std::net::{SocketAddr, TcpListener};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{ArgAction, Args, Parser, Subcommand};

use composefs_sync::activate::{prepare_listener_fd, serve_listeners, take_activated_listeners};
use composefs_sync::verify::VerifyConfig;
use composefs_sync::{pull, push, serve_stdio, PullOptions, PushOptions, RemoteTarget, ServeOptions};

#[derive(Parser)]
#[command(
    name = "composefs-sync",
    version,
    about = "Serverless, OpenSSL-free sync for composefs EROFS images and CAS objects"
)]
struct Cli {
    /// Composefs repository root.
    #[arg(long, visible_alias = "repo", default_value = "/z/composefs", global = true)]
    cas: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Serve composefs CAS refs and objects over stdio, Unix/TCP sockets, or socket activation.
    Serve(ServeArgs),
    /// Pull a composefs image ref, sidecars, and missing CAS objects from a remote peer.
    Pull(PullArgs),
    /// Push a composefs image ref, sidecars, and missing CAS objects to a remote peer.
    Push(PushArgs),
}

#[derive(Args, Default)]
struct VerifyArgs {
    /// Base64-encoded 32-byte Ed25519 public key (verifies `.sig`, matches `INITOS_PUB_KEY`).
    #[arg(long, value_name = "BASE64")]
    pub_key: Option<String>,

    /// Verify `.<key-id>.db.sig` against X.509 RSA certificates in UEFI `db`.
    #[arg(long)]
    verify_db: bool,

    /// EFI variables directory used with `--verify-db` or `--verify-initos`.
    #[arg(long, value_name = "DIR")]
    efi_path: Option<PathBuf>,

    /// X.509 certificate file (DER or PEM) to verify `.<key-id>.db.sig` or `.db.sig`.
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

impl From<VerifyArgs> for VerifyConfig {
    fn from(args: VerifyArgs) -> Self {
        let initos_bin = args
            .initos_bin
            .or_else(|| args.verify_initos.then(|| PathBuf::from("initos")));
        Self {
            pub_key_b64: args.pub_key,
            verify_db: args.verify_db,
            efi_path: args.efi_path,
            certs: args.certs,
            initos_bin,
            verify_cmd: args.verify_cmd,
        }
    }
}

#[derive(Args)]
struct ServeArgs {
    /// Reject push mutations (REQ_STAGE_REF / REQ_PUT_OBJECTS).
    #[arg(long)]
    read_only: bool,

    /// Require kernel fs-verity to be supported and enabled on every CAS object.
    #[arg(long)]
    require_verity: bool,

    /// Re-hash existing CAS objects in userspace when kernel fs-verity is unsupported.
    #[arg(long)]
    verify_existing: bool,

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
    /// Remote peer (`ssh://[user@]host[:port]`, `[user@]host`, `unix://path`, or `tcp://host:port`).
    #[arg(value_name = "REMOTE", required_unless_present = "exec")]
    remote: Option<String>,

    /// Source image ref name under `<remote-cas>/images/refs/`.
    #[arg(long)]
    image: String,

    /// Local destination image ref name under `<cas>/images/refs/` (defaults to `--image`).
    #[arg(long)]
    dest_image: Option<String>,

    /// Remote CAS root passed to `composefs-sync serve` over SSH.
    #[arg(long, default_value = "/z/composefs")]
    remote_cas: PathBuf,

    /// Override the remote command executed over SSH.
    #[arg(long)]
    remote_cmd: Option<String>,

    /// Run an explicit local transport command (`/bin/sh -c <CMD>`) instead of SSH/socket.
    #[arg(long)]
    exec: Option<String>,

    /// Extra option passed to `ssh` (repeatable).
    #[arg(long = "ssh-opt", action = ArgAction::Append)]
    ssh_opts: Vec<String>,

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
    /// Remote peer (`ssh://[user@]host[:port]`, `[user@]host`, `unix://path`, or `tcp://host:port`).
    #[arg(value_name = "REMOTE", required_unless_present = "exec")]
    remote: Option<String>,

    /// Local image ref name under `<cas>/images/refs/`.
    #[arg(long)]
    image: String,

    /// Remote destination image ref name under `<remote-cas>/images/refs/` (defaults to `--image`).
    #[arg(long)]
    dest_image: Option<String>,

    /// Remote CAS root passed to `composefs-sync serve` over SSH.
    #[arg(long, default_value = "/z/composefs")]
    remote_cas: PathBuf,

    /// Override the remote command executed over SSH.
    #[arg(long)]
    remote_cmd: Option<String>,

    /// Run an explicit local transport command (`/bin/sh -c <CMD>`) instead of SSH/socket.
    #[arg(long)]
    exec: Option<String>,

    /// Extra option passed to `ssh` (repeatable).
    #[arg(long = "ssh-opt", action = ArgAction::Append)]
    ssh_opts: Vec<String>,

    /// Disable zstd stream compression for transferable objects.
    #[arg(long)]
    no_compress: bool,
}

fn main() -> ExitCode {
    if let Err(e) = run() {
        eprintln!("composefs-sync: {e:#}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Serve(args) => run_serve(cli.cas, args),
        Commands::Pull(args) => run_pull(cli.cas, args),
        Commands::Push(args) => run_push(cli.cas, args),
    }
}

fn run_serve(cas: PathBuf, args: ServeArgs) -> Result<()> {
    let opts = ServeOptions {
        cas,
        read_only: args.read_only,
        require_verity: args.require_verity,
        verify_existing: args.verify_existing,
        verify: args.verify.into(),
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

fn run_pull(cas: PathBuf, args: PullArgs) -> Result<()> {
    let target = RemoteTarget::parse(
        args.remote.as_deref(),
        args.exec.as_deref(),
        args.remote_cas,
        args.remote_cmd,
        args.ssh_opts,
    )?;
    let report = pull(
        &target,
        &PullOptions {
            cas,
            image: args.image,
            dest_image: args.dest_image,
            require_verity: args.require_verity,
            verify_existing: args.verify_existing,
            verify: args.verify.into(),
            compress: !args.no_compress,
        },
    )?;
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
    let target = RemoteTarget::parse(
        args.remote.as_deref(),
        args.exec.as_deref(),
        args.remote_cas,
        args.remote_cmd,
        args.ssh_opts,
    )?;
    let report = push(
        &target,
        &PushOptions {
            cas,
            image: args.image,
            dest_image: args.dest_image,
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
