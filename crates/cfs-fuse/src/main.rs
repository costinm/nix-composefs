//! Standalone CLI for unprivileged async FUSE mounts with `soft-verity` verification
//! (`cfs-fuse mount | umount | build-verity`).

#![forbid(unsafe_code)]

use std::fs::File;
use std::io::Read;
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{bail, ensure, Context, Result};
use cfs_9p::BufPool;
use cfs_cas::config::{resolve_cas, CfsConfig};
use cfs_cas::mount::resolve_basedir;
use cfs_cas::store::CasStore;
use cfs_cas::verify::{resolve_trust_dir_for_mode, resolve_unverified, verify_bundle, VerifyConfig};
use cfs_fuse::{
    build_verity_pack, mount_fusermount3, open_pack_source, serve_fuse_loop, unmount_fusermount3,
    AccessTracer, CfsFuseFs, FuseStats, LocalByteSource, LocalObjectProvider, PagedErofs,
    PreAdSource, ReadOnlyMmap, TraceConfig,
};
use clap::{Args, Parser, Subcommand};
use fs_verity::compute_verity_sha256;
use rustix::fs::{flock, fstat, open, FileType, FlockOperation, Mode, OFlags};
use rustix::process::{getegid, geteuid};
use soft_verity::{
    Digest32, DigestBytes, HashAlgorithm, MerkleBlockCache, VerifiedReader, DEFAULT_LG_BLOCKSIZE,
};

#[derive(Parser)]
#[command(
    name = "cfs-fuse",
    version,
    about = "Unprivileged async FUSE mount for composefs EROFS images with soft-verity"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Mount a composefs EROFS image read-only with block-level soft-verity verification
    Mount(MountArgs),
    /// Unmount a FUSE mountpoint via fusermount3
    Umount(UmountArgs),
    /// Pre-build a deterministic `.sverity` aux pack alongside an EROFS image
    BuildVerity(BuildVerityArgs),
}

#[derive(Args)]
struct MountArgs {
    /// CAS image ref (`app`, `app.cfs`), digest under `<cas>/images/`, or path to a `.cfs` file
    image: String,
    /// Target directory to mount on
    mountpoint: PathBuf,
    /// Override backing object directory (`<cas>/objects` or `--native` dir)
    #[arg(long)]
    basedir: Option<PathBuf>,
    /// Override path to the `.sverity` Merkle pack file
    #[arg(long)]
    verity_file: Option<PathBuf>,
    /// Force detached signature verification
    #[arg(long, conflicts_with = "unverified")]
    verify: bool,
    /// Skip detached signature verification (still enforces soft-verity block checks)
    #[arg(long)]
    unverified: bool,
    /// Override trusted public key directory
    #[arg(long)]
    trust_dir: Option<PathBuf>,
    /// Pin expected 64-hex `fsverity-sha256-12` digest of the EROFS image
    #[arg(long)]
    digest: Option<String>,
    /// Expose raw EROFS uid/gid instead of squashing to current euid/egid
    #[arg(long)]
    preserve_ids: bool,
    /// Use `pread` instead of `mmap` for `.cfs` and `.sverity`
    #[arg(long)]
    no_mmap: bool,
    /// Verified Merkle block cache budget in MiB (`0` disables cache)
    #[arg(long, default_value_t = 1)]
    cache_mb: usize,
    /// Print summary stats to stderr on unmount
    #[arg(long)]
    stats: bool,
    /// Write JSON stats to this file on unmount
    #[arg(long)]
    stats_out: Option<PathBuf>,
    /// Write ordered NDJSON open (and optional block/EROFS) trace to this file
    #[arg(long)]
    trace: Option<PathBuf>,
    /// Include per-read block events in `--trace`
    #[arg(long)]
    trace_blocks: bool,
    /// Include EROFS metadata block events in `--trace`
    #[arg(long)]
    trace_erofs: bool,
    /// Write ordered unique `<digest> <path>` prefetch list on unmount
    #[arg(long)]
    prefetch_out: Option<PathBuf>,
    /// Inherited writable fd signaled with `ready\n` after `FUSE_INIT`
    #[arg(long)]
    ready_fd: Option<i32>,
}

#[derive(Args)]
struct UmountArgs {
    /// Mounted directory path
    mountpoint: PathBuf,
    /// Lazy unmount (`fusermount3 -u -z`)
    #[arg(long, short = 'z')]
    lazy: bool,
}

#[derive(Args)]
struct BuildVerityArgs {
    /// CAS image ref, digest, or path to a `.cfs` file
    image: String,
    /// Override backing object directory
    #[arg(long)]
    basedir: Option<PathBuf>,
    /// Output `.sverity` path (default: `<image_path>.sverity` or `<cas>/cache/soft-verity/<digest>.sverity`)
    #[arg(short = 'o', long)]
    output: Option<PathBuf>,
}

struct ResolvedImage {
    erofs_path: PathBuf,
    erofs_file: File,
    erofs_digest: Digest32,
    erofs_len: u64,
    basedir: PathBuf,
    cas_root: Option<PathBuf>,
    is_standalone: bool,
    fsname: String,
}

fn parse_digest_hex(s: &str) -> Result<Digest32> {
    let raw = hex::decode(s).with_context(|| format!("invalid hex digest {s:?}"))?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| anyhow::anyhow!("expected 64-hex SHA-256 digest, got {s:?}"))?;
    Ok(arr)
}

fn default_user_cache_dir() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME").filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(xdg).join("cfs/soft-verity"));
    }
    std::env::var_os("HOME")
        .filter(|s| !s.is_empty())
        .map(|h| PathBuf::from(h).join(".cache/cfs/soft-verity"))
}

fn default_sverity_cache_path(img: &ResolvedImage) -> PathBuf {
    let hex_d = hex::encode(img.erofs_digest);
    if img.is_standalone {
        let sidecar = PathBuf::from(format!("{}.sverity", img.erofs_path.display()));
        if sidecar.is_file() {
            return sidecar;
        }
        if let Some(dir) = default_user_cache_dir() {
            return dir.join(format!("{hex_d}.sverity"));
        }
        return sidecar;
    }
    if let Some(cas) = &img.cas_root {
        let cas_dir = cas.join("cache/soft-verity");
        if std::fs::create_dir_all(&cas_dir).is_ok() {
            return cas_dir.join(format!("{hex_d}.sverity"));
        }
    }
    default_user_cache_dir()
        .unwrap_or_else(|| PathBuf::from("/tmp"))
        .join(format!("{hex_d}.sverity"))
}

fn resolve_image_and_verify(
    image: &str,
    basedir_override: Option<&Path>,
    cli_verify: bool,
    cli_unverified: bool,
    trust_dir_override: Option<&Path>,
    expected_digest_hex: Option<&str>,
    enforce_sig_policy: bool,
) -> Result<ResolvedImage> {
    let resolved_cas = resolve_cas();
    let cfg = CfsConfig::default();
    let verify_cfg = if !enforce_sig_policy {
        VerifyConfig::default()
    } else if let Some(td) = trust_dir_override {
        VerifyConfig::for_dir(td)
    } else {
        let default_unverified = resolved_cas.user_mode;
        if resolve_unverified(cli_verify, cli_unverified, &cfg, default_unverified)? {
            VerifyConfig::default()
        } else {
            VerifyConfig::for_dir(resolve_trust_dir_for_mode(
                &resolved_cas.path,
                resolved_cas.user_mode,
            ))
        }
    };

    let candidate = Path::new(image);
    if candidate.is_file() {
        let mut file =
            File::open(candidate).with_context(|| format!("opening EROFS image {candidate:?}"))?;
        let st = fstat(&file)?;
        ensure!(
            FileType::from_raw_mode(st.st_mode) == FileType::RegularFile,
            "image {candidate:?} is not a regular file"
        );
        let len = u64::try_from(st.st_size).context("negative EROFS file size")?;
        let mut bytes = Vec::with_capacity(len as usize);
        file.read_to_end(&mut bytes)?;
        let digest = compute_verity_sha256(&bytes);
        if let Some(exp_hex) = expected_digest_hex {
            let exp = parse_digest_hex(exp_hex)?;
            ensure!(
                digest == exp,
                "EROFS digest mismatch: expected {}, got {}",
                hex::encode(exp),
                hex::encode(digest)
            );
        }
        if verify_cfg.is_enabled() {
            bail!(
                "standalone file {:?} cannot verify detached signatures automatically; pass --unverified (or mount via CAS ref)",
                candidate
            );
        }
        let basedir = match basedir_override {
            Some(b) => b.to_path_buf(),
            None => resolved_cas.path.join("objects"),
        };
        let fsname = candidate
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("image")
            .to_owned();
        return Ok(ResolvedImage {
            erofs_path: candidate.canonicalize().unwrap_or_else(|_| candidate.to_path_buf()),
            erofs_file: file,
            erofs_digest: digest,
            erofs_len: len,
            basedir,
            cas_root: None,
            is_standalone: true,
            fsname,
        });
    }

    let store = CasStore::open_existing(&resolved_cas.path)?;
    let opened = store
        .open_ref_bundle(image)?
        .with_context(|| format!("composefs ref {image:?} not found under {:?}", store.root()))?;
    if let Some(exp_hex) = expected_digest_hex {
        let exp = parse_digest_hex(exp_hex)?;
        ensure!(
            opened.bundle.digest == exp,
            "EROFS digest mismatch: expected {}, got {}",
            hex::encode(exp),
            hex::encode(opened.bundle.digest)
        );
    }
    if verify_cfg.is_enabled() {
        verify_bundle(&verify_cfg, &opened.bundle)?;
    }
    let basedir = match basedir_override {
        Some(b) => b.to_path_buf(),
        None => resolve_basedir(
            store.root(),
            &opened.resolved_ref,
            &opened.leaf_ref,
            &opened.bundle.erofs,
        )?,
    };
    let len = opened.bundle.erofs.len() as u64;
    Ok(ResolvedImage {
        erofs_path: opened.backing_path,
        erofs_file: opened.file,
        erofs_digest: opened.bundle.digest,
        erofs_len: len,
        basedir,
        cas_root: Some(store.root().to_path_buf()),
        is_standalone: false,
        fsname: opened.leaf_ref,
    })
}

fn open_basedir_fd(basedir: &Path) -> Result<OwnedFd> {
    open(
        basedir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening basedir {basedir:?}"))
}

fn cmd_build_verity(args: BuildVerityArgs) -> Result<()> {
    let img = resolve_image_and_verify(
        &args.image,
        args.basedir.as_deref(),
        false,
        true,
        None,
        None,
        false,
    )?;
    let out_path = match args.output {
        Some(p) => p,
        None if img.is_standalone => PathBuf::from(format!("{}.sverity", img.erofs_path.display())),
        None => default_sverity_cache_path(&img),
    };
    let mut file = File::open(&img.erofs_path)
        .with_context(|| format!("re-opening EROFS {:?}", img.erofs_path))?;
    let mut erofs_bytes = Vec::with_capacity(img.erofs_len as usize);
    file.read_to_end(&mut erofs_bytes)?;
    let basedir_fd = open_basedir_fd(&img.basedir)?;
    let report = build_verity_pack(
        &img.erofs_path,
        &erofs_bytes,
        img.erofs_digest,
        &basedir_fd,
        &out_path,
    )?;
    println!(
        "Built {}: digest={} objects_checked={} pack_entries={} pack_bytes={}",
        out_path.display(),
        report.erofs_digest,
        report.objects_checked,
        report.pack_entries,
        report.pack_bytes
    );
    Ok(())
}

async fn cmd_mount(args: MountArgs) -> Result<()> {
    let img = resolve_image_and_verify(
        &args.image,
        args.basedir.as_deref(),
        args.verify,
        args.unverified,
        args.trust_dir.as_deref(),
        args.digest.as_deref(),
        true,
    )?;
    let basedir_fd = open_basedir_fd(&img.basedir)?;

    // Acquire shared flock on the EROFS file so `cfs gc` pins the mounted image and its objects.
    flock(&img.erofs_file, FlockOperation::LockShared)
        .with_context(|| format!("acquiring shared flock on {:?}", img.erofs_path))?;

    let explicit_pack = args.verity_file.is_some();
    let pack_path = args
        .verity_file
        .clone()
        .unwrap_or_else(|| default_sverity_cache_path(&img));

    let pool = Arc::new(BufPool::new(256 * 1024, 48));

    let pack = if pack_path.is_file() {
        match open_pack_source(&pack_path, &img.erofs_digest, Arc::clone(&pool), args.no_mmap)
            .await
        {
            Ok(p) => p,
            Err(e) if !explicit_pack => {
                // Auto-cache corrupt/stale: rebuild atomically while verifying every digest.
                let mut f = File::open(&img.erofs_path)?;
                let mut erofs_bytes = Vec::with_capacity(img.erofs_len as usize);
                f.read_to_end(&mut erofs_bytes)?;
                build_verity_pack(
                    &img.erofs_path,
                    &erofs_bytes,
                    img.erofs_digest,
                    &basedir_fd,
                    &pack_path,
                )
                .with_context(|| format!("rebuilding invalid soft-verity cache {pack_path:?} ({e:#})"))?;
                open_pack_source(&pack_path, &img.erofs_digest, Arc::clone(&pool), args.no_mmap)
                    .await?
            }
            Err(e) => return Err(e),
        }
    } else {
        let mut f = File::open(&img.erofs_path)?;
        let mut erofs_bytes = Vec::with_capacity(img.erofs_len as usize);
        f.read_to_end(&mut erofs_bytes)?;
        build_verity_pack(
            &img.erofs_path,
            &erofs_bytes,
            img.erofs_digest,
            &basedir_fd,
            &pack_path,
        )?;
        open_pack_source(&pack_path, &img.erofs_digest, Arc::clone(&pool), args.no_mmap).await?
    };

    // Map (or pread) the EROFS image itself — zero full-file RAM copy!
    let erofs_fd: OwnedFd = img
        .erofs_file
        .try_clone()
        .context("cloning EROFS fd for mapping")?
        .into();
    let erofs_source = if args.no_mmap {
        LocalByteSource::PreAd(PreAdSource::new(erofs_fd, img.erofs_len))
    } else {
        let len_usize =
            usize::try_from(img.erofs_len).context("EROFS image exceeds address space")?;
        let map = ReadOnlyMmap::from_file(erofs_fd.as_fd(), len_usize, true)
            .with_context(|| format!("mapping EROFS image {:?}", img.erofs_path))?;
        LocalByteSource::Mmap(Arc::new(map))
    };

    let merkle_cache = (args.cache_mb > 0)
        .then(|| Arc::new(MerkleBlockCache::new(args.cache_mb * 1024 * 1024)));
    let provider = Arc::new(LocalObjectProvider::new(
        basedir_fd,
        pack.reader,
        pack.bytes,
        Arc::clone(&pool),
        merkle_cache.clone(),
    ));

    let erofs_merkle = provider
        .erofs_merkle_source(&img.erofs_digest, img.erofs_len)
        .await?;
    let verified_erofs = VerifiedReader::open(
        erofs_source,
        erofs_merkle,
        Arc::clone(&pool),
        HashAlgorithm::Sha256,
        DEFAULT_LG_BLOCKSIZE,
        DigestBytes::Sha256(img.erofs_digest),
        Some(img.erofs_len),
        merkle_cache,
    )
    .await
    .map_err(|e| anyhow::Error::new(e).context("anchoring EROFS image with soft-verity"))?;

    let stats = Arc::new(FuseStats::new());
    let trace_cfg = TraceConfig {
        trace_path: args.trace,
        trace_blocks: args.trace_blocks,
        trace_erofs: args.trace_erofs,
        prefetch_path: args.prefetch_out,
    };
    let tracer = AccessTracer::start(&trace_cfg, Arc::clone(&stats))?;

    let erofs = Arc::new(
        PagedErofs::open(
            verified_erofs,
            Arc::clone(&pool),
            Arc::clone(&stats),
            tracer.clone(),
        )
        .await?,
    );

    let squash_uid_gid = if args.preserve_ids {
        None
    } else {
        Some((geteuid().as_raw(), getegid().as_raw()))
    };

    let fs = CfsFuseFs::new(
        erofs,
        provider,
        pool,
        Arc::clone(&stats),
        tracer,
        squash_uid_gid,
        OwnedFd::from(img.erofs_file),
    );

    let fuse_fd = mount_fusermount3(&args.mountpoint, &img.fsname)?;
    // SAFETY: caller supplies an open inherited fd via --ready-fd. Wait — avoid `unsafe`!
    // We keep `main.rs` `#![forbid(unsafe_code)]`, so open `/proc/self/fd/<N>` safely?
    // Wait: opening `/proc/self/fd/<N>` duplicates it safely with ZERO unsafe!
    let ready_fd = match args.ready_fd {
        Some(n) => {
            ensure!(n >= 0, "invalid --ready-fd {n}");
            let path = format!("/proc/self/fd/{n}");
            let fd = open(&path, OFlags::WRONLY | OFlags::CLOEXEC, Mode::empty())
                .with_context(|| format!("opening --ready-fd via {path}"))?;
            Some(fd)
        }
        None => None,
    };

    let loop_res = serve_fuse_loop(fs, fuse_fd, ready_fd).await;

    if let Some(stats_path) = &args.stats_out {
        if let Some(parent) = stats_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(stats_path, stats.to_json_string())
            .with_context(|| format!("writing stats JSON to {stats_path:?}"))?;
    }
    if args.stats {
        eprintln!("{}", stats.to_summary_line());
    }

    loop_res
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let res = match cli.command {
        Commands::BuildVerity(args) => cmd_build_verity(args),
        Commands::Umount(args) => unmount_fusermount3(&args.mountpoint, args.lazy),
        Commands::Mount(args) => {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .context("starting Tokio runtime");
            rt.and_then(|rt| rt.block_on(cmd_mount(args)))
        }
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("cfs-fuse: {err:#}");
            ExitCode::FAILURE
        }
    }
}
