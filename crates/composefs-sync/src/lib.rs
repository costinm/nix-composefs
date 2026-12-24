//! Serverless, pure-Rust composefs image and CAS object synchronization.
//!
//! Designed to run over SSH stdio or xinetd/`mesh-init` `Accept = true`
//! stdin/stdout streams (or direct `unix://` / `tcp://` client connects) without
//! retaining long-lived daemons.

#![forbid(unsafe_code)]

pub mod proto;

pub use cfs_cas::{
    config, erofs, index, mount, native, sign, store, verify, PullOptions, SyncReport,
};

use std::collections::{BTreeSet, HashSet};
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{bail, ensure, Context, Result};

use self::erofs::collect_objects;
use self::proto::{
    RemoteRefEntry, ERR_DENIED, ERR_INVALID, ERR_NOT_FOUND, ERR_VERIFY_FAILED, MAX_BATCH_DIGESTS,
    MAX_CONTROL_FRAME, MAX_MISSING_DIGESTS, MSG_OBJ_MISSING, MSG_OBJ_START, MSG_STREAM_END,
    REQ_BYE, REQ_GET_OBJECTS, REQ_GET_REF, REQ_LIST_REFS, REQ_PUT_OBJECTS, REQ_STAGE_REF,
    RESP_ERROR, RESP_MISSING_OBJECTS, RESP_OK, RESP_REF_DATA, RESP_REF_LIST,
};
use self::store::{validate_ref_name, CasStore, ObjectWriteMode, RefBundle};
use self::verify::VerifyConfig;

/// Server configuration for `composefs-sync serve`.
#[derive(Debug, Clone)]
pub struct ServeOptions {
    pub cas: PathBuf,
    pub read_only: bool,
    pub require_verity: bool,
    pub verify_existing: bool,
    pub unverified: bool,
    /// Skip userspace `fsverity-sha256-12` hashing on incoming push objects and EROFS images
    /// (authenticated regular-user mode without `--verify`).
    pub skip_hash: bool,
    pub verify: VerifyConfig,
}

impl ServeOptions {
    /// Resolve the object write/verification mode for this server.
    pub fn write_mode(&self) -> ObjectWriteMode {
        if self.skip_hash {
            ObjectWriteMode::Unchecked
        } else if self.unverified {
            ObjectWriteMode::VerifyDigestOnly
        } else {
            ObjectWriteMode::SealVerity {
                require_verity: self.require_verity,
            }
        }
    }
}

/// Client configuration for `composefs-sync push`.
#[derive(Debug, Clone)]
pub struct PushOptions {
    pub cas: PathBuf,
    pub image: String,
    pub dest_image: Option<String>,
    pub unverified: bool,
}

/// Stream one `CFSSYNC1` object payload into `store`, applying `mode`
/// (optional digest verification and kernel `fs-verity`), and publish into `objects/xx/<62-hex>`.
pub fn write_verified_object(
    store: &CasStore,
    expected: &[u8; 32],
    size: u64,
    encoding: u8,
    reader: &mut impl Read,
    mode: ObjectWriteMode,
) -> Result<bool> {
    store.write_verified_object_with(expected, mode, |writer| {
        proto::recv_object_payload(reader, encoding, size, writer)
    })
}

/// Transport target for `pull`, `push`, and `ls`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteTarget {
    Unix(PathBuf),
    Mux {
        path: PathBuf,
        remote_cmd: Option<String>,
        mesh_cmd: Option<String>,
    },
    Tcp(String),
    Ssh {
        destination: String,
        port: Option<u16>,
        remote_cmd: Option<String>,
        ssh_cmd: Option<String>,
    },
}

impl RemoteTarget {
    /// Parse a remote target specification (`ssh://...`, `mux://...`, `unix://...`,
    /// `tcp://...`, `/path`, or `[user@]host`).
    pub fn parse(remote: Option<&str>, remote_cmd: Option<String>) -> Result<Self> {
        let remote = remote.context("a remote target is required")?;
        if let Some(path) = remote.strip_prefix("unix://") {
            ensure!(!path.is_empty(), "empty unix:// socket path");
            return Ok(Self::Unix(PathBuf::from(path)));
        }
        if let Some(path) = remote.strip_prefix("mux://") {
            ensure!(!path.is_empty(), "empty mux:// socket path");
            return Ok(Self::Mux {
                path: PathBuf::from(path),
                remote_cmd,
                mesh_cmd: None,
            });
        }
        if remote.starts_with('/') || remote.starts_with("./") || remote.starts_with("../") {
            return Ok(Self::Unix(PathBuf::from(remote)));
        }
        if let Some(addr) = remote.strip_prefix("tcp://") {
            ensure!(!addr.is_empty(), "empty tcp:// address");
            return Ok(Self::Tcp(addr.to_owned()));
        }
        if let Some(spec) = remote.strip_prefix("ssh://") {
            ensure!(!spec.is_empty(), "empty ssh:// target");
            ensure!(
                !spec.contains('/'),
                "ssh:// URI must not contain a path (use --remote-cmd instead): {remote:?}"
            );
            let (destination, port) = parse_ssh_authority(spec)?;
            return Ok(Self::Ssh {
                destination,
                port,
                remote_cmd,
                ssh_cmd: None,
            });
        }
        Ok(Self::Ssh {
            destination: remote.to_owned(),
            port: None,
            remote_cmd,
            ssh_cmd: None,
        })
    }

    /// Override the outer transport command for `Ssh` (`ssh`) or `Mux` (`mesh`).
    pub fn with_ssh_cmd(mut self, cmd: Option<String>) -> Self {
        match &mut self {
            Self::Ssh { ssh_cmd, .. } => *ssh_cmd = cmd,
            Self::Mux { mesh_cmd, .. } => *mesh_cmd = cmd,
            Self::Unix(_) | Self::Tcp(_) => {}
        }
        self
    }

    /// True for authenticated/local transports (`ssh://`, `mux://`, `unix://`),
    /// false for raw unauthenticated `tcp://`.
    pub fn is_authenticated_transport(&self) -> bool {
        !matches!(self, RemoteTarget::Tcp(_))
    }
}

fn parse_ssh_authority(spec: &str) -> Result<(String, Option<u16>)> {
    let (user_prefix, host_port) = match spec.rsplit_once('@') {
        Some((user, rest)) => {
            ensure!(!user.is_empty(), "empty user in ssh:// target {spec:?}");
            (Some(user), rest)
        }
        None => (None, spec),
    };
    let (host, port) = if let Some(rest) = host_port.strip_prefix('[') {
        let (addr, tail) = rest
            .split_once(']')
            .with_context(|| format!("unclosed IPv6 bracket in {spec:?}"))?;
        let port = if tail.is_empty() {
            None
        } else if let Some(p) = tail.strip_prefix(':') {
            Some(
                p.parse::<u16>()
                    .with_context(|| format!("invalid port in {spec:?}"))?,
            )
        } else {
            bail!("unexpected suffix {tail:?} in {spec:?}");
        };
        (addr, port)
    } else if let Some((h, p)) = host_port.split_once(':') {
        let port = p
            .parse::<u16>()
            .with_context(|| format!("invalid port in {spec:?}"))?;
        (h, Some(port))
    } else {
        (host_port, None)
    };
    ensure!(!host.is_empty(), "empty host in ssh:// target {spec:?}");
    let destination = match user_prefix {
        Some(user) => format!("{user}@{host}"),
        None => host.to_owned(),
    };
    Ok((destination, port))
}

fn build_remote_serve_cmd(
    remote_cmd: Option<&str>,
    remote_allow_push: bool,
    remote_unsigned: bool,
) -> String {
    if let Some(cmd) = remote_cmd {
        return cmd.to_owned();
    }
    let mut prog = String::from("cfs serve");
    if remote_allow_push {
        prog.push_str(" --allow-push");
    }
    if remote_unsigned {
        prog.push_str(" --unverified");
    }
    prog
}

fn connect_and_run<T>(
    target: &RemoteTarget,
    remote_allow_push: bool,
    remote_unsigned: bool,
    f: impl FnOnce(&mut dyn Read, &mut dyn Write) -> Result<T>,
) -> Result<T> {
    match target {
        RemoteTarget::Ssh {
            destination,
            port,
            remote_cmd,
            ssh_cmd,
        } => {
            let remote_prog =
                build_remote_serve_cmd(remote_cmd.as_deref(), remote_allow_push, remote_unsigned);
            let raw_cmd = ssh_cmd.as_deref().unwrap_or("ssh");
            let words = crate::config::split_words(raw_cmd);
            ensure!(!words.is_empty(), "empty --ssh command");
            let mut cmd = Command::new(&words[0]);
            cmd.args(&words[1..]);
            if let Some(p) = port {
                cmd.arg("-p").arg(p.to_string());
            }
            cmd.arg("--")
                .arg(destination)
                .arg(&remote_prog)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit());
            let child = cmd
                .spawn()
                .with_context(|| format!("spawning {} to {destination}", words[0]))?;
            run_child_stdio(child, f, &words[0])
        }
        RemoteTarget::Mux {
            path,
            remote_cmd,
            mesh_cmd,
        } => {
            let remote_prog =
                build_remote_serve_cmd(remote_cmd.as_deref(), remote_allow_push, remote_unsigned);
            let raw_cmd = mesh_cmd.as_deref().unwrap_or("mesh");
            let words = crate::config::split_words(raw_cmd);
            ensure!(!words.is_empty(), "empty mesh command");
            let mux_uri = format!("mux://{}", path.display());
            let mut cmd = Command::new(&words[0]);
            cmd.args(&words[1..])
                .arg(&mux_uri)
                .arg(&remote_prog)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit());
            let child = cmd
                .spawn()
                .with_context(|| format!("spawning {} for {mux_uri}", words[0]))?;
            run_child_stdio(child, f, &words[0])
        }
        RemoteTarget::Unix(path) => {
            let stream = UnixStream::connect(path)
                .with_context(|| format!("connecting to unix socket {:?}", path))?;
            let writer_stream = stream
                .try_clone()
                .context("cloning unix stream for writing")?;
            let mut r = BufReader::new(stream);
            let mut w = BufWriter::new(writer_stream);
            f(&mut r, &mut w)
        }
        RemoteTarget::Tcp(addr) => {
            let stream = TcpStream::connect(addr)
                .with_context(|| format!("connecting to tcp address {addr:?}"))?;
            let _ = stream.set_nodelay(true);
            let writer_stream = stream
                .try_clone()
                .context("cloning tcp stream for writing")?;
            let mut r = BufReader::new(stream);
            let mut w = BufWriter::new(writer_stream);
            f(&mut r, &mut w)
        }
    }
}

fn run_child_stdio<T>(
    mut child: std::process::Child,
    f: impl FnOnce(&mut dyn Read, &mut dyn Write) -> Result<T>,
    label: &str,
) -> Result<T> {
    let stdin = child.stdin.take().expect("piped stdin");
    let stdout = child.stdout.take().expect("piped stdout");
    let res = {
        let mut r = BufReader::new(stdout);
        let mut w = BufWriter::new(stdin);
        f(&mut r, &mut w)
    };
    let status = child
        .wait()
        .with_context(|| format!("waiting for {label} exit"))?;
    match res {
        Ok(val) => {
            ensure!(status.success(), "{label} failed with {status}");
            Ok(val)
        }
        Err(err) => {
            if !status.success() {
                Err(err).with_context(|| format!("{label} exited with {status}"))
            } else {
                Err(err)
            }
        }
    }
}

fn recv_ref_bundle(
    mut r: impl Read,
    mut w: impl Write,
    image: &str,
    verify_digest: bool,
) -> Result<RefBundle> {
    let req = proto::encode_get_ref(image)?;
    proto::write_frame(&mut w, REQ_GET_REF, &req)?;
    w.flush()?;

    match proto::read_frame(&mut r, MAX_CONTROL_FRAME)? {
        Some((RESP_REF_DATA, payload)) => {
            RefBundle::from_payload_with_verify(proto::decode_ref_data(&payload)?, verify_digest)
        }
        Some((RESP_ERROR, payload)) => {
            let (code, msg) = proto::decode_error(&payload)?;
            bail!("remote error ({code}): {msg}");
        }
        Some((other, _)) => bail!("unexpected response frame 0x{other:02x} to REQ_GET_REF"),
        None => bail!("unexpected EOF waiting for RESP_REF_DATA"),
    }
}

/// List available composefs refs on a remote `cfs-sync serve` peer.
pub fn list_refs(target: &RemoteTarget, prefix: Option<&str>) -> Result<Vec<RemoteRefEntry>> {
    if let Some(p) = prefix {
        ensure!(!p.is_empty(), "ref prefix cannot be empty");
        validate_ref_name(p)?;
    }
    let req_payload = proto::encode_list_refs_req(prefix)?;
    connect_and_run(target, false, false, |mut r, mut w| {
        let _neg = proto::client_handshake(&mut r, &mut w)?;
        proto::write_frame(&mut w, REQ_LIST_REFS, &req_payload)?;
        w.flush()?;
        let list = match proto::read_frame(&mut r, MAX_CONTROL_FRAME)? {
            Some((RESP_REF_LIST, payload)) => proto::decode_ref_list(&payload)?,
            Some((RESP_ERROR, payload)) => {
                let (code, msg) = proto::decode_error(&payload)?;
                bail!("remote error ({code}): {msg}");
            }
            Some((other, _)) => bail!("unexpected response frame 0x{other:02x} to REQ_LIST_REFS"),
            None => bail!("unexpected EOF waiting for RESP_REF_LIST"),
        };
        let _ = proto::write_frame(&mut w, REQ_BYE, &[]);
        let _ = w.flush();
        Ok(list)
    })
}

/// Fetch ONLY the EROFS image + sidecars from `target` without pulling objects or mutating CAS.
pub fn fetch_ref_bundle(target: &RemoteTarget, image: &str) -> Result<RefBundle> {
    validate_ref_name(image)?;
    connect_and_run(target, false, false, |mut r, mut w| {
        let _neg = proto::client_handshake(&mut r, &mut w)?;
        let bundle = recv_ref_bundle(&mut r, &mut w, image, true)?;
        let _ = proto::write_frame(&mut w, REQ_BYE, &[]);
        let _ = w.flush();
        Ok(bundle)
    })
}

/// Pull an image ref after verifying all `secondary` builders produce identical signed EROFS digests.
pub fn pull_multi(
    primary: &RemoteTarget,
    secondary: &[(RemoteTarget, String)],
    opts: &PullOptions,
) -> Result<SyncReport> {
    let mut expected: Option<[u8; 32]> = None;
    for (sec_target, sec_image) in secondary {
        let sec_bundle = fetch_ref_bundle(sec_target, sec_image)?;
        if opts.verify.is_enabled() {
            verify::verify_bundle(&opts.verify, &sec_bundle)?;
        }
        match expected {
            None => expected = Some(sec_bundle.digest),
            Some(prev) => ensure!(
                sec_bundle.digest == prev,
                "EROFS digest mismatch across builders for {sec_image}: expected {}, got {}",
                hex::encode(prev),
                hex::encode(sec_bundle.digest)
            ),
        }
    }
    pull_with_expected(primary, opts, expected)
}

/// Pull a composefs image ref, its sidecars, and missing CAS objects from `target`.
pub fn pull(target: &RemoteTarget, opts: &PullOptions) -> Result<SyncReport> {
    pull_with_expected(target, opts, None)
}

fn pull_with_expected(
    target: &RemoteTarget,
    opts: &PullOptions,
    expected_digest: Option<[u8; 32]>,
) -> Result<SyncReport> {
    ensure!(
        !(opts.unverified && opts.require_verity),
        "--unverified and --require-verity cannot be used together"
    );
    ensure!(
        !(opts.skip_hash && (opts.require_verity || opts.verify.is_enabled())),
        "skip_hash cannot be combined with require_verity or signature verification"
    );
    let write_mode = opts.write_mode();
    let verify_erofs = write_mode.verify_digest() || expected_digest.is_some();
    validate_ref_name(&opts.image)?;
    let dest_ref = opts.dest_image.as_deref().unwrap_or(&opts.image);
    validate_ref_name(dest_ref)?;

    connect_and_run(target, false, false, |mut r, mut w| {
        let _neg = proto::client_handshake(&mut r, &mut w)?;
        let bundle = recv_ref_bundle(&mut r, &mut w, &opts.image, verify_erofs)?;

        if let Some(expected) = expected_digest {
            ensure!(
                bundle.digest == expected,
                "EROFS digest mismatch across builders: expected {}, got {}",
                hex::encode(expected),
                hex::encode(bundle.digest)
            );
        }

        if opts.verify.is_enabled() {
            verify::verify_bundle(&opts.verify, &bundle)?;
        }

        let store = CasStore::open_or_create(&opts.cas)?;
        let _cas_lock = store.lock_shared()?;

        let (objects_required, objects_transferred, bytes_transferred) =
            if let Some(raw_native_dir) = &opts.native_dir {
                let native_root = native::validate_basedir_path(raw_native_dir)?;
                let native_root_fd = rustix::fs::open(
                    &native_root,
                    rustix::fs::OFlags::RDONLY
                        | rustix::fs::OFlags::DIRECTORY
                        | rustix::fs::OFlags::CLOEXEC,
                    rustix::fs::Mode::empty(),
                )
                .with_context(|| format!("opening native directory {:?}", native_root))?;
                let plan = native::NativePlan::from_erofs(&bundle.erofs)?;
                let missing = native::prepare_native_objects(
                    &store,
                    &native_root,
                    &native_root_fd,
                    &plan,
                    opts.require_verity,
                    opts.verify_existing,
                    opts.unverified,
                )?;
                let (transferred, bytes) = fetch_missing_object_batches(
                    &mut r,
                    &mut w,
                    &missing,
                    |digest, size, encoding, reader| {
                        let target = plan
                            .targets_by_digest
                            .get(digest)
                            .context("server sent digest absent from native plan")?;
                        native::write_verified_native_object_with(
                            &native_root_fd,
                            target,
                            digest,
                            write_mode,
                            |writer| proto::recv_object_payload(reader, encoding, size, writer),
                        )
                    },
                )?;
                native::finalize_native_pull(
                    &store,
                    &native_root,
                    &native_root_fd,
                    &plan,
                    opts.unverified,
                )?;
                store.commit_ref_native(dest_ref, &bundle, write_mode)?;
                (plan.required.len(), transferred, bytes)
            } else {
                let required = collect_objects(&bundle.erofs)?;
                let missing = store.find_missing_objects(
                    &required,
                    opts.require_verity,
                    opts.verify_existing,
                    opts.unverified,
                )?;
                let (transferred, bytes) = fetch_missing_object_batches(
                    &mut r,
                    &mut w,
                    &missing,
                    |digest, size, encoding, reader| {
                        write_verified_object(
                            &store,
                            digest,
                            size,
                            encoding,
                            reader,
                            write_mode,
                        )
                        .map(|_| ())
                    },
                )?;
                store.commit_ref_and_sidecars(dest_ref, &bundle, write_mode)?;
                (required.len(), transferred, bytes)
            };

        let _ = proto::write_frame(&mut w, REQ_BYE, &[]);
        let _ = w.flush();

        Ok(SyncReport {
            ref_name: dest_ref.to_owned(),
            erofs_digest: hex::encode(bundle.digest),
            objects_required,
            objects_transferred,
            bytes_transferred,
            sidecars_transferred: bundle.sidecars.len(),
        })
    })
}

fn fetch_missing_object_batches<R: Read, W: Write>(
    r: &mut R,
    w: &mut W,
    missing: &[[u8; 32]],
    mut write_object: impl FnMut(&[u8; 32], u64, u8, &mut R) -> Result<()>,
) -> Result<(usize, u64)> {
    let mut objects_transferred = 0usize;
    let mut bytes_transferred = 0u64;

    for batch in missing.chunks(MAX_BATCH_DIGESTS) {
        let req = proto::encode_digest_list(batch, MAX_BATCH_DIGESTS)?;
        proto::write_frame(w, REQ_GET_OBJECTS, &req)?;
        w.flush()?;

        let wanted: HashSet<[u8; 32]> = batch.iter().copied().collect();
        let mut received: HashSet<[u8; 32]> = HashSet::with_capacity(batch.len());

        loop {
            match proto::read_frame(r, MAX_CONTROL_FRAME)? {
                Some((MSG_STREAM_END, p)) => {
                    ensure!(p.is_empty(), "non-empty MSG_STREAM_END frame");
                    break;
                }
                Some((MSG_OBJ_START, p)) => {
                    let (digest, size, encoding) = proto::decode_obj_start(&p)?;
                    ensure!(
                        wanted.contains(&digest),
                        "server sent unrequested object {}",
                        hex::encode(digest)
                    );
                    ensure!(
                        received.insert(digest),
                        "server sent duplicate object {}",
                        hex::encode(digest)
                    );
                    write_object(&digest, size, encoding, r)?;
                    objects_transferred += 1;
                    bytes_transferred += size;
                }
                Some((MSG_OBJ_MISSING, p)) => {
                    let digest = proto::decode_obj_missing(&p)?;
                    bail!(
                        "source CAS is missing required object {}",
                        hex::encode(digest)
                    );
                }
                Some((RESP_ERROR, p)) => {
                    let (code, msg) = proto::decode_error(&p)?;
                    bail!("remote error ({code}): {msg}");
                }
                Some((other, _)) => {
                    bail!("unexpected frame 0x{other:02x} in object stream");
                }
                None => bail!("unexpected EOF waiting for MSG_STREAM_END"),
            }
        }

        ensure!(
            received.len() == wanted.len(),
            "server ended stream with {} objects missing from batch",
            wanted.len() - received.len()
        );
    }

    Ok((objects_transferred, bytes_transferred))
}

/// Push a local composefs image ref, its sidecars, and missing CAS objects to `target`.
pub fn push(target: &RemoteTarget, opts: &PushOptions) -> Result<SyncReport> {
    validate_ref_name(&opts.image)?;
    let dest_ref = opts.dest_image.as_deref().unwrap_or(&opts.image);
    validate_ref_name(dest_ref)?;

    let store = CasStore::open_existing(&opts.cas)?;
    let bundle = store
        .read_ref_bundle(&opts.image)?
        .with_context(|| format!("composefs ref {:?} not found in {:?}", opts.image, opts.cas))?;
    let required = collect_objects(&bundle.erofs)?;
    let erofs_digest = hex::encode(bundle.digest);
    let sidecars_transferred = bundle.sidecars.len();
    let stage_payload = proto::encode_stage_ref(dest_ref, &bundle.into_payload())?;

    connect_and_run(target, true, opts.unverified, |mut r, mut w| {
        let neg = proto::client_handshake(&mut r, &mut w)?;
        ensure!(!neg.read_only, "remote composefs-sync server is read-only");

        proto::write_frame(&mut w, REQ_STAGE_REF, &stage_payload)?;
        w.flush()?;

        let missing = match proto::read_frame(&mut r, MAX_CONTROL_FRAME)? {
            Some((RESP_MISSING_OBJECTS, p)) => {
                proto::decode_digest_list(&p, MAX_MISSING_DIGESTS)?
            }
            Some((RESP_ERROR, p)) => {
                let (code, msg) = proto::decode_error(&p)?;
                bail!("remote error ({code}): {msg}");
            }
            Some((other, _)) => bail!("unexpected response frame 0x{other:02x} to REQ_STAGE_REF"),
            None => bail!("unexpected EOF waiting for RESP_MISSING_OBJECTS"),
        };

        proto::write_frame(&mut w, REQ_PUT_OBJECTS, &[])?;
        let mut wire_bytes = 0u64;
        for digest in &missing {
            let (mut file, size) = store.open_object_for_send(digest)?.with_context(|| {
                format!(
                    "local CAS is missing object {} needed for push",
                    hex::encode(digest)
                )
            })?;
            wire_bytes += proto::send_object_stream(&mut w, digest, &mut file, size)?;
        }
        proto::write_frame(&mut w, MSG_STREAM_END, &[])?;
        w.flush()?;

        match proto::read_frame(&mut r, MAX_CONTROL_FRAME)? {
            Some((RESP_OK, p)) => {
                let (objs, _bytes) = proto::decode_ok(&p)?;
                ensure!(
                    objs == missing.len() as u64,
                    "server acknowledged {objs} objects, expected {}",
                    missing.len()
                );
            }
            Some((RESP_ERROR, p)) => {
                let (code, msg) = proto::decode_error(&p)?;
                bail!("remote error ({code}): {msg}");
            }
            Some((other, _)) => bail!("unexpected response frame 0x{other:02x} to REQ_PUT_OBJECTS"),
            None => bail!("unexpected EOF waiting for RESP_OK"),
        }

        let _ = proto::write_frame(&mut w, REQ_BYE, &[]);
        let _ = w.flush();

        Ok(SyncReport {
            ref_name: dest_ref.to_owned(),
            erofs_digest,
            objects_required: required.len(),
            objects_transferred: missing.len(),
            bytes_transferred: wire_bytes,
            sidecars_transferred,
        })
    })
}

/// Serve `CFSSYNC1` over standard input and standard output (`ssh` stdio mode).
pub fn serve_stdio(opts: ServeOptions) -> Result<()> {
    let stdin = std::io::stdin().lock();
    let stdout = std::io::stdout().lock();
    serve_stream(BufReader::new(stdin), BufWriter::new(stdout), &opts)
}

struct StagedPush {
    ref_name: String,
    bundle: RefBundle,
    required: BTreeSet<[u8; 32]>,
    missing_set: HashSet<[u8; 32]>,
    _repo_lock: File,
}

/// Handle one `CFSSYNC1` protocol session over `r` and `w`.
pub fn serve_stream(
    mut r: impl Read,
    mut w: impl Write,
    opts: &ServeOptions,
) -> Result<()> {
    ensure!(
        !(opts.unverified && opts.require_verity),
        "--unverified and --require-verity cannot be used together"
    );
    ensure!(
        !(opts.skip_hash && (opts.require_verity || opts.verify.is_enabled())),
        "skip_hash cannot be combined with require_verity or signature verification"
    );
    let write_mode = opts.write_mode();
    let _neg = proto::server_handshake(&mut r, &mut w, opts.read_only)?;
    let mut staged: Option<StagedPush> = None;

    while let Some((kind, payload)) = proto::read_frame(&mut r, MAX_CONTROL_FRAME)? {
        match kind {
            REQ_BYE => {
                ensure!(payload.is_empty(), "non-empty REQ_BYE frame");
                break;
            }
            REQ_GET_REF => {
                let ref_name = match proto::decode_get_ref(&payload)
                    .and_then(|name| validate_ref_name(&name).map(|_| name))
                {
                    Ok(name) => name,
                    Err(e) => {
                        proto::write_error(&mut w, ERR_INVALID, &format!("{e:#}"))?;
                        continue;
                    }
                };
                let store = match CasStore::open_existing(&opts.cas) {
                    Ok(s) => s,
                    Err(e) => {
                        proto::write_error(&mut w, ERR_NOT_FOUND, &format!("{e:#}"))?;
                        continue;
                    }
                };
                match store.read_ref_bundle(&ref_name) {
                    Ok(Some(bundle)) => {
                        let resp = proto::encode_ref_data(&bundle.into_payload())?;
                        proto::write_frame(&mut w, RESP_REF_DATA, &resp)?;
                        w.flush()?;
                    }
                    Ok(None) => {
                        proto::write_error(
                            &mut w,
                            ERR_NOT_FOUND,
                            &format!("composefs ref {ref_name:?} not found"),
                        )?;
                    }
                    Err(e) => {
                        proto::write_error(&mut w, ERR_INVALID, &format!("{e:#}"))?;
                    }
                }
            }
            REQ_LIST_REFS => {
                let prefix = match proto::decode_list_refs_req(&payload) {
                    Ok(p) => p,
                    Err(e) => {
                        proto::write_error(&mut w, ERR_INVALID, &format!("{e:#}"))?;
                        continue;
                    }
                };
                if let Some(ref p) = prefix {
                    if let Err(e) = validate_ref_name(p) {
                        proto::write_error(&mut w, ERR_INVALID, &format!("{e:#}"))?;
                        continue;
                    }
                }
                let entries: Vec<RemoteRefEntry> = match CasStore::open_existing(&opts.cas) {
                    Ok(store) => {
                        let _lock = store.lock_shared()?;
                        let refs = store.list_refs(prefix.as_deref())?;
                        refs.into_iter()
                            .filter_map(|e| {
                                let (erofs_digest, erofs_size) =
                                    match (e.erofs_digest, e.erofs_size) {
                                        (Some(d), Some(s)) => (d, s),
                                        _ => return None,
                                    };
                                let leaf_ref = (e.leaf_ref != e.ref_name).then_some(e.leaf_ref);
                                Some(RemoteRefEntry {
                                    ref_name: e.ref_name,
                                    leaf_ref,
                                    erofs_digest,
                                    erofs_size,
                                    sidecars: e.sidecars,
                                })
                            })
                            .collect()
                    }
                    Err(e) => {
                        proto::write_error(&mut w, ERR_NOT_FOUND, &format!("{e:#}"))?;
                        continue;
                    }
                };
                let resp = proto::encode_ref_list(&entries)?;
                proto::write_frame(&mut w, RESP_REF_LIST, &resp)?;
                w.flush()?;
            }
            REQ_GET_OBJECTS => {
                let digests = match proto::decode_digest_list(&payload, MAX_BATCH_DIGESTS) {
                    Ok(d) => d,
                    Err(e) => {
                        proto::write_error(&mut w, ERR_INVALID, &format!("{e:#}"))?;
                        continue;
                    }
                };
                let store = CasStore::open_existing(&opts.cas).ok();
                for digest in digests {
                    let opened = match &store {
                        Some(s) => s.open_object_for_send(&digest)?,
                        None => None,
                    };
                    match opened {
                        Some((mut file, size)) => {
                            proto::send_object_stream(&mut w, &digest, &mut file, size)?;
                        }
                        None => {
                            proto::write_frame(&mut w, MSG_OBJ_MISSING, &digest)?;
                        }
                    }
                }
                proto::write_frame(&mut w, MSG_STREAM_END, &[])?;
                w.flush()?;
            }
            REQ_STAGE_REF => {
                if opts.read_only {
                    proto::write_error(&mut w, ERR_DENIED, "server is read-only")?;
                    continue;
                }
                let (ref_name, ref_payload) = match proto::decode_stage_ref(&payload) {
                    Ok(v) => v,
                    Err(e) => {
                        proto::write_error(&mut w, ERR_INVALID, &format!("{e:#}"))?;
                        continue;
                    }
                };
                if let Err(e) = validate_ref_name(&ref_name) {
                    proto::write_error(&mut w, ERR_INVALID, &format!("{e:#}"))?;
                    continue;
                }
                let bundle = match RefBundle::from_payload_with_verify(
                    ref_payload,
                    write_mode.verify_digest(),
                ) {
                    Ok(b) => b,
                    Err(e) => {
                        proto::write_error(&mut w, ERR_VERIFY_FAILED, &format!("{e:#}"))?;
                        continue;
                    }
                };
                if opts.verify.is_enabled() {
                    if let Err(e) = verify::verify_bundle(&opts.verify, &bundle) {
                        proto::write_error(&mut w, ERR_VERIFY_FAILED, &format!("{e:#}"))?;
                        continue;
                    }
                }
                let required = match collect_objects(&bundle.erofs) {
                    Ok(reqs) => reqs,
                    Err(e) => {
                        proto::write_error(&mut w, ERR_INVALID, &format!("{e:#}"))?;
                        continue;
                    }
                };
                let store = CasStore::open_or_create(&opts.cas)?;
                let repo_lock = store.lock_shared()?;
                let missing = match store.find_missing_objects(
                    &required,
                    opts.require_verity,
                    opts.verify_existing,
                    opts.unverified,
                ) {
                    Ok(m) => m,
                    Err(e) => {
                        proto::write_error(&mut w, ERR_VERIFY_FAILED, &format!("{e:#}"))?;
                        continue;
                    }
                };
                let resp = proto::encode_digest_list(&missing, MAX_MISSING_DIGESTS)?;
                let missing_set = missing.into_iter().collect();
                staged = Some(StagedPush {
                    ref_name,
                    bundle,
                    required,
                    missing_set,
                    _repo_lock: repo_lock,
                });
                proto::write_frame(&mut w, RESP_MISSING_OBJECTS, &resp)?;
                w.flush()?;
            }
            REQ_PUT_OBJECTS => {
                if opts.read_only {
                    proto::write_error(&mut w, ERR_DENIED, "server is read-only")?;
                    bail!("client sent REQ_PUT_OBJECTS to read-only server");
                }
                if !payload.is_empty() {
                    proto::write_error(&mut w, ERR_INVALID, "non-empty REQ_PUT_OBJECTS payload")?;
                    bail!("non-empty REQ_PUT_OBJECTS payload");
                }
                let Some(stage) = staged.take() else {
                    proto::write_error(
                        &mut w,
                        ERR_INVALID,
                        "REQ_PUT_OBJECTS without REQ_STAGE_REF",
                    )?;
                    bail!("REQ_PUT_OBJECTS without REQ_STAGE_REF");
                };
                let store = CasStore::open_or_create(&opts.cas)?;
                let mut received: HashSet<[u8; 32]> =
                    HashSet::with_capacity(stage.missing_set.len());
                let mut objs_count = 0u64;
                let mut bytes_count = 0u64;

                loop {
                    match proto::read_frame(&mut r, MAX_CONTROL_FRAME)? {
                        Some((MSG_STREAM_END, p)) => {
                            if !p.is_empty() {
                                proto::write_error(
                                    &mut w,
                                    ERR_INVALID,
                                    "non-empty MSG_STREAM_END",
                                )?;
                                bail!("non-empty MSG_STREAM_END");
                            }
                            break;
                        }
                        Some((MSG_OBJ_START, p)) => {
                            let (digest, size, encoding) = match proto::decode_obj_start(&p) {
                                Ok(v) => v,
                                Err(e) => {
                                    proto::write_error(&mut w, ERR_INVALID, &format!("{e:#}"))?;
                                    return Err(e);
                                }
                            };
                            if !stage.missing_set.contains(&digest) || !received.insert(digest) {
                                let msg = format!(
                                    "unexpected or duplicate object {} in PUT_OBJECTS",
                                    hex::encode(digest)
                                );
                                proto::write_error(&mut w, ERR_INVALID, &msg)?;
                                bail!(msg);
                            }
                            if let Err(e) = write_verified_object(
                                &store,
                                &digest,
                                size,
                                encoding,
                                &mut r,
                                write_mode,
                            ) {
                                proto::write_error(
                                    &mut w,
                                    ERR_VERIFY_FAILED,
                                    &format!("{e:#}"),
                                )?;
                                return Err(e);
                            }
                            objs_count += 1;
                            bytes_count += size;
                        }
                        Some((other, _)) => {
                            let msg =
                                format!("unexpected frame 0x{other:02x} in PUT_OBJECTS stream");
                            proto::write_error(&mut w, ERR_INVALID, &msg)?;
                            bail!(msg);
                        }
                        None => bail!("unexpected EOF during PUT_OBJECTS"),
                    }
                }

                let still_missing = match store.find_missing_objects(
                    &stage.required,
                    opts.require_verity,
                    false,
                    opts.unverified,
                ) {
                    Ok(m) => m,
                    Err(e) => {
                        proto::write_error(&mut w, ERR_VERIFY_FAILED, &format!("{e:#}"))?;
                        return Err(e);
                    }
                };
                if !still_missing.is_empty() {
                    proto::write_error(
                        &mut w,
                        ERR_INVALID,
                        &format!(
                            "{} required objects still missing after PUT_OBJECTS",
                            still_missing.len()
                        ),
                    )?;
                    continue;
                }
                if let Err(e) = store.commit_ref_and_sidecars(
                    &stage.ref_name,
                    &stage.bundle,
                    write_mode,
                ) {
                    proto::write_error(&mut w, ERR_VERIFY_FAILED, &format!("{e:#}"))?;
                    return Err(e);
                }
                drop(stage);
                proto::write_frame(&mut w, RESP_OK, &proto::encode_ok(objs_count, bytes_count))?;
                w.flush()?;
            }
            other => {
                proto::write_error(
                    &mut w,
                    ERR_INVALID,
                    &format!("unsupported request opcode 0x{other:02x}"),
                )?;
            }
        }
    }
    let _ = w.flush();
    Ok(())
}

/// Parse a CLI target spec (`HOST/REF`, `HOST:REF`, `ssh://HOST/REF`, `tcp://HOST:PORT/REF`,
/// or bare `REF` with `explicit_remote` / `default_remote`) into `(RemoteTarget, normalized_ref)`.
pub fn split_target_spec(
    spec: &str,
    explicit_remote: Option<&str>,
    default_remote: Option<&str>,
    remote_cmd: Option<String>,
) -> Result<(RemoteTarget, String)> {
    if let Some(remote) = explicit_remote {
        let target = RemoteTarget::parse(Some(remote), remote_cmd)?;
        return Ok((target, config::normalize_ref_name(spec)));
    }

    if let Some(after) = spec.strip_prefix("ssh://") {
        let (authority, ref_part) = after.split_once('/').with_context(|| {
            format!("ssh:// target must be `ssh://[user@]host[:port]/<ref>`: {spec:?}")
        })?;
        let remote = format!("ssh://{authority}");
        let target = RemoteTarget::parse(Some(&remote), remote_cmd)?;
        return Ok((target, config::normalize_ref_name(ref_part)));
    }

    if let Some(after) = spec.strip_prefix("tcp://") {
        let (authority, ref_part) = after.split_once('/').with_context(|| {
            format!("tcp:// target must be `tcp://host:port/<ref>`: {spec:?}")
        })?;
        let remote = format!("tcp://{authority}");
        let target = RemoteTarget::parse(Some(&remote), remote_cmd)?;
        return Ok((target, config::normalize_ref_name(ref_part)));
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
                let target = RemoteTarget::parse(Some(host), remote_cmd)?;
                return Ok((target, config::normalize_ref_name(ref_part)));
            }
        }
    }

    if let Some((head, tail)) = spec.split_once('/') {
        ensure!(!head.is_empty() && !tail.is_empty(), "invalid target {spec:?}");
        if tail.contains('/') && !head.contains('.') && !head.contains('@') {
            if let Some(remote) = default_remote {
                let target = RemoteTarget::parse(Some(remote), remote_cmd)?;
                return Ok((target, config::normalize_ref_name(spec)));
            }
        }
        let target = RemoteTarget::parse(Some(head), remote_cmd)?;
        return Ok((target, config::normalize_ref_name(tail)));
    }

    let remote = default_remote.with_context(|| {
        format!(
            "no pull remote specified for {spec:?}; pass `HOST/{spec}`, `--remote <REMOTE>`, or set `remote = ...` in config"
        )
    })?;
    let target = RemoteTarget::parse(Some(remote), remote_cmd)?;
    Ok((target, config::normalize_ref_name(spec)))
}

/// Pull a single image target into `cas` for `checkout --pull`, honoring `user_mode`,
/// `CFS_REMOTE` / `worker.conf` `remote`, and `require_verity`. Returns the committed ref name.
pub fn pull_ref_for_checkout(
    cas: &Path,
    user_mode: bool,
    spec: &str,
    require_verity: bool,
) -> Result<String> {
    let cfg = config::CfsConfig::load_for_mode(cas, user_mode)?;
    let default_remote = config::env_string(&["CFS_REMOTE"]).or_else(|| cfg.remote.clone());
    let (target, image) = split_target_spec(spec, None, default_remote.as_deref(), None)?;
    let default_unverified = user_mode && target.is_authenticated_transport();
    let unverified_mode = verify::resolve_unverified(false, false, &cfg, default_unverified)?;
    let skip_verity = !require_verity && (unverified_mode || user_mode);
    let skip_hash = user_mode && unverified_mode && !require_verity;
    let verify_cfg = if unverified_mode {
        VerifyConfig::default()
    } else {
        VerifyConfig::for_dir(verify::resolve_trust_dir_for_mode(cas, user_mode))
    };
    let report = pull(
        &target,
        &PullOptions {
            cas: cas.to_path_buf(),
            image,
            dest_image: None,
            native_dir: None,
            require_verity,
            verify_existing: false,
            unverified: skip_verity,
            skip_hash,
            verify: verify_cfg,
        },
    )?;
    Ok(report.ref_name)
}

/// Relative object path under `<cas>` for a 32-byte digest (`objects/xx/<62-hex>`).
pub fn object_rel_path(digest: &[u8; 32]) -> PathBuf {
    Path::new("objects")
        .join(format!("{:02x}", digest[0]))
        .join(hex::encode(&digest[1..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_remote_serve_cmd_is_minimal() {
        let cmd = build_remote_serve_cmd(None, false, false);
        assert_eq!(cmd, "cfs serve");
        assert!(!cmd.contains("--stdio"));
        assert!(!cmd.contains("--cas"));

        let push = build_remote_serve_cmd(None, true, true);
        assert_eq!(push, "cfs serve --allow-push --unverified");

        assert_eq!(
            build_remote_serve_cmd(Some("custom-serve"), true, true),
            "custom-serve"
        );
    }

    #[test]
    fn remote_target_is_authenticated_transport() {
        assert!(RemoteTarget::parse(Some("user@host"), None)
            .unwrap()
            .is_authenticated_transport());
        assert!(RemoteTarget::parse(Some("ssh://user@host:22"), None)
            .unwrap()
            .is_authenticated_transport());
        assert!(RemoteTarget::parse(Some("mux:///run/mesh/mux.sock"), None)
            .unwrap()
            .is_authenticated_transport());
        assert!(RemoteTarget::parse(Some("unix:///run/cfs.sock"), None)
            .unwrap()
            .is_authenticated_transport());
        assert!(!RemoteTarget::parse(Some("tcp://127.0.0.1:7777"), None)
            .unwrap()
            .is_authenticated_transport());
    }
}
