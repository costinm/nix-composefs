//! Serverless, OpenSSL-free composefs image and CAS object synchronization.
//!
//! Designed to run over SSH stdio, Unix/TCP sockets, or `mesh-init` / systemd
//! socket activation without retaining long-lived memory or OpenSSL dependencies.

pub mod activate;
pub mod erofs;
pub mod proto;
pub mod store;
pub mod verify;
pub mod verity;

use std::collections::{BTreeSet, HashSet};
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};

use self::erofs::collect_objects;
use self::proto::{
    ERR_DENIED, ERR_INVALID, ERR_NOT_FOUND, ERR_VERIFY_FAILED, MAX_BATCH_DIGESTS,
    MAX_CONTROL_FRAME, MAX_MISSING_DIGESTS, MSG_OBJ_MISSING, MSG_OBJ_START, MSG_STREAM_END,
    REQ_BYE, REQ_GET_OBJECTS, REQ_GET_REF, REQ_PUT_OBJECTS, REQ_STAGE_REF, RESP_ERROR,
    RESP_MISSING_OBJECTS, RESP_OK, RESP_REF_DATA,
};
use self::store::{validate_ref_name, CasStore, RefBundle};
use self::verify::VerifyConfig;

/// Server configuration for `composefs-sync serve`.
#[derive(Debug, Clone)]
pub struct ServeOptions {
    pub cas: PathBuf,
    pub read_only: bool,
    pub require_verity: bool,
    pub verify_existing: bool,
    pub verify: VerifyConfig,
    pub idle_timeout: Option<Duration>,
    pub max_connections: usize,
}

/// Client configuration for `composefs-sync pull`.
#[derive(Debug, Clone)]
pub struct PullOptions {
    pub cas: PathBuf,
    pub image: String,
    pub dest_image: Option<String>,
    pub require_verity: bool,
    pub verify_existing: bool,
    pub verify: VerifyConfig,
    pub compress: bool,
}

/// Client configuration for `composefs-sync push`.
#[derive(Debug, Clone)]
pub struct PushOptions {
    pub cas: PathBuf,
    pub image: String,
    pub dest_image: Option<String>,
    pub compress: bool,
}

/// Transfer summary returned by `pull` and `push`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncReport {
    pub ref_name: String,
    pub erofs_digest: String,
    pub objects_required: usize,
    pub objects_transferred: usize,
    pub bytes_transferred: u64,
    pub sidecars_transferred: usize,
}

/// Transport target for `pull` and `push`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteTarget {
    Exec(String),
    Unix(PathBuf),
    Tcp(String),
    Ssh {
        destination: String,
        port: Option<u16>,
        remote_cas: PathBuf,
        remote_cmd: Option<String>,
        ssh_opts: Vec<String>,
    },
}

impl RemoteTarget {
    /// Parse a remote target specification (`ssh://...`, `unix://...`, `tcp://...`,
    /// `/path`, `[user@]host`, or explicit `--exec <CMD>`).
    pub fn parse(
        remote: Option<&str>,
        exec_cmd: Option<&str>,
        remote_cas: PathBuf,
        remote_cmd: Option<String>,
        ssh_opts: Vec<String>,
    ) -> Result<Self> {
        if let Some(cmd) = exec_cmd {
            return Ok(Self::Exec(cmd.to_owned()));
        }
        let remote = remote.context("a remote target (or `--exec <CMD>`) is required")?;
        if let Some(path) = remote.strip_prefix("unix://") {
            ensure!(!path.is_empty(), "empty unix:// socket path");
            return Ok(Self::Unix(PathBuf::from(path)));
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
                "ssh:// URI must not contain a path (use --remote-cas instead): {remote:?}"
            );
            let (destination, port) = parse_ssh_authority(spec)?;
            return Ok(Self::Ssh {
                destination,
                port,
                remote_cas,
                remote_cmd,
                ssh_opts,
            });
        }
        Ok(Self::Ssh {
            destination: remote.to_owned(),
            port: None,
            remote_cas,
            remote_cmd,
            ssh_opts,
        })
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

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn connect_and_run<T>(
    target: &RemoteTarget,
    f: impl FnOnce(&mut dyn Read, &mut dyn Write) -> Result<T>,
) -> Result<T> {
    match target {
        RemoteTarget::Exec(cmd) => {
            let child = Command::new("/bin/sh")
                .arg("-c")
                .arg(cmd)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .with_context(|| format!("spawning transport command {cmd:?}"))?;
            run_child_stdio(child, f, "transport command")
        }
        RemoteTarget::Ssh {
            destination,
            port,
            remote_cas,
            remote_cmd,
            ssh_opts,
        } => {
            let remote_prog = match remote_cmd {
                Some(cmd) => cmd.clone(),
                None => format!(
                    "composefs-sync serve --stdio --cas {}",
                    shell_quote(&remote_cas.to_string_lossy())
                ),
            };
            let mut cmd = Command::new("ssh");
            for opt in ssh_opts {
                cmd.arg(opt);
            }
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
                .with_context(|| format!("spawning ssh to {destination}"))?;
            run_child_stdio(child, f, "ssh")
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

/// Pull a composefs image ref, its sidecars, and missing CAS objects from `target`.
pub fn pull(target: &RemoteTarget, opts: &PullOptions) -> Result<SyncReport> {
    validate_ref_name(&opts.image)?;
    let dest_ref = opts.dest_image.as_deref().unwrap_or(&opts.image);
    validate_ref_name(dest_ref)?;

    connect_and_run(target, |mut r, mut w| {
        let _neg = proto::client_handshake(&mut r, &mut w, opts.compress)?;

        let req = proto::encode_get_ref(&opts.image)?;
        proto::write_frame(&mut w, REQ_GET_REF, &req)?;
        w.flush()?;

        let bundle = match proto::read_frame(&mut r, MAX_CONTROL_FRAME)? {
            Some((RESP_REF_DATA, payload)) => {
                RefBundle::from_payload(proto::decode_ref_data(&payload)?)?
            }
            Some((RESP_ERROR, payload)) => {
                let (code, msg) = proto::decode_error(&payload)?;
                bail!("remote error ({code}): {msg}");
            }
            Some((other, _)) => bail!("unexpected response frame 0x{other:02x} to REQ_GET_REF"),
            None => bail!("unexpected EOF waiting for RESP_REF_DATA"),
        };

        if opts.verify.is_enabled() {
            verify::verify_bundle(&opts.verify, dest_ref, &bundle, Some(&opts.cas))?;
        }

        let required = collect_objects(&bundle.erofs)?;
        let store = CasStore::open_or_create(&opts.cas)?;
        let _cas_lock = store.lock_shared()?;

        let missing =
            store.find_missing_objects(&required, opts.require_verity, opts.verify_existing)?;
        let mut objects_transferred = 0usize;
        let mut bytes_transferred = 0u64;

        for batch in missing.chunks(MAX_BATCH_DIGESTS) {
            let req = proto::encode_digest_list(batch, MAX_BATCH_DIGESTS)?;
            proto::write_frame(&mut w, REQ_GET_OBJECTS, &req)?;
            w.flush()?;

            let wanted: HashSet<[u8; 32]> = batch.iter().copied().collect();
            let mut received: HashSet<[u8; 32]> = HashSet::with_capacity(batch.len());

            loop {
                match proto::read_frame(&mut r, MAX_CONTROL_FRAME)? {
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
                        store.write_verified_object(
                            &digest,
                            size,
                            encoding,
                            &mut r,
                            opts.require_verity,
                        )?;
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

        store.commit_ref_and_sidecars(dest_ref, &bundle, opts.require_verity)?;
        let _ = proto::write_frame(&mut w, REQ_BYE, &[]);
        let _ = w.flush();

        Ok(SyncReport {
            ref_name: dest_ref.to_owned(),
            erofs_digest: hex::encode(bundle.digest),
            objects_required: required.len(),
            objects_transferred,
            bytes_transferred,
            sidecars_transferred: bundle.sidecars.len(),
        })
    })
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

    connect_and_run(target, |mut r, mut w| {
        let neg = proto::client_handshake(&mut r, &mut w, opts.compress)?;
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
            wire_bytes +=
                proto::send_object_stream(&mut w, digest, &mut file, size, neg.zstd)?;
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
    let neg = proto::server_handshake(&mut r, &mut w, true, opts.read_only)?;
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
                            proto::send_object_stream(&mut w, &digest, &mut file, size, neg.zstd)?;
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
                let bundle = match RefBundle::from_payload(ref_payload) {
                    Ok(b) => b,
                    Err(e) => {
                        proto::write_error(&mut w, ERR_VERIFY_FAILED, &format!("{e:#}"))?;
                        continue;
                    }
                };
                let required = match collect_objects(&bundle.erofs) {
                    Ok(reqs) => reqs,
                    Err(e) => {
                        proto::write_error(&mut w, ERR_INVALID, &format!("{e:#}"))?;
                        continue;
                    }
                };
                if opts.verify.is_enabled() {
                    if let Err(e) = verify::verify_bundle(
                        &opts.verify,
                        &ref_name,
                        &bundle,
                        Some(&opts.cas),
                    ) {
                        proto::write_error(&mut w, ERR_VERIFY_FAILED, &format!("{e:#}"))?;
                        continue;
                    }
                }
                let store = CasStore::open_or_create(&opts.cas)?;
                let repo_lock = store.lock_shared()?;
                let missing = match store.find_missing_objects(
                    &required,
                    opts.require_verity,
                    opts.verify_existing,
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
                            if let Err(e) = store.write_verified_object(
                                &digest,
                                size,
                                encoding,
                                &mut r,
                                opts.require_verity,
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
                    opts.require_verity,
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

/// Relative object path under `<cas>` for a 32-byte digest (`objects/xx/<62-hex>`).
pub fn object_rel_path(digest: &[u8; 32]) -> PathBuf {
    Path::new("objects")
        .join(format!("{:02x}", digest[0]))
        .join(hex::encode(&digest[1..]))
}
