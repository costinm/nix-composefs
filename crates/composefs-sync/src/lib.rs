//! Serverless, pure-Rust `9P2000.L` composefs image and CAS object sync.
//!
//! Runs pull-only over SSH stdio, `mesh-init` `Accept = true` stdin/stdout streams,
//! Unix domain sockets, or raw TCP using [`cfs_9p`] pooled framing and [`cfs_cas::sync`]
//! verification, locking, and atomic ref commits.

#![forbid(unsafe_code)]

pub use cfs_cas::{
    config, erofs, index, mount, native, sign, store, sync, verify, PullOptions, SyncReport,
};
pub use cfs_9p::{BufPool, Client9p, PooledBuf};

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{FileExt, FileTypeExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use anyhow::{bail, ensure, Context, Result};
use cfs_9p::proto::{
    DIR_MODE_DEFAULT, DT_DIR, DT_REG, EACCES, EBADF, EINVAL, EIO, EISDIR, ENOENT, ENOTDIR,
    FILE_MODE_DEFAULT, QTDIR, Qid,
};
use cfs_9p::{Attr9p, Handler9p};
use rustix::fs::{fcntl_getfl, fcntl_setfl, OFlags};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::unix::pipe;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use self::store::{
    parse_keyed_sig_suffix, validate_ref_name, CasStore, ObjectWriteMode, RefBundle, RefPayload,
    Sidecar,
};
use self::sync::PullSession;
use self::verify::VerifyConfig;

const MAX_IN_FLIGHT: usize = 16;
const MULTI_PIPELINE: usize = 4;

// Deterministic virtual QID path spaces (bits 60-63 namespace tags).
const QID_ROOT: u64 = 1;
const QID_IMAGES: u64 = 2;
const QID_REFS_DIR: u64 = 3;
const QID_OBJECTS_DIR: u64 = 4;

fn hash_qid_path(prefix: u64, key: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in key {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    (prefix << 60) | (h & ((1u64 << 60) - 1))
}

/// Minimal remote ref summary returned by `9P2000.L` `Treaddir` + `Tgetattr`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteRefEntry {
    pub ref_name: String,
    pub erofs_size: u64,
    pub sidecars: Vec<String>,
}

/// Server configuration for `cfs serve` (pull-only `9P2000.L`).
#[derive(Debug, Clone)]
pub struct ServeOptions {
    pub cas: PathBuf,
    pub require_verity: bool,
    pub verify_existing: bool,
    pub unverified: bool,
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

/// Client configuration for reverse-pull `cfs push`.
#[derive(Debug, Clone)]
pub struct PushOptions {
    pub cas: PathBuf,
    pub image: String,
    pub dest_image: Option<String>,
    pub unverified: bool,
}

/// Transport target for `pull`, `push`, and `ls`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteTarget {
    Local(PathBuf),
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
    /// Parse a remote target specification (`file://...`, local CAS dir path,
    /// `ssh://...`, `mux://...`, `unix://...`, `tcp://...`, socket `/path`, or `[user@]host`).
    pub fn parse(remote: Option<&str>, remote_cmd: Option<String>) -> Result<Self> {
        let remote = remote.context("a remote target is required")?;
        if let Some(path) = remote.strip_prefix("file://") {
            ensure!(!path.is_empty(), "empty file:// CAS path");
            return Ok(Self::Local(PathBuf::from(path)));
        }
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
            if fs::metadata(remote).is_ok_and(|m| m.file_type().is_socket()) {
                return Ok(Self::Unix(PathBuf::from(remote)));
            }
            return Ok(Self::Local(PathBuf::from(remote)));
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
            Self::Local(_) | Self::Unix(_) | Self::Tcp(_) => {}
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

fn build_remote_serve_cmd(remote_cmd: Option<&str>, receive: bool, remote_unsigned: bool) -> String {
    if let Some(cmd) = remote_cmd {
        return cmd.to_owned();
    }
    let mut prog = String::from("cfs serve");
    if receive {
        prog.push_str(" --receive");
    }
    if remote_unsigned {
        prog.push_str(" --unverified");
    }
    prog
}

// ---------------------------------------------------------------------------
// Read-only CAS 9P2000.L Handler
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum VNode {
    Root,
    Pubkeys,
    Pubkey(String),
    Images,
    RefsDir { rel: String },
    RefFile { rel: String },
    SigFile { rel: String, suffix: String },
    ObjectsDir,
    ObjectShard([u8; 2]),
    Object { digest: [u8; 32] },
}

impl VNode {
    fn qid(&self) -> Qid {
        match self {
            Self::Root => Qid::dir(QID_ROOT),
            Self::Pubkeys => Qid::dir(5),
            Self::Pubkey(id) => Qid::file(hash_qid_path(6, id.as_bytes())),
            Self::Images => Qid::dir(QID_IMAGES),
            Self::RefsDir { rel } if rel.is_empty() => Qid::dir(QID_REFS_DIR),
            Self::RefsDir { rel } => Qid::dir(hash_qid_path(5, rel.as_bytes())),
            Self::RefFile { rel } => Qid::file(hash_qid_path(1, rel.as_bytes())),
            Self::SigFile { rel, suffix } => {
                let mut h: u64 = 0xcbf2_9ce4_8422_2325;
                for b in rel.as_bytes().iter().chain(suffix.as_bytes().iter()) {
                    h ^= u64::from(*b);
                    h = h.wrapping_mul(0x0000_0100_0000_01b3);
                }
                Qid::file((2u64 << 60) | (h & ((1u64 << 60) - 1)))
            }
            Self::ObjectsDir => Qid::dir(QID_OBJECTS_DIR),
            Self::ObjectShard(s) => Qid::dir(hash_qid_path(3, s)),
            Self::Object { digest } => Qid::file(hash_qid_path(4, digest)),
        }
    }

    fn is_dir(&self) -> bool {
        matches!(
            self,
            Self::Root
                | Self::Pubkeys
                | Self::Images
                | Self::RefsDir { .. }
                | Self::ObjectsDir
                | Self::ObjectShard(_)
        )
    }
}

fn split_sig_filename(name: &str) -> Option<(&str, &str)> {
    // Expected: <ref>.<16-hex-key-id>.sig (suffix length = 1 + 16 + 4 = 21).
    if name.len() <= 21 || !name.ends_with(".sig") {
        return None;
    }
    let split = name.len() - 21;
    let (base, suffix) = name.split_at(split);
    parse_keyed_sig_suffix(suffix).map(|_| (base, suffix))
}

fn join_rel(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_owned()
    } else {
        format!("{parent}/{name}")
    }
}

enum OpenedBacking {
    File { file: File, size: u64 },
    Mem(Arc<[u8]>),
}

struct OpenedFid {
    node: VNode,
    backing: Option<OpenedBacking>,
}

/// Per-connection read-only `9P2000.L` handler over a composefs CAS directory.
///
/// Layout:
/// - `/pubkeys/<key-id>` — public signing keys
/// - `/images/refs/...` — image refs (including nested subdirectories like `slots/101.cfs`)
///   and detached signatures (`<ref>.<16-hex-key-id>.sig`)
/// - `/objects/<xx>/<62-hex>` — content-addressed objects (read via `FileExt::read_at`)
pub struct CasFs {
    cas: PathBuf,
    pubkeys: BTreeMap<String, Arc<[u8]>>,
    store: Option<CasStore>,
    fids: HashMap<u32, OpenedFid>,
}

impl CasFs {
    pub fn new(cas: PathBuf) -> Result<Self> {
        let store = CasStore::open_existing(&cas).ok();
        let pubkeys = published_keys(&cas);
        Ok(Self {
            cas,
            pubkeys,
            store,
            fids: HashMap::new(),
        })
    }

    fn ensure_store(&mut self) -> Result<&CasStore, u32> {
        if self.store.is_none() {
            self.store = CasStore::open_existing(&self.cas).ok();
        }
        self.store.as_ref().ok_or(ENOENT)
    }

    fn step_node(&self, cur: &VNode, name: &str) -> Result<VNode, u32> {
        if name.is_empty() || name == "." || name == ".." || name.contains('/') {
            return Err(EINVAL);
        }
        match cur {
            VNode::Root => match name {
                "pubkeys" => Ok(VNode::Pubkeys),
                "images" => Ok(VNode::Images),
                "objects" => Ok(VNode::ObjectsDir),
                _ => Err(ENOENT),
            },
            VNode::Images => match name {
                "refs" => Ok(VNode::RefsDir { rel: String::new() }),
                _ => Err(ENOENT),
            },
            VNode::RefsDir { rel } => {
                let cand = join_rel(rel, name);
                if let Some((base, suffix)) = split_sig_filename(&cand) {
                    validate_ref_name(base).map_err(|_| EINVAL)?;
                    return Ok(VNode::SigFile {
                        rel: base.to_owned(),
                        suffix: suffix.to_owned(),
                    });
                }
                let fs_path = self.cas.join("images").join("refs").join(&cand);
                if let Ok(meta) = fs::metadata(&fs_path) {
                    if meta.is_dir() {
                        return Ok(VNode::RefsDir { rel: cand });
                    }
                    validate_ref_name(&cand).map_err(|_| EINVAL)?;
                    return Ok(VNode::RefFile { rel: cand });
                }
                Err(ENOENT)
            }
            VNode::ObjectsDir => {
                let b = name.as_bytes();
                if b.len() == 2
                    && b.iter()
                        .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
                {
                    Ok(VNode::ObjectShard([b[0], b[1]]))
                } else {
                    Err(ENOENT)
                }
            }
            VNode::ObjectShard(shard) => {
                let b = name.as_bytes();
                if b.len() == 62
                    && b.iter()
                        .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
                {
                    let mut full = [0u8; 64];
                    full[..2].copy_from_slice(shard);
                    full[2..].copy_from_slice(b);
                    let mut digest = [0u8; 32];
                    hex::decode_to_slice(full, &mut digest).map_err(|_| EINVAL)?;
                    Ok(VNode::Object { digest })
                } else {
                    Err(ENOENT)
                }
            }
            VNode::Pubkeys => self.pubkeys.get_key_value(name)
                .map(|(id, _)| VNode::Pubkey(id.clone())).ok_or(ENOENT),
            VNode::Pubkey(_) | VNode::RefFile { .. } | VNode::SigFile { .. }
            | VNode::Object { .. } => Err(ENOTDIR),
        }
    }

    fn open_node(&mut self, node: &VNode) -> Result<Option<OpenedBacking>, u32> {
        match node {
            VNode::Root
            | VNode::Images
            | VNode::RefsDir { .. }
            | VNode::ObjectsDir
            | VNode::ObjectShard(_) => Ok(None),
            VNode::Pubkeys => Ok(None),
            VNode::Pubkey(id) => Ok(Some(OpenedBacking::Mem(
                self.pubkeys.get(id).cloned().ok_or(ENOENT)?,
            ))),
            VNode::RefFile { rel } => {
                let store = self.ensure_store()?;
                let bundle = store.read_ref_bundle(rel).map_err(|_| EIO)?.ok_or(ENOENT)?;
                Ok(Some(OpenedBacking::Mem(Arc::from(bundle.erofs))))
            }
            VNode::SigFile { rel, suffix } => {
                let store = self.ensure_store()?;
                let bundle = store.read_ref_bundle(rel).map_err(|_| EIO)?.ok_or(ENOENT)?;
                let sc = bundle
                    .sidecars
                    .into_iter()
                    .find(|s| &s.suffix == suffix)
                    .ok_or(ENOENT)?;
                Ok(Some(OpenedBacking::Mem(Arc::from(sc.data))))
            }
            VNode::Object { digest } => {
                let store = self.ensure_store()?;
                let (file, size) = store
                    .open_object_for_send(digest)
                    .map_err(|_| EIO)?
                    .ok_or(ENOENT)?;
                Ok(Some(OpenedBacking::File { file, size }))
            }
        }
    }

    fn list_refs_dir(&self, rel: &str) -> Result<Vec<cfs_9p::proto::DirEntry>, u32> {
        let dir_path = if rel.is_empty() {
            self.cas.join("images").join("refs")
        } else {
            self.cas.join("images").join("refs").join(rel)
        };
        let rd = match fs::read_dir(&dir_path) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(_) => return Err(EIO),
        };
        let mut entries: BTreeMap<String, (u8, Qid)> = BTreeMap::new();
        for item in rd {
            let item = item.map_err(|_| EIO)?;
            let name = match item.file_name().into_string() {
                Ok(n) => n,
                Err(_) => continue,
            };
            if name.starts_with('.') {
                continue;
            }
            let meta = match fs::metadata(item.path()) {
                Ok(m) => m,
                Err(_) => continue,
            };
            let child_rel = join_rel(rel, &name);
            if meta.is_dir() {
                entries.insert(name, (DT_DIR, VNode::RefsDir { rel: child_rel }.qid()));
            } else if meta.is_file() {
                if let Some((base, suffix)) = split_sig_filename(&child_rel) {
                    if validate_ref_name(base).is_ok() {
                        entries.insert(
                            name,
                            (
                                DT_REG,
                                VNode::SigFile {
                                    rel: base.to_owned(),
                                    suffix: suffix.to_owned(),
                                }
                                .qid(),
                            ),
                        );
                    }
                } else if validate_ref_name(&child_rel).is_ok() {
                    entries.insert(name, (DT_REG, VNode::RefFile { rel: child_rel }.qid()));
                }
            }
        }
        Ok(entries
            .into_iter()
            .enumerate()
            .map(|(i, (name, (typ, qid)))| cfs_9p::proto::DirEntry {
                qid,
                offset: (i + 1) as u64,
                typ,
                name,
            })
            .collect())
    }
}

impl Handler9p for CasFs {
    fn reset(&mut self) {
        self.fids.clear();
    }

    fn attach(&mut self, fid: u32, _uname: &str, _aname: &str) -> Result<Qid, u32> {
        let node = VNode::Root;
        let qid = node.qid();
        self.fids.insert(fid, OpenedFid { node, backing: None });
        Ok(qid)
    }

    fn walk(&mut self, fid: u32, newfid: u32, names: &[&str]) -> Result<Vec<Qid>, u32> {
        let mut cur = self.fids.get(&fid).ok_or(EBADF)?.node.clone();
        let mut qids = Vec::with_capacity(names.len());
        for name in names {
            cur = self.step_node(&cur, name)?;
            qids.push(cur.qid());
        }
        let backing = self.open_node(&cur)?;
        self.fids.insert(newfid, OpenedFid { node: cur, backing });
        Ok(qids)
    }

    fn lopen(&mut self, fid: u32, flags: u32) -> Result<(Qid, u32), u32> {
        if (flags & 3) != 0 {
            return Err(EACCES);
        }
        let (node, need_open) = {
            let entry = self.fids.get(&fid).ok_or(EBADF)?;
            (entry.node.clone(), entry.backing.is_none() && !entry.node.is_dir())
        };
        if need_open {
            let backing = self.open_node(&node)?;
            if let Some(entry) = self.fids.get_mut(&fid) {
                entry.backing = backing;
            }
        }
        Ok((node.qid(), 0))
    }

    fn getattr(&mut self, fid: u32, _req_mask: u64) -> Result<Attr9p, u32> {
        let (node, known_size) = {
            let entry = self.fids.get(&fid).ok_or(EBADF)?;
            let sz = entry.backing.as_ref().map(|b| match b {
                OpenedBacking::File { size, .. } => *size,
                OpenedBacking::Mem(m) => m.len() as u64,
            });
            (entry.node.clone(), sz)
        };
        if node.is_dir() {
            return Ok(Attr9p {
                qid: node.qid(),
                mode: DIR_MODE_DEFAULT,
                size: 0,
            });
        }
        let size = if let Some(sz) = known_size {
            sz
        } else {
            match self.open_node(&node)? {
                Some(OpenedBacking::File { size, .. }) => size,
                Some(OpenedBacking::Mem(m)) => m.len() as u64,
                None => 0,
            }
        };
        Ok(Attr9p {
            qid: node.qid(),
            mode: FILE_MODE_DEFAULT,
            size,
        })
    }

    fn readdir(
        &mut self,
        fid: u32,
        offset: u64,
        _max_bytes: usize,
    ) -> Result<Vec<cfs_9p::proto::DirEntry>, u32> {
        let node = self.fids.get(&fid).ok_or(EBADF)?.node.clone();
        let all = match node {
            VNode::Root => vec![
                cfs_9p::proto::DirEntry {
                    qid: Qid::dir(QID_IMAGES),
                    offset: 1,
                    typ: DT_DIR,
                    name: "images".into(),
                },
                cfs_9p::proto::DirEntry {
                    qid: Qid::dir(QID_OBJECTS_DIR),
                    offset: 2,
                    typ: DT_DIR,
                    name: "objects".into(),
                },
                cfs_9p::proto::DirEntry {
                    qid: VNode::Pubkeys.qid(),
                    offset: 3,
                    typ: DT_DIR,
                    name: "pubkeys".into(),
                },
            ],
            VNode::Pubkeys => self.pubkeys.keys().enumerate()
                .map(|(i, id)| cfs_9p::proto::DirEntry {
                    qid: VNode::Pubkey(id.clone()).qid(),
                    offset: i as u64 + 1,
                    typ: DT_REG,
                    name: id.clone(),
                }).collect(),
            VNode::Images => vec![cfs_9p::proto::DirEntry {
                qid: Qid::dir(QID_REFS_DIR),
                offset: 1,
                typ: DT_DIR,
                name: "refs".into(),
            }],
            VNode::RefsDir { ref rel } => self.list_refs_dir(rel)?,
            VNode::ObjectsDir | VNode::ObjectShard(_) => {
                return Err(cfs_9p::proto::EOPNOTSUPP);
            }
            _ => return Err(ENOTDIR),
        };
        let slice = if (offset as usize) < all.len() {
            all[offset as usize..].to_vec()
        } else {
            Vec::new()
        };
        Ok(slice)
    }

    fn read(
        &mut self,
        fid: u32,
        offset: u64,
        max_read: usize,
        tag: u16,
        pool: &BufPool,
    ) -> Result<PooledBuf, u32> {
        let (node, need_open) = {
            let entry = self.fids.get(&fid).ok_or(EBADF)?;
            if entry.node.is_dir() {
                return Err(EISDIR);
            }
            (entry.node.clone(), entry.backing.is_none())
        };
        if need_open {
            let backing = self.open_node(&node)?;
            if let Some(entry) = self.fids.get_mut(&fid) {
                entry.backing = backing;
            }
        }
        let entry = self.fids.get(&fid).ok_or(EBADF)?;
        match entry.backing.as_ref().ok_or(ENOENT)? {
            OpenedBacking::Mem(mem) => {
                let start = (offset as usize).min(mem.len());
                let end = start.saturating_add(max_read).min(mem.len());
                Ok(cfs_9p::proto::enc_rread_pooled(pool, tag, &mem[start..end]))
            }
            OpenedBacking::File { file, size } => {
                if offset >= *size || max_read == 0 {
                    return Ok(cfs_9p::proto::enc_rread_pooled(pool, tag, &[]));
                }
                let want = max_read.min((*size - offset) as usize);
                cfs_9p::proto::enc_rread_with(pool, tag, want, |dst| file.read_at(dst, offset))
                    .map_err(|_| EIO)
            }
        }
    }

    fn clunk(&mut self, fid: u32) -> Result<(), u32> {
        self.fids.remove(&fid);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Async server entrypoints
// ---------------------------------------------------------------------------

/// Serve pull-only `9P2000.L` over standard input and standard output (`ssh` / `mesh-init`).
pub fn serve_stdio(opts: ServeOptions) -> Result<()> {
    sync::validate_write_policy(
        opts.unverified,
        opts.require_verity,
        opts.skip_hash,
        opts.verify.is_enabled(),
    )?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let handler = CasFs::new(opts.cas)?;
    rt.block_on(cfs_9p::serve_stdio(handler))
}

/// Serve one pull-only `9P2000.L` session over an async `stream`.
pub async fn serve_stream<S>(stream: S, cas: PathBuf) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let handler = CasFs::new(cas)?;
    cfs_9p::serve_stream(stream, handler).await
}

struct StdioIo {
    stdin: tokio::io::Stdin,
    stdout: tokio::io::Stdout,
}

impl AsyncRead for StdioIo {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stdin).poll_read(cx, buf)
    }
}

impl AsyncWrite for StdioIo {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.stdout).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stdout).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stdout).poll_shutdown(cx)
    }
}

/// Receive a single image over reverse-pull `9P2000.L` on `stream` (sender serves `ScopedPushFs`).
pub async fn serve_receive_stream<S>(stream: S, opts: &ServeOptions) -> Result<SyncReport>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    sync::validate_write_policy(
        opts.unverified,
        opts.require_verity,
        opts.skip_hash,
        opts.verify.is_enabled(),
    )?;
    let client = Arc::new(Client9p::connect_stream(stream).await?);
    let refs = list_refs_async(&client, None).await?;
    ensure!(
        refs.len() == 1,
        "reverse-pull receiver expects exactly 1 exposed ref, found {}",
        refs.len()
    );
    let ref_name = refs[0].ref_name.clone();
    let pull_opts = PullOptions {
        cas: opts.cas.clone(),
        image: ref_name,
        dest_image: None,
        native_dir: None,
        require_verity: opts.require_verity,
        verify_existing: opts.verify_existing,
        unverified: opts.unverified,
        skip_hash: opts.skip_hash,
        verify: opts.verify.clone(),
    };
    pull_with_client(client, &pull_opts, None).await
}

/// Receive a single image over reverse-pull `9P2000.L` on stdin/stdout (`cfs serve --receive`).
pub fn serve_receive_stdio(opts: ServeOptions) -> Result<SyncReport> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let res = rt.block_on(serve_receive_stream(
        StdioIo {
            stdin: tokio::io::stdin(),
            stdout: tokio::io::stdout(),
        },
        &opts,
    ));
    // `tokio::io::stdin()` keeps a blocking `read(0, ...)` task alive until EOF;
    // do not deadlock on runtime drop when exiting early (e.g. rejected signature).
    rt.shutdown_background();
    res
}

// Least-privilege 9P2000.L handler exposing only one image ref, its sidecars, and reachable objects.
struct ScopedPushFs {
    dest_parts: Vec<String>,
    erofs: Arc<[u8]>,
    sidecars: Vec<(String, Arc<[u8]>)>,
    allowed_objects: HashSet<[u8; 32]>,
    store: CasStore,
    fids: HashMap<u32, OpenedFid>,
    served_set: Arc<StdMutex<HashSet<[u8; 32]>>>,
    bytes_served: Arc<AtomicU64>,
}

impl ScopedPushFs {
    fn open_scoped(&self, node: &VNode) -> Result<Option<OpenedBacking>, u32> {
        match node {
            VNode::Root
            | VNode::Images
            | VNode::RefsDir { .. }
            | VNode::ObjectsDir
            | VNode::ObjectShard(_) => Ok(None),
            VNode::Pubkeys | VNode::Pubkey(_) => Err(ENOENT),
            VNode::RefFile { .. } => Ok(Some(OpenedBacking::Mem(Arc::clone(&self.erofs)))),
            VNode::SigFile { suffix, .. } => self
                .sidecars
                .iter()
                .find(|(s, _)| s == suffix)
                .map(|(_, data)| Some(OpenedBacking::Mem(Arc::clone(data))))
                .ok_or(ENOENT),
            VNode::Object { digest } => {
                if !self.allowed_objects.contains(digest) {
                    return Err(ENOENT);
                }
                let (file, size) = self
                    .store
                    .open_object_for_send(digest)
                    .map_err(|_| EIO)?
                    .ok_or(ENOENT)?;
                Ok(Some(OpenedBacking::File { file, size }))
            }
        }
    }

    fn dest_rel(&self) -> String {
        self.dest_parts.join("/")
    }

    fn step_scoped(&self, cur: &VNode, name: &str) -> Result<VNode, u32> {
        if name.is_empty() || name == "." || name == ".." || name.contains('/') {
            return Err(EINVAL);
        }
        match cur {
            VNode::Root => match name {
                "images" => Ok(VNode::Images),
                "objects" => Ok(VNode::ObjectsDir),
                _ => Err(ENOENT),
            },
            VNode::Images => match name {
                "refs" => Ok(VNode::RefsDir { rel: String::new() }),
                _ => Err(ENOENT),
            },
            VNode::RefsDir { rel } => {
                let depth = if rel.is_empty() {
                    0
                } else {
                    rel.split('/').count()
                };
                if depth + 1 < self.dest_parts.len() {
                    if name == self.dest_parts[depth] {
                        Ok(VNode::RefsDir {
                            rel: join_rel(rel, name),
                        })
                    } else {
                        Err(ENOENT)
                    }
                } else if depth + 1 == self.dest_parts.len() {
                    let leaf = &self.dest_parts[depth];
                    if name == leaf {
                        Ok(VNode::RefFile {
                            rel: self.dest_rel(),
                        })
                    } else if let Some((base, suffix)) = split_sig_filename(name) {
                        if base == leaf && self.sidecars.iter().any(|(s, _)| s == suffix) {
                            Ok(VNode::SigFile {
                                rel: self.dest_rel(),
                                suffix: suffix.to_owned(),
                            })
                        } else {
                            Err(ENOENT)
                        }
                    } else {
                        Err(ENOENT)
                    }
                } else {
                    Err(ENOENT)
                }
            }
            VNode::ObjectsDir => {
                let b = name.as_bytes();
                if b.len() == 2
                    && b.iter()
                        .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
                {
                    Ok(VNode::ObjectShard([b[0], b[1]]))
                } else {
                    Err(ENOENT)
                }
            }
            VNode::ObjectShard(shard) => {
                let b = name.as_bytes();
                if b.len() == 62
                    && b.iter()
                        .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
                {
                    let mut full = [0u8; 64];
                    full[..2].copy_from_slice(shard);
                    full[2..].copy_from_slice(b);
                    let mut digest = [0u8; 32];
                    hex::decode_to_slice(full, &mut digest).map_err(|_| EINVAL)?;
                    if !self.allowed_objects.contains(&digest) {
                        return Err(ENOENT);
                    }
                    Ok(VNode::Object { digest })
                } else {
                    Err(ENOENT)
                }
            }
            VNode::Pubkeys => Err(ENOENT),
            VNode::Pubkey(_) | VNode::RefFile { .. } | VNode::SigFile { .. }
            | VNode::Object { .. } => Err(ENOTDIR),
        }
    }
}

impl Handler9p for ScopedPushFs {
    fn reset(&mut self) {
        self.fids.clear();
    }

    fn attach(&mut self, fid: u32, _uname: &str, _aname: &str) -> Result<Qid, u32> {
        let node = VNode::Root;
        let qid = node.qid();
        self.fids.insert(fid, OpenedFid { node, backing: None });
        Ok(qid)
    }

    fn walk(&mut self, fid: u32, newfid: u32, names: &[&str]) -> Result<Vec<Qid>, u32> {
        let mut cur = self.fids.get(&fid).ok_or(EBADF)?.node.clone();
        let mut qids = Vec::with_capacity(names.len());
        for name in names {
            cur = self.step_scoped(&cur, name)?;
            qids.push(cur.qid());
        }
        let backing = match &cur {
            VNode::RefFile { .. } | VNode::SigFile { .. } | VNode::Object { .. } => {
                self.open_scoped(&cur)?
            }
            _ => None,
        };
        self.fids.insert(newfid, OpenedFid { node: cur, backing });
        Ok(qids)
    }

    fn lopen(&mut self, fid: u32, flags: u32) -> Result<(Qid, u32), u32> {
        if (flags & 3) != 0 {
            return Err(EACCES);
        }
        let (node, need_open) = {
            let entry = self.fids.get(&fid).ok_or(EBADF)?;
            (entry.node.clone(), entry.backing.is_none() && !entry.node.is_dir())
        };
        if need_open {
            let backing = self.open_scoped(&node)?;
            if let Some(entry) = self.fids.get_mut(&fid) {
                entry.backing = backing;
            }
        }
        Ok((node.qid(), 0))
    }

    fn getattr(&mut self, fid: u32, _req_mask: u64) -> Result<Attr9p, u32> {
        let entry = self.fids.get(&fid).ok_or(EBADF)?;
        if entry.node.is_dir() {
            return Ok(Attr9p {
                qid: entry.node.qid(),
                mode: DIR_MODE_DEFAULT,
                size: 0,
            });
        }
        let size = match entry.backing.as_ref() {
            Some(OpenedBacking::File { size, .. }) => *size,
            Some(OpenedBacking::Mem(m)) => m.len() as u64,
            None => match self.open_scoped(&entry.node)? {
                Some(OpenedBacking::File { size, .. }) => size,
                Some(OpenedBacking::Mem(m)) => m.len() as u64,
                None => 0,
            },
        };
        Ok(Attr9p {
            qid: entry.node.qid(),
            mode: FILE_MODE_DEFAULT,
            size,
        })
    }

    fn readdir(
        &mut self,
        fid: u32,
        offset: u64,
        _max_bytes: usize,
    ) -> Result<Vec<cfs_9p::proto::DirEntry>, u32> {
        let node = self.fids.get(&fid).ok_or(EBADF)?.node.clone();
        let all = match node {
            VNode::Root => vec![
                cfs_9p::proto::DirEntry {
                    qid: Qid::dir(QID_IMAGES),
                    offset: 1,
                    typ: DT_DIR,
                    name: "images".into(),
                },
                cfs_9p::proto::DirEntry {
                    qid: Qid::dir(QID_OBJECTS_DIR),
                    offset: 2,
                    typ: DT_DIR,
                    name: "objects".into(),
                },
            ],
            VNode::Images => vec![cfs_9p::proto::DirEntry {
                qid: Qid::dir(QID_REFS_DIR),
                offset: 1,
                typ: DT_DIR,
                name: "refs".into(),
            }],
            VNode::RefsDir { ref rel } => {
                let depth = if rel.is_empty() {
                    0
                } else {
                    rel.split('/').count()
                };
                if depth + 1 < self.dest_parts.len() {
                    let seg = &self.dest_parts[depth];
                    vec![cfs_9p::proto::DirEntry {
                        qid: VNode::RefsDir {
                            rel: join_rel(rel, seg),
                        }
                        .qid(),
                        offset: 1,
                        typ: DT_DIR,
                        name: seg.clone(),
                    }]
                } else if depth + 1 == self.dest_parts.len() {
                    let leaf = &self.dest_parts[depth];
                    let dest_rel = self.dest_rel();
                    let mut out = vec![cfs_9p::proto::DirEntry {
                        qid: VNode::RefFile {
                            rel: dest_rel.clone(),
                        }
                        .qid(),
                        offset: 1,
                        typ: DT_REG,
                        name: leaf.clone(),
                    }];
                    for (i, (suffix, _)) in self.sidecars.iter().enumerate() {
                        out.push(cfs_9p::proto::DirEntry {
                            qid: VNode::SigFile {
                                rel: dest_rel.clone(),
                                suffix: suffix.clone(),
                            }
                            .qid(),
                            offset: (i + 2) as u64,
                            typ: DT_REG,
                            name: format!("{leaf}{suffix}"),
                        });
                    }
                    out
                } else {
                    Vec::new()
                }
            }
            VNode::ObjectsDir | VNode::ObjectShard(_) => {
                return Err(cfs_9p::proto::EOPNOTSUPP);
            }
            _ => return Err(ENOTDIR),
        };
        Ok(if (offset as usize) < all.len() {
            all[offset as usize..].to_vec()
        } else {
            Vec::new()
        })
    }

    fn read(
        &mut self,
        fid: u32,
        offset: u64,
        max_read: usize,
        tag: u16,
        pool: &BufPool,
    ) -> Result<PooledBuf, u32> {
        let entry = self.fids.get(&fid).ok_or(EBADF)?;
        if entry.node.is_dir() {
            return Err(EISDIR);
        }
        let digest_opt = match &entry.node {
            VNode::Object { digest } => Some(*digest),
            _ => None,
        };
        match entry.backing.as_ref().ok_or(ENOENT)? {
            OpenedBacking::Mem(mem) => {
                let start = (offset as usize).min(mem.len());
                let end = start.saturating_add(max_read).min(mem.len());
                Ok(cfs_9p::proto::enc_rread_pooled(pool, tag, &mem[start..end]))
            }
            OpenedBacking::File { file, size } => {
                if offset >= *size || max_read == 0 {
                    return Ok(cfs_9p::proto::enc_rread_pooled(pool, tag, &[]));
                }
                let want = max_read.min((*size - offset) as usize);
                let mut served = 0u64;
                let frame = cfs_9p::proto::enc_rread_with(pool, tag, want, |dst| {
                    let n = file.read_at(dst, offset)?;
                    served = n as u64;
                    Ok(n)
                })
                .map_err(|_| EIO)?;
                if let Some(d) = digest_opt {
                    if served > 0 {
                        self.served_set
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(d);
                        self.bytes_served.fetch_add(served, Ordering::Relaxed);
                    }
                }
                Ok(frame)
            }
        }
    }

    fn clunk(&mut self, fid: u32) -> Result<(), u32> {
        self.fids.remove(&fid);
        Ok(())
    }
}

/// Accept loop on an already-bound Unix domain socket listener.
pub async fn serve_unix_listener(listener: tokio::net::UnixListener, cas: PathBuf) -> Result<()> {
    cfs_9p::serve_unix_listener(listener, move || CasFs::new(cas.clone())).await
}

/// Accept loop on an already-bound TCP listener.
pub async fn serve_tcp_listener(listener: tokio::net::TcpListener, cas: PathBuf) -> Result<()> {
    cfs_9p::serve_tcp_listener(listener, move || CasFs::new(cas.clone())).await
}

// ---------------------------------------------------------------------------
// Client transport adapter (SSH / mux / unix / tcp)
// ---------------------------------------------------------------------------

struct ChildIo {
    stdin: pipe::Sender,
    stdout: pipe::Receiver,
}

impl AsyncRead for ChildIo {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stdout).poll_read(cx, buf)
    }
}

impl AsyncWrite for ChildIo {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.stdin).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stdin).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stdin).poll_shutdown(cx)
    }
}

fn set_nonblock(fd: &OwnedFd) -> Result<()> {
    let flags = fcntl_getfl(fd).context("fcntl F_GETFL")?;
    fcntl_setfl(fd, flags | OFlags::NONBLOCK).context("fcntl F_SETFL O_NONBLOCK")?;
    Ok(())
}

async fn spawn_target_child(
    target: &RemoteTarget,
    receive: bool,
    remote_unsigned: bool,
) -> Result<Option<(ChildIo, Child, String)>> {
    let (mut cmd, label) = match target {
        RemoteTarget::Ssh {
            destination,
            port,
            remote_cmd,
            ssh_cmd,
        } => {
            let remote_prog =
                build_remote_serve_cmd(remote_cmd.as_deref(), receive, remote_unsigned);
            let raw_cmd = ssh_cmd.as_deref().unwrap_or("ssh");
            let words = config::split_words(raw_cmd);
            ensure!(!words.is_empty(), "empty --ssh command");
            let mut cmd = Command::new(&words[0]);
            cmd.args(&words[1..]);
            if let Some(p) = port {
                cmd.arg("-p").arg(p.to_string());
            }
            cmd.arg("--").arg(destination).arg(&remote_prog);
            (cmd, words[0].clone())
        }
        RemoteTarget::Mux {
            path,
            remote_cmd,
            mesh_cmd,
        } => {
            let remote_prog =
                build_remote_serve_cmd(remote_cmd.as_deref(), receive, remote_unsigned);
            let raw_cmd = mesh_cmd.as_deref().unwrap_or("mesh");
            let words = config::split_words(raw_cmd);
            ensure!(!words.is_empty(), "empty mesh command");
            let mux_uri = format!("mux://{}", path.display());
            let mut cmd = Command::new(&words[0]);
            cmd.args(&words[1..]).arg(&mux_uri).arg(&remote_prog);
            (cmd, words[0].clone())
        }
        RemoteTarget::Local(_) | RemoteTarget::Unix(_) | RemoteTarget::Tcp(_) => return Ok(None),
    };
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawning {label}"))?;
    let stdin_fd: OwnedFd = child.stdin.take().context("child stdin")?.into();
    let stdout_fd: OwnedFd = child.stdout.take().context("child stdout")?.into();
    set_nonblock(&stdin_fd)?;
    set_nonblock(&stdout_fd)?;
    let stdin = pipe::Sender::from_owned_fd(stdin_fd).context("wrapping child stdin")?;
    let stdout = pipe::Receiver::from_owned_fd(stdout_fd).context("wrapping child stdout")?;
    Ok(Some((ChildIo { stdin, stdout }, child, label)))
}

async fn connect_target(
    target: &RemoteTarget,
    remote_unsigned: bool,
) -> Result<(Arc<Client9p>, Option<(Child, String)>)> {
    if let Some((io, child, label)) = spawn_target_child(target, false, remote_unsigned).await? {
        let client = Client9p::connect_stream(io).await?;
        return Ok((Arc::new(client), Some((child, label))));
    }
    match target {
        RemoteTarget::Local(_) => {
            unreachable!("local CAS target handled without 9P connection")
        }
        RemoteTarget::Unix(path) => Ok((cfs_9p::connect_unix(path).await?, None)),
        RemoteTarget::Tcp(addr) => Ok((cfs_9p::connect_tcp(addr).await?, None)),
        RemoteTarget::Ssh { .. } | RemoteTarget::Mux { .. } => unreachable!(),
    }
}

/// Push a single image ref by inverting roles: this process serves a scoped read-only
/// `9P2000.L` view of the ref + its reachable objects while the remote `cfs serve --receive`
/// drives the pull, verification, and atomic commit.
pub fn push(target: &RemoteTarget, opts: &PushOptions) -> Result<SyncReport> {
    let _ = AtomicUsize::new(0);
    validate_ref_name(&opts.image)?;
    let dest_ref = opts.dest_image.as_deref().unwrap_or(&opts.image);
    validate_ref_name(dest_ref)?;

    if let RemoteTarget::Local(dst_cas) = target {
        let verify = if opts.unverified {
            VerifyConfig::default()
        } else {
            VerifyConfig::for_dir(verify::resolve_trust_dir(dst_cas))
        };
        let pull_opts = PullOptions {
            cas: dst_cas.clone(),
            image: opts.image.clone(),
            dest_image: opts.dest_image.clone(),
            native_dir: None,
            require_verity: false,
            verify_existing: false,
            unverified: opts.unverified,
            skip_hash: false,
            verify,
        };
        return pull_local(&opts.cas, &pull_opts, None);
    }

    let store = CasStore::open_existing(&opts.cas)?;
    let bundle = store
        .read_ref_bundle(&opts.image)?
        .with_context(|| format!("composefs ref {:?} not found in {:?}", opts.image, opts.cas))?;
    let required = erofs::collect_objects(&bundle.erofs)?;
    let erofs_digest = hex::encode(bundle.digest);
    let sidecars_transferred = bundle.sidecars.len();

    let served_set = Arc::new(StdMutex::new(HashSet::new()));
    let bytes_served = Arc::new(AtomicU64::new(0));
    let fs = ScopedPushFs {
        dest_parts: dest_ref.split('/').map(str::to_owned).collect(),
        erofs: Arc::from(bundle.erofs),
        sidecars: bundle
            .sidecars
            .into_iter()
            .map(|sc| (sc.suffix, Arc::from(sc.data)))
            .collect(),
        allowed_objects: required.iter().copied().collect(),
        store,
        fids: HashMap::new(),
        served_set: Arc::clone(&served_set),
        bytes_served: Arc::clone(&bytes_served),
    };

    with_runtime(async move {
        let res = if let Some((io, mut child, label)) =
            spawn_target_child(target, true, opts.unverified).await?
        {
            let serve_res = cfs_9p::serve_stream(io, fs).await;
            let status = child
                .wait()
                .with_context(|| format!("waiting for {label} exit"))?;
            serve_res?;
            ensure!(status.success(), "{label} failed with {status}");
            Ok(())
        } else {
            match target {
                RemoteTarget::Local(_) => unreachable!("local CAS target handled without 9P connection"),
                RemoteTarget::Unix(path) => {
                    let stream = tokio::net::UnixStream::connect(path)
                        .await
                        .with_context(|| format!("connecting 9P Unix socket {path:?}"))?;
                    cfs_9p::serve_stream(stream, fs).await
                }
                RemoteTarget::Tcp(addr) => {
                    let stream = tokio::net::TcpStream::connect(addr)
                        .await
                        .with_context(|| format!("connecting 9P TCP to {addr}"))?;
                    let _ = stream.set_nodelay(true);
                    cfs_9p::serve_stream(stream, fs).await
                }
                RemoteTarget::Ssh { .. } | RemoteTarget::Mux { .. } => unreachable!(),
            }
        };
        res?;
        let objects_transferred = served_set
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len();
        let bytes_transferred = bytes_served.load(Ordering::Relaxed);
        Ok(SyncReport {
            ref_name: dest_ref.to_owned(),
            erofs_digest,
            objects_required: required.len(),
            objects_transferred,
            bytes_transferred,
            sidecars_transferred,
        })
    })
}

fn finish_child(client: Arc<Client9p>, child: Option<(Child, String)>, ok: bool) -> Result<()> {
    drop(client);
    if let Some((mut ch, label)) = child {
        let status = ch
            .wait()
            .with_context(|| format!("waiting for {label} exit"))?;
        if ok {
            ensure!(status.success(), "{label} failed with {status}");
        }
    }
    Ok(())
}

fn published_keys(cas: &Path) -> BTreeMap<String, Arc<[u8]>> {
    let mut keys = BTreeMap::new();
    if let Some((id, key)) = read_public_key(&cas.join("builder.pub")) {
        keys.insert(id, key);
    }
    if let Ok(entries) = fs::read_dir(cas.join("pubkeys")) {
        for entry in entries.flatten() {
            if let Some((id, key)) = read_public_key(&entry.path()) {
                if entry.file_name() == id.as_str() {
                    keys.insert(id, key);
                }
            }
        }
    }
    keys
}

fn read_public_key(path: &Path) -> Option<(String, Arc<[u8]>)> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let file = File::options().read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut key = String::new();
    file.take(65).read_to_string(&mut key).ok()?;
    if key.len() > 64 {
        return None;
    }
    let id = sign::ed25519_key_id_from_b64(key.trim()).ok()?;
    Some((id, Arc::from(key.into_bytes())))
}

/// Fetch the complete public key set in one connection. The caller trusts
/// the remote; checking IDs only establishes consistency with the filenames.
pub fn get_pubkeys(target: &RemoteTarget) -> Result<BTreeMap<String, Vec<u8>>> {
    if let RemoteTarget::Local(src_cas) = target {
        let keys = published_keys(src_cas);
        ensure!(!keys.is_empty(), "remote publishes no signing keys");
        return Ok(keys.into_iter().map(|(k, v)| (k, v.to_vec())).collect());
    }
    with_runtime(async move {
        let (client, child) = connect_target(target, false).await?;
        let res = async {
            let dir = client.walk_open(&["pubkeys"]).await?;
            let entries = client.readdir_all(dir).await?;
            client.clunk(dir).await;
            ensure!(!entries.is_empty(), "remote publishes no signing keys");
            let mut keys = BTreeMap::new();
            for entry in entries {
                let id = entry.name;
                ensure!(id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit()),
                    "invalid public key filename");
                let mut key = Vec::new();
                stream_file(&client, &["pubkeys", &id], &mut key, 64).await?;
                let actual = sign::ed25519_key_id_from_b64(std::str::from_utf8(&key)?)?;
                ensure!(actual == id, "public key ID mismatch for {id}");
                ensure!(keys.insert(id, key).is_none(), "duplicate public key ID");
            }
            Ok(keys)
        }.await;
        finish_child(client, child, res.is_ok())?;
        res
    })
}

async fn stream_file(client: &Client9p, parts: &[&str], mut out: impl std::io::Write, limit: u64) -> Result<()> {
    let (fid, count) = client.walk_open_iounit(parts).await?;
    let mut offset = 0;
    loop {
        let chunk = client.read_range(fid, offset, count).await?;
        if chunk.is_empty() {
            break;
        }
        offset += chunk.len() as u64;
        ensure!(offset <= limit, "remote file exceeds {limit} bytes");
        out.write_all(chunk.as_slice())?;
    }
    client.clunk(fid).await;
    out.flush()?;
    Ok(())
}

/// Stream one raw 9P file. The caller must authenticate its contents.
pub fn get_file(target: &RemoteTarget, path: &str, out: impl std::io::Write) -> Result<()> {
    let parts: Vec<_> = path.strip_prefix('/').unwrap_or(path).split('/').collect();
    ensure!(parts.iter().all(|p| !matches!(*p, "" | "." | "..")), "invalid 9P path");
    if let RemoteTarget::Local(src_cas) = target {
        let handler = CasFs::new(src_cas.clone())?;
        return with_runtime(async move {
            let (c_io, s_io) = tokio::io::duplex(64 * 1024);
            let srv = tokio::spawn(cfs_9p::serve_stream(s_io, handler));
            let client = Arc::new(Client9p::connect_stream(c_io).await?);
            let res = stream_file(&client, &parts, out, u64::MAX).await;
            drop(client);
            srv.await.context("joining local 9P server")??;
            res
        });
    }
    with_runtime(async move {
        let (client, child) = connect_target(target, false).await?;
        let res = stream_file(&client, &parts, out, u64::MAX).await;
        finish_child(client, child, res.is_ok())?;
        res
    })
}

fn with_runtime<T>(f: impl std::future::Future<Output = Result<T>>) -> Result<T> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(f)
}

async fn walk_list_refs_recursive(
    client: &Client9p,
    segments: &[String],
    prefix: Option<&str>,
    out_files: &mut Vec<(String, u64)>,
    sigs_by_ref: &mut HashMap<String, Vec<String>>,
) -> Result<()> {
    let mut path = Vec::with_capacity(2 + segments.len());
    path.push("images");
    path.push("refs");
    for s in segments {
        path.push(s.as_str());
    }
    let fid = client.walk_open(&path).await?;
    let entries = client.readdir_all(fid).await?;
    client.clunk(fid).await;

    for ent in entries {
        if ent.name == "." || ent.name == ".." {
            continue;
        }
        let rel = if segments.is_empty() {
            ent.name.clone()
        } else {
            format!("{}/{}", segments.join("/"), ent.name)
        };
        if (ent.qid.typ & QTDIR) != 0 {
            let mut next = segments.to_vec();
            next.push(ent.name);
            Box::pin(walk_list_refs_recursive(
                client,
                &next,
                prefix,
                out_files,
                sigs_by_ref,
            ))
            .await?;
        } else if let Some((base, suffix)) = split_sig_filename(&rel) {
            sigs_by_ref
                .entry(base.to_owned())
                .or_default()
                .push(suffix.to_owned());
        } else if prefix.is_none_or(|p| rel.starts_with(p)) {
            let mut file_path = Vec::with_capacity(3 + segments.len());
            file_path.push("images");
            file_path.push("refs");
            for s in segments {
                file_path.push(s.as_str());
            }
            file_path.push(ent.name.as_str());
            let (_, size) = client.stat_path(&file_path).await?;
            out_files.push((rel, size));
        }
    }
    Ok(())
}

async fn list_refs_async(
    client: &Client9p,
    prefix: Option<&str>,
) -> Result<Vec<RemoteRefEntry>> {
    let mut files = Vec::new();
    let mut sigs_by_ref = HashMap::new();
    walk_list_refs_recursive(client, &[], prefix, &mut files, &mut sigs_by_ref).await?;
    let mut out: Vec<RemoteRefEntry> = files
        .into_iter()
        .map(|(ref_name, erofs_size)| {
            let mut sidecars = sigs_by_ref.remove(&ref_name).unwrap_or_default();
            sidecars.sort();
            RemoteRefEntry {
                ref_name,
                erofs_size,
                sidecars,
            }
        })
        .collect();
    out.sort_by(|a, b| a.ref_name.cmp(&b.ref_name));
    Ok(out)
}

async fn fetch_ref_bundle_async(
    client: &Client9p,
    ref_name: &str,
    verify_digest: bool,
) -> Result<RefBundle> {
    validate_ref_name(ref_name)?;
    let parts: Vec<&str> = ref_name.split('/').collect();
    let parent_parts = &parts[..parts.len() - 1];
    let leaf = parts[parts.len() - 1];

    // List only the parent directory containing `ref_name` to find detached `.sig` sidecars.
    let mut dir_path = Vec::with_capacity(2 + parent_parts.len());
    dir_path.push("images");
    dir_path.push("refs");
    dir_path.extend_from_slice(parent_parts);
    let dfid = client.walk_open(&dir_path).await?;
    let entries = client.readdir_all(dfid).await?;
    client.clunk(dfid).await;

    let mut sig_names = Vec::new();
    for ent in entries {
        if ent.name == "." || ent.name == ".." {
            continue;
        }
        if (ent.qid.typ & QTDIR) == 0 {
            if let Some((base, suffix)) = split_sig_filename(&ent.name) {
                if base == leaf {
                    let suffix = suffix.to_owned();
                    sig_names.push((ent.name, suffix));
                }
            }
        }
    }
    sig_names.sort_by(|a, b| a.1.cmp(&b.1));

    let mut ref_path = dir_path.clone();
    ref_path.push(leaf);
    let erofs = client.read_all(&ref_path).await?;

    let mut sidecars = Vec::with_capacity(sig_names.len());
    for (fname, suffix) in sig_names {
        let mut sc_path = dir_path.clone();
        sc_path.push(fname.as_str());
        let data = client.read_all(&sc_path).await?;
        sidecars.push(Sidecar { suffix, data });
    }
    let erofs_digest = fs_verity::compute_verity_sha256(&erofs);
    RefBundle::from_payload_with_verify(
        RefPayload {
            erofs_digest,
            erofs,
            sidecars,
        },
        verify_digest,
    )
}

enum PulledObject {
    Single {
        digest: [u8; 32],
        data: PooledBuf,
    },
    Multi {
        digest: [u8; 32],
        first: PooledBuf,
        chunk_rx: mpsc::Receiver<Result<PooledBuf>>,
    },
}

async fn pull_with_client(
    client: Arc<Client9p>,
    opts: &PullOptions,
    expected_digest: Option<[u8; 32]>,
) -> Result<SyncReport> {
    let write_mode = opts.write_mode();
    let verify_erofs = write_mode.verify_digest() || expected_digest.is_some();
    let dest_ref = opts.dest_image.as_deref().unwrap_or(&opts.image);
    let bundle = fetch_ref_bundle_async(&client, &opts.image, verify_erofs).await?;
    let mut session = PullSession::begin_with_dest(opts, dest_ref, bundle, expected_digest)?;
    let missing: Arc<[[u8; 32]]> = Arc::from(session.missing().to_vec());

    let (obj_tx, mut obj_rx) = mpsc::channel::<PulledObject>(MAX_IN_FLIGHT);
    let writer_handle = tokio::task::spawn_blocking(move || -> Result<SyncReport> {
        while let Some(item) = obj_rx.blocking_recv() {
            match item {
                PulledObject::Single { digest, data } => {
                    session.write_object_with(&digest, |w| {
                        w.write_all(data.as_slice())?;
                        Ok(())
                    })?;
                }
                PulledObject::Multi {
                    digest,
                    first,
                    mut chunk_rx,
                } => {
                    session.write_object_with(&digest, |w| {
                        w.write_all(first.as_slice())?;
                        drop(first);
                        while let Some(res) = chunk_rx.blocking_recv() {
                            let chunk = res?;
                            w.write_all(chunk.as_slice())?;
                        }
                        Ok(())
                    })?;
                }
            }
        }
        session.commit()
    });

    let cursor = Arc::new(AtomicUsize::new(0));
    let worker_count = MAX_IN_FLIGHT.min(missing.len());
    let mut workers = JoinSet::new();
    for _ in 0..worker_count {
        let client = Arc::clone(&client);
        let missing = Arc::clone(&missing);
        let cursor = Arc::clone(&cursor);
        let obj_tx = obj_tx.clone();
        workers.spawn(async move {
            loop {
                let idx = cursor.fetch_add(1, Ordering::Relaxed);
                if idx >= missing.len() {
                    break;
                }
                let digest = missing[idx];
                let mut hex_buf = [0u8; 64];
                hex::encode_to_slice(digest, &mut hex_buf).expect("64-byte hex");
                let hex_str = std::str::from_utf8(&hex_buf).expect("ascii hex");
                let (fid, max_io) = client
                    .walk_open_iounit(&["objects", &hex_str[..2], &hex_str[2..]])
                    .await
                    .with_context(|| format!("9P open object {hex_str}"))?;
                let first = match client.read_range(fid, 0, max_io).await {
                    Ok(c) => c,
                    Err(e) => {
                        client.clunk(fid).await;
                        return Err(e).with_context(|| format!("9P read object {hex_str}"));
                    }
                };
                if first.len() < max_io as usize {
                    client.clunk(fid).await;
                    if obj_tx
                        .send(PulledObject::Single {
                            digest,
                            data: first,
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                } else {
                    let (chunk_tx, chunk_rx) = mpsc::channel::<Result<PooledBuf>>(MULTI_PIPELINE);
                    if obj_tx
                        .send(PulledObject::Multi {
                            digest,
                            first,
                            chunk_rx,
                        })
                        .await
                        .is_err()
                    {
                        client.clunk(fid).await;
                        break;
                    }
                    let mut next_off = u64::from(max_io);
                    let mut inflight = VecDeque::with_capacity(MULTI_PIPELINE);
                    for _ in 0..MULTI_PIPELINE {
                        inflight.push_back(client.start_read_range(fid, next_off, max_io).await?);
                        next_off += u64::from(max_io);
                    }
                    while let Some(rx) = inflight.pop_front() {
                        let res = rx
                            .await
                            .context("9P response channel closed")
                            .and_then(|inner| inner.and_then(Client9p::decode_rread));
                        match res {
                            Ok(chunk) if chunk.is_empty() => break,
                            Ok(chunk) => {
                                let is_short = chunk.len() < max_io as usize;
                                if chunk_tx.send(Ok(chunk)).await.is_err() {
                                    break;
                                }
                                if is_short {
                                    break;
                                }
                                inflight.push_back(
                                    client.start_read_range(fid, next_off, max_io).await?,
                                );
                                next_off += u64::from(max_io);
                            }
                            Err(e) => {
                                let _ = chunk_tx.send(Err(e)).await;
                                break;
                            }
                        }
                    }
                    drop(inflight);
                    client.clunk(fid).await;
                }
            }
            Ok::<_, anyhow::Error>(())
        });
    }
    drop(obj_tx);

    let mut worker_err = None;
    while let Some(res) = workers.join_next().await {
        match res.context("joining 9P worker")? {
            Ok(()) => {}
            Err(e) if worker_err.is_none() => worker_err = Some(e),
            Err(_) => {}
        }
    }
    if let Some(err) = worker_err {
        workers.abort_all();
        let _ = writer_handle.await;
        return Err(err);
    }
    writer_handle.await.context("joining 9P writer thread")?
}

// ---------------------------------------------------------------------------
// Public synchronous client API
// ---------------------------------------------------------------------------

/// List available composefs refs on a remote `9P2000.L` `cfs serve` peer (minimal listing).
pub fn list_refs(target: &RemoteTarget, prefix: Option<&str>) -> Result<Vec<RemoteRefEntry>> {
    if let Some(p) = prefix {
        ensure!(!p.is_empty(), "ref prefix cannot be empty");
        validate_ref_name(p)?;
    }
    if let RemoteTarget::Local(src_cas) = target {
        let summaries = sync::list_served_refs(src_cas, prefix)?;
        let mut out: Vec<RemoteRefEntry> = summaries
            .into_iter()
            .map(|mut s| {
                s.sidecars.sort();
                RemoteRefEntry {
                    ref_name: s.ref_name,
                    erofs_size: s.erofs_size,
                    sidecars: s.sidecars,
                }
            })
            .collect();
        out.sort_by(|a, b| a.ref_name.cmp(&b.ref_name));
        return Ok(out);
    }
    with_runtime(async move {
        let (client, child) = connect_target(target, false).await?;
        let res = list_refs_async(&client, prefix).await;
        finish_child(client, child, res.is_ok())?;
        res
    })
}

/// Fetch ONLY the EROFS image + sidecars from `target` without pulling objects or mutating CAS.
pub fn fetch_ref_bundle(target: &RemoteTarget, image: &str) -> Result<RefBundle> {
    validate_ref_name(image)?;
    if let RemoteTarget::Local(src_cas) = target {
        let store = CasStore::open_existing(src_cas)
            .with_context(|| format!("opening source CAS directory {:?}", src_cas))?;
        let _lock = store.lock_shared()?;
        return store
            .read_ref_bundle(image)?
            .with_context(|| format!("composefs ref {:?} not found in {:?}", image, src_cas));
    }
    with_runtime(async move {
        let (client, child) = connect_target(target, false).await?;
        let res = fetch_ref_bundle_async(&client, image, true).await;
        finish_child(client, child, res.is_ok())?;
        res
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

fn pull_local(
    src_cas: &Path,
    opts: &PullOptions,
    expected_digest: Option<[u8; 32]>,
) -> Result<SyncReport> {
    let dest_ref = opts.dest_image.as_deref().unwrap_or(&opts.image);
    let src_store = CasStore::open_existing(src_cas)
        .with_context(|| format!("opening source CAS directory {:?}", src_cas))?;
    let _src_lock = src_store.lock_shared()?;
    let bundle = src_store
        .read_ref_bundle(&opts.image)?
        .with_context(|| format!("composefs ref {:?} not found in {:?}", opts.image, src_cas))?;

    let mut session = PullSession::begin_with_dest(opts, dest_ref, bundle, expected_digest)?;
    let missing = session.missing().to_vec();
    for digest in missing {
        let (mut file, _size) = src_store
            .open_object_for_send(&digest)?
            .with_context(|| {
                format!(
                    "source CAS {:?} is missing object {}",
                    src_cas,
                    hex::encode(digest)
                )
            })?;
        session.write_object_from_reader(&digest, &mut file)?;
    }
    session.commit()
}

fn pull_with_expected(
    target: &RemoteTarget,
    opts: &PullOptions,
    expected_digest: Option<[u8; 32]>,
) -> Result<SyncReport> {
    sync::validate_write_policy(
        opts.unverified,
        opts.require_verity,
        opts.skip_hash,
        opts.verify.is_enabled(),
    )?;
    validate_ref_name(&opts.image)?;
    let dest_ref = opts.dest_image.as_deref().unwrap_or(&opts.image);
    validate_ref_name(dest_ref)?;

    if let RemoteTarget::Local(src_cas) = target {
        return pull_local(src_cas, opts, expected_digest);
    }

    with_runtime(async move {
        let (client, child) = connect_target(target, false).await?;
        let res = pull_with_client(Arc::clone(&client), opts, expected_digest).await;
        finish_child(client, child, res.is_ok())?;
        res
    })
}

fn split_local_target_spec(
    spec: &str,
    path_spec: &str,
    force_local: bool,
    remote_cmd: Option<String>,
) -> Result<(RemoteTarget, String)> {
    ensure!(
        !path_spec.is_empty() && !path_spec.ends_with('/'),
        "cannot split local CFS target {spec:?}; use `<CAS_DIR>:<REF>`, `--remote <CAS_DIR> <REF>`, or `<CAS_DIR>/images/refs/<REF>`"
    );
    if let Some((dir, ref_part)) = path_spec.split_once("/images/refs/") {
        ensure!(
            !dir.is_empty() && !ref_part.is_empty(),
            "invalid local CFS target {spec:?}"
        );
        return Ok((
            RemoteTarget::Local(PathBuf::from(dir)),
            config::normalize_ref_name(ref_part),
        ));
    }
    let full = Path::new(path_spec);
    for anc in full.ancestors().skip(1) {
        if anc.as_os_str().is_empty() {
            continue;
        }
        if anc.join("images/refs").is_dir() {
            if let Ok(rel) = full.strip_prefix(anc) {
                if let Some(rel_str) = rel.to_str() {
                    if !rel_str.is_empty() {
                        return Ok((
                            RemoteTarget::Local(anc.to_path_buf()),
                            config::normalize_ref_name(rel_str),
                        ));
                    }
                }
            }
        } else if !force_local && fs::metadata(anc).is_ok_and(|m| m.file_type().is_socket()) {
            if let Ok(rel) = full.strip_prefix(anc) {
                if let Some(rel_str) = rel.to_str() {
                    if !rel_str.is_empty() {
                        return Ok((
                            RemoteTarget::Unix(anc.to_path_buf()),
                            config::normalize_ref_name(rel_str),
                        ));
                    }
                }
            }
        }
    }
    if let Some((dir, ref_part)) = path_spec.rsplit_once(':') {
        if !dir.is_empty() && !ref_part.is_empty() && !ref_part.starts_with('/') {
            let target = if force_local {
                RemoteTarget::Local(PathBuf::from(dir))
            } else {
                RemoteTarget::parse(Some(dir), remote_cmd)?
            };
            return Ok((target, config::normalize_ref_name(ref_part)));
        }
    }
    bail!(
        "cannot split local CFS target {spec:?}; use `<CAS_DIR>:<REF>`, `--remote <CAS_DIR> <REF>`, or `<CAS_DIR>/images/refs/<REF>`"
    );
}

/// Parse a CLI target spec (`HOST/REF`, `HOST:REF`, `ssh://HOST/REF`, `tcp://HOST:PORT/REF`,
/// `file://<CAS_DIR>:<REF>`, `<CAS_DIR>:<REF>`, `<CAS_DIR>/<REF>`, `<CAS_DIR>/images/refs/<REF>`,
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

    if let Some(rest) = spec.strip_prefix("file://") {
        return split_local_target_spec(spec, rest, true, remote_cmd);
    }

    if spec.starts_with('/') || spec.starts_with("./") || spec.starts_with("../") {
        return split_local_target_spec(spec, spec, false, remote_cmd);
    }

    if !spec.contains("://") {
        if let Some((host, ref_part)) = spec.split_once(':') {
            let looks_like_host_port = ref_part
                .split_once('/')
                .is_some_and(|(port, _)| {
                    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())
                });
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

fn has_non_oci_target_prefix(spec: &str) -> bool {
    if spec.starts_with("ssh://")
        || spec.starts_with("tcp://")
        || spec.starts_with("unix://")
        || spec.starts_with("mux://")
        || spec.starts_with("file://")
        || spec.starts_with('/')
        || spec.starts_with("./")
        || spec.starts_with("../")
    {
        return true;
    }
    spec.split_once('/')
        .is_some_and(|(head, _)| head.contains('@'))
}

/// Return `true` when `cfs pull` / `checkout --pull` should delegate to `cfs-oci`.
pub fn should_delegate_to_oci(
    targets: &[String],
    explicit_remote: Option<&str>,
    default_remote: Option<&str>,
) -> bool {
    if let Some(remote) = explicit_remote {
        return config::is_oci_remote(remote);
    }
    if targets.iter().any(|t| config::has_oci_scheme(t)) {
        return true;
    }
    if targets.iter().any(|t| has_non_oci_target_prefix(t)) {
        return false;
    }
    default_remote.is_some_and(config::is_oci_remote)
}

/// Locate the sibling `cfs-oci` binary next to the current executable, falling back to `PATH`.
pub fn find_cfs_oci_bin() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("cfs-oci");
            if sibling.is_file() {
                return sibling;
            }
        }
    }
    PathBuf::from("cfs-oci")
}

fn local_ref_from_oci_spec(spec: &str) -> Result<String> {
    let ref_part = if config::has_oci_scheme(spec) || config::is_bare_oci_base(spec) {
        let (base, tail) = spec.rsplit_once('/').with_context(|| {
            format!("OCI target {spec:?} must include an image name (`<base>/<image>[:tag]`)")
        })?;
        ensure!(
            !tail.is_empty() && !base.ends_with(":/") && base != "ocidir://",
            "OCI target {spec:?} must include an image name (`<base>/<image>[:tag]`)"
        );
        tail
    } else {
        spec
    };
    let raw_ref = match ref_part.rsplit_once(':') {
        Some((name, tag)) if !tag.is_empty() && !tag.contains('/') => name,
        _ => ref_part,
    };
    Ok(config::normalize_ref_name(raw_ref))
}

fn pull_oci_ref_for_checkout(cas: &Path, spec: &str) -> Result<String> {
    let ref_name = local_ref_from_oci_spec(spec)?;
    let bin = find_cfs_oci_bin();
    let mut cmd = Command::new(&bin);
    cmd.args(["pull", "--", spec]);
    if std::env::var_os("CFS_CAS").is_none() && cas != config::resolve_cas().path {
        cmd.env("CFS_CAS", cas);
    }
    let status = cmd.status().with_context(|| {
        format!(
            "executing {} for OCI remote (install `cfs-oci` beside `cfs` or on PATH)",
            bin.display()
        )
    })?;
    ensure!(status.success(), "cfs-oci pull failed ({status})");
    Ok(ref_name)
}

/// Pull a single image target into `cas` for `checkout --pull`, honoring `user_mode`
/// and `CFS_REMOTE` / `worker.conf` `remote`. Delegates to `cfs-oci` for OCI remotes.
/// Returns the committed ref name.
pub fn pull_ref_for_checkout(
    cas: &Path,
    user_mode: bool,
    spec: &str,
) -> Result<String> {
    let cfg = config::CfsConfig::load_for_mode(cas, user_mode)?;
    let default_remote = config::env_string(&["CFS_REMOTE"]).or_else(|| cfg.remote.clone());
    if should_delegate_to_oci(&[spec.to_owned()], None, default_remote.as_deref()) {
        return pull_oci_ref_for_checkout(cas, spec);
    }
    let (target, image) = split_target_spec(spec, None, default_remote.as_deref(), None)?;
    let default_unverified = user_mode && target.is_authenticated_transport();
    let unverified_mode = verify::resolve_unverified(false, false, &cfg, default_unverified)?;
    let skip_verity = unverified_mode || user_mode;
    let skip_hash = user_mode && unverified_mode;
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
            require_verity: false,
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
    fn only_serve_regular_public_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("builder.pub");
        let server = || CasFs::new(dir.path().to_owned()).unwrap();
        assert!(server().pubkeys.is_empty());
        fs::write(&path, "malformed").unwrap();
        assert!(server().pubkeys.is_empty());
        let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n";
        fs::write(&path, key).unwrap();
        let id = sign::ed25519_key_id_from_b64(key).unwrap();
        let extra = dir.path().join("pubkeys");
        fs::create_dir(&extra).unwrap();
        let other = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        let other_id = sign::ed25519_key_id_from_b64(other).unwrap();
        fs::write(extra.join(&other_id), other).unwrap();
        fs::write(extra.join(&id), other).unwrap();
        let mut handler = server();
        assert_eq!(&*handler.pubkeys[&id], key.as_bytes());
        handler.attach(1, "", "").unwrap();
        handler.walk(1, 4, &["pubkeys"]).unwrap();
        assert_eq!(handler.readdir(4, 0, 4096).unwrap().len(), 2);
        handler.walk(1, 2, &["pubkeys", &id]).unwrap();
        handler.walk(4, 5, &[&other_id]).unwrap();
        assert_eq!(handler.walk(1, 3, &["builder.pub"]).unwrap_err(), ENOENT);
        assert_eq!(handler.lopen(2, 1).unwrap_err(), EACCES);
        assert_eq!(handler.walk(1, 3, &["keys", "builder.key"]).unwrap_err(), ENOENT);
        fs::rename(&path, dir.path().join("other")).unwrap();
        std::os::unix::fs::symlink("other", &path).unwrap();
        assert!(!server().pubkeys.contains_key(&id));
    }

    #[test]
    fn build_remote_serve_cmd_is_minimal() {
        assert_eq!(build_remote_serve_cmd(None, false, false), "cfs serve");
        assert!(!build_remote_serve_cmd(None, false, false).contains("--stdio"));
        assert!(!build_remote_serve_cmd(None, false, false).contains("--cas"));
        assert_eq!(build_remote_serve_cmd(None, false, true), "cfs serve --unverified");
        assert_eq!(build_remote_serve_cmd(None, true, false), "cfs serve --receive");
        assert_eq!(
            build_remote_serve_cmd(None, true, true),
            "cfs serve --receive --unverified"
        );
        assert_eq!(build_remote_serve_cmd(Some("custom-serve"), true, true), "custom-serve");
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
        assert!(RemoteTarget::parse(Some("file:///tmp/cas"), None)
            .unwrap()
            .is_authenticated_transport());
        assert!(RemoteTarget::parse(Some("/tmp/cas"), None)
            .unwrap()
            .is_authenticated_transport());
        assert!(!RemoteTarget::parse(Some("tcp://127.0.0.1:7777"), None)
            .unwrap()
            .is_authenticated_transport());
    }

    struct QuirkServer {
        files: BTreeMap<String, Vec<u8>>,
        dirs: HashSet<String>,
        fids: HashMap<u32, String>,
        iounit: u32,
    }

    impl QuirkServer {
        fn new(files: BTreeMap<String, Vec<u8>>, iounit: u32) -> Self {
            let mut dirs = HashSet::new();
            dirs.insert(String::new());
            for path in files.keys() {
                let mut cur = String::new();
                let parts: Vec<&str> = path.split('/').collect();
                for seg in &parts[..parts.len() - 1] {
                    if !cur.is_empty() {
                        cur.push('/');
                    }
                    cur.push_str(seg);
                    dirs.insert(cur.clone());
                }
            }
            Self {
                files,
                dirs,
                fids: HashMap::new(),
                iounit,
            }
        }

        fn qid_for(&self, path: &str) -> Qid {
            let h = hash_qid_path(1, path.as_bytes());
            if self.dirs.contains(path) {
                Qid::dir(h)
            } else {
                Qid::file(h)
            }
        }
    }

    impl Handler9p for QuirkServer {
        fn reset(&mut self) {
            self.fids.clear();
        }

        fn attach(&mut self, fid: u32, _uname: &str, _aname: &str) -> Result<Qid, u32> {
            self.fids.insert(fid, String::new());
            Ok(self.qid_for(""))
        }

        fn walk(&mut self, fid: u32, newfid: u32, names: &[&str]) -> Result<Vec<Qid>, u32> {
            let mut cur = self.fids.get(&fid).ok_or(EBADF)?.clone();
            let mut qids = Vec::with_capacity(names.len());
            for n in names {
                if !self.dirs.contains(&cur) {
                    return Err(ENOTDIR);
                }
                let next = if cur.is_empty() {
                    (*n).to_owned()
                } else {
                    format!("{cur}/{n}")
                };
                if !self.dirs.contains(&next) && !self.files.contains_key(&next) {
                    return Err(ENOENT);
                }
                qids.push(self.qid_for(&next));
                cur = next;
            }
            self.fids.insert(newfid, cur);
            Ok(qids)
        }

        fn lopen(&mut self, fid: u32, flags: u32) -> Result<(Qid, u32), u32> {
            if (flags & 3) != 0 {
                return Err(EACCES);
            }
            let path = self.fids.get(&fid).ok_or(EBADF)?.clone();
            Ok((self.qid_for(&path), self.iounit))
        }

        fn getattr(&mut self, fid: u32, _req_mask: u64) -> Result<Attr9p, u32> {
            let path = self.fids.get(&fid).ok_or(EBADF)?;
            if self.dirs.contains(path) {
                Ok(Attr9p {
                    qid: self.qid_for(path),
                    mode: DIR_MODE_DEFAULT,
                    size: 0,
                })
            } else {
                let size = self.files.get(path).ok_or(ENOENT)?.len() as u64;
                Ok(Attr9p {
                    qid: self.qid_for(path),
                    mode: FILE_MODE_DEFAULT,
                    size,
                })
            }
        }

        fn readdir(
            &mut self,
            fid: u32,
            offset: u64,
            _max_bytes: usize,
        ) -> Result<Vec<cfs_9p::proto::DirEntry>, u32> {
            let dir = self.fids.get(&fid).ok_or(EBADF)?;
            if !self.dirs.contains(dir) {
                return Err(ENOTDIR);
            }
            let prefix = if dir.is_empty() {
                String::new()
            } else {
                format!("{dir}/")
            };
            let mut children = BTreeMap::<String, Qid>::new();
            for p in &self.dirs {
                if let Some(rest) = p.strip_prefix(&prefix) {
                    if !rest.is_empty() && !rest.contains('/') {
                        children.insert(rest.to_owned(), self.qid_for(p));
                    }
                }
            }
            for p in self.files.keys() {
                if let Some(rest) = p.strip_prefix(&prefix) {
                    if !rest.is_empty() && !rest.contains('/') {
                        children.insert(rest.to_owned(), self.qid_for(p));
                    }
                }
            }
            let mut list = vec![
                (".".to_owned(), DT_DIR, self.qid_for(dir)),
                ("..".to_owned(), DT_DIR, self.qid_for("")),
            ];
            for (name, qid) in children {
                // Simulate unmodified servers reporting DT_UNKNOWN (0).
                list.push((name, 0, qid));
            }
            let mut out = Vec::new();
            for (idx, (name, typ, qid)) in list.into_iter().enumerate() {
                let off = (idx + 1) as u64;
                if off > offset {
                    out.push(cfs_9p::proto::DirEntry {
                        qid,
                        offset: off,
                        typ,
                        name,
                    });
                }
            }
            Ok(out)
        }

        fn read(
            &mut self,
            fid: u32,
            offset: u64,
            max_read: usize,
            tag: u16,
            pool: &BufPool,
        ) -> Result<PooledBuf, u32> {
            let path = self.fids.get(&fid).ok_or(EBADF)?;
            let data = self.files.get(path).ok_or(EISDIR)?;
            // Enforce iounit strictly like an unmodified 9P server might.
            let cap = max_read.min(self.iounit as usize);
            let start = (offset as usize).min(data.len());
            let end = start.saturating_add(cap).min(data.len());
            Ok(cfs_9p::proto::enc_rread_pooled(pool, tag, &data[start..end]))
        }

        fn clunk(&mut self, fid: u32) -> Result<(), u32> {
            self.fids.remove(&fid);
            Ok(())
        }

        fn other(
            &mut self,
            _msg_type: u8,
            _tag: u16,
            _body: &[u8],
            _pool: &BufPool,
        ) -> Result<PooledBuf, u32> {
            Err(cfs_9p::proto::EOPNOTSUPP)
        }
    }

    fn build_single_file_erofs(name: &str, digest: &[u8; 32], file_size: u64) -> Vec<u8> {
        let mut img = vec![0u8; 4096];
        img[0..4].copy_from_slice(&0xd078_629au32.to_le_bytes());
        img[4..8].copy_from_slice(&1u32.to_le_bytes());
        img[12..16].copy_from_slice(&1u32.to_le_bytes());

        img[1024..1028].copy_from_slice(&0xE0F5_E1E2u32.to_le_bytes());
        img[1024 + 12] = 12;
        let root_nid: u16 = 36;
        img[1024 + 14..1024 + 16].copy_from_slice(&root_nid.to_le_bytes());
        img[1024 + 80..1024 + 84].copy_from_slice(&0x4u32.to_le_bytes());

        let entries: Vec<(u64, &[u8])> = vec![
            (root_nid as u64, b"."),
            (root_nid as u64, b".."),
            (0, name.as_bytes()),
        ];
        let dir_size = entries.len() * 12 + 1 + 2 + name.len();
        let child_off = (1152 + 32 + dir_size + 31) & !31;
        let child_nid = (child_off / 32) as u64;

        img[child_off..child_off + 2].copy_from_slice(&8u16.to_le_bytes());
        img[child_off + 2..child_off + 4].copy_from_slice(&15u16.to_le_bytes());
        img[child_off + 4..child_off + 6].copy_from_slice(&0o100444u16.to_le_bytes());
        img[child_off + 8..child_off + 12].copy_from_slice(&(file_size as u32).to_le_bytes());
        let x = child_off + 32 + 12;
        let suffix = b"overlay.metacopy";
        img[x] = suffix.len() as u8;
        img[x + 1] = 4;
        img[x + 2..x + 4].copy_from_slice(&36u16.to_le_bytes());
        img[x + 4..x + 4 + 16].copy_from_slice(suffix);
        let v = x + 4 + 16;
        img[v + 1] = 36;
        img[v + 3] = 1;
        img[v + 4..v + 36].copy_from_slice(digest);

        let r = 1152;
        img[r..r + 2].copy_from_slice(&4u16.to_le_bytes());
        img[r + 4..r + 6].copy_from_slice(&0o040555u16.to_le_bytes());
        img[r + 8..r + 12].copy_from_slice(&(dir_size as u32).to_le_bytes());
        let db = r + 32;
        let mut name_pos = entries.len() * 12;
        for (i, (nid, ename)) in entries.iter().enumerate() {
            let e = db + i * 12;
            let nid = if i == 2 { child_nid } else { *nid };
            img[e..e + 8].copy_from_slice(&nid.to_le_bytes());
            img[e + 8..e + 10].copy_from_slice(&(name_pos as u16).to_le_bytes());
            img[db + name_pos..db + name_pos + ename.len()].copy_from_slice(ename);
            name_pos += ename.len();
        }
        img
    }

    #[test]
    fn unmodified_server_dots_dt_unknown_and_small_iounit() {
        let td = tempfile::tempdir().unwrap();
        let dst_cas = td.path().join("dst-cas");
        let payload: Vec<u8> = (0..(12 * 1024 + 37)).map(|i| (i % 251) as u8).collect();
        let obj_digest = fs_verity::compute_verity_sha256(&payload);
        let erofs_bytes = build_single_file_erofs("blob.bin", &obj_digest, payload.len() as u64);
        let digest = fs_verity::compute_verity_sha256(&erofs_bytes);
        let obj_digests = erofs::collect_objects(&erofs_bytes).unwrap();
        assert!(obj_digests.len() == 1 && obj_digests.contains(&obj_digest));

        let mut files = BTreeMap::new();
        files.insert("images/refs/nested/app.cfs".into(), erofs_bytes.clone());
        files.insert(
            "images/refs/nested/app.cfs.0123456789abcdef.sig".into(),
            b"sig-bytes".to_vec(),
        );
        let hx = hex::encode(obj_digest);
        files.insert(format!("objects/{}/{}", &hx[..2], &hx[2..]), payload.clone());

        CasStore::open_or_create(&dst_cas).unwrap();
        let srv_fs = QuirkServer::new(files, 1024);

        with_runtime(async move {
            let (c_io, s_io) = tokio::io::duplex(64 * 1024);
            let srv = tokio::spawn(cfs_9p::serve_stream(s_io, srv_fs));
            let client = Arc::new(Client9p::connect_stream(c_io).await.unwrap());

            let refs = list_refs_async(&client, None).await.unwrap();
            assert_eq!(refs.len(), 1);
            assert_eq!(refs[0].ref_name, "nested/app.cfs");
            assert_eq!(refs[0].erofs_size, erofs_bytes.len() as u64);
            assert_eq!(refs[0].sidecars, vec![".0123456789abcdef.sig".to_owned()]);

            let bundle = fetch_ref_bundle_async(&client, "nested/app.cfs", true)
                .await
                .unwrap();
            assert_eq!(bundle.digest, digest);
            assert_eq!(bundle.sidecars.len(), 1);
            assert_eq!(bundle.sidecars[0].data, b"sig-bytes");

            let report = pull_with_client(
                Arc::clone(&client),
                &PullOptions {
                    cas: dst_cas.clone(),
                    image: "nested/app.cfs".into(),
                    dest_image: None,
                    native_dir: None,
                    require_verity: false,
                    verify_existing: false,
                    unverified: true,
                    skip_hash: false,
                    verify: VerifyConfig::default(),
                },
                None,
            )
            .await
            .unwrap();
            assert_eq!(report.ref_name, "nested/app.cfs");
            assert_eq!(report.objects_transferred, 1);

            let got = fs::read(dst_cas.join(object_rel_path(&obj_digest))).unwrap();
            assert_eq!(got, payload);

            drop(client);
            srv.await.unwrap().unwrap();
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn should_delegate_to_oci_classifies_remotes_and_targets() {
        let s = |vals: &[&str]| vals.iter().map(|v| (*v).to_owned()).collect::<Vec<_>>();
        for remote in [
            "http://127.0.0.1:15031/cfs",
            "https://registry.example.com/cfs",
            "oci://ghcr.io/myorg",
            "ocidir:///srv/oci",
            "docker://ghcr.io/myorg",
            "ghcr.io/myorg",
        ] {
            assert!(
                should_delegate_to_oci(&s(&["initos-boot:20261227"]), None, Some(remote)),
                "expected default_remote={remote} to delegate to OCI"
            );
            assert!(
                should_delegate_to_oci(&s(&["initos-boot"]), Some(remote), None),
                "expected explicit_remote={remote} to delegate to OCI"
            );
        }

        for target in [
            "ssh://signer/app",
            "tcp://127.0.0.1:9000/app",
            "unix:///tmp/cfs.sock/app",
            "mux:///tmp/mux.sock/app",
            "file:///tmp/cas:app",
            "file:///tmp/cas/app",
            "user@host/app",
            "/tmp/cfs.sock/app",
            "./cfs.sock/app",
            "../cfs.sock/app",
        ] {
            assert!(
                !should_delegate_to_oci(
                    &s(&[target]),
                    None,
                    Some("http://127.0.0.1:15031/cfs")
                ),
                "expected non-OCI target={target} to stay on cfs"
            );
        }

        assert!(!should_delegate_to_oci(
            &s(&["app"]),
            Some("/tmp/cas"),
            Some("http://127.0.0.1:15031/cfs")
        ));
        assert!(!should_delegate_to_oci(
            &s(&["app"]),
            Some("file:///tmp/cas"),
            Some("http://127.0.0.1:15031/cfs")
        ));
        assert!(!should_delegate_to_oci(
            &s(&["app"]),
            Some("signer"),
            Some("http://127.0.0.1:15031/cfs")
        ));
        assert!(!should_delegate_to_oci(
            &s(&["builder.example.com/app"]),
            None,
            None
        ));
        assert!(should_delegate_to_oci(
            &s(&["oci://ghcr.io/myorg/app:v2"]),
            None,
            Some("signer")
        ));
    }

    #[test]
    fn parse_and_split_local_cas_targets() {
        let td = tempfile::tempdir().unwrap();
        let cas = td.path().join("cas");
        fs::create_dir_all(cas.join("images/refs")).unwrap();
        let sock = td.path().join("cfs.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();

        assert_eq!(
            RemoteTarget::parse(Some(cas.to_str().unwrap()), None).unwrap(),
            RemoteTarget::Local(cas.clone())
        );
        assert_eq!(
            RemoteTarget::parse(Some(&format!("file://{}", cas.display())), None).unwrap(),
            RemoteTarget::Local(cas.clone())
        );
        assert_eq!(
            RemoteTarget::parse(Some(sock.to_str().unwrap()), None).unwrap(),
            RemoteTarget::Unix(sock.clone())
        );
        assert_eq!(
            RemoteTarget::parse(Some(&format!("file://{}", sock.display())), None).unwrap(),
            RemoteTarget::Local(sock.clone())
        );

        let missing = td.path().join("missing-cas");
        assert_eq!(
            RemoteTarget::parse(Some(missing.to_str().unwrap()), None).unwrap(),
            RemoteTarget::Local(missing)
        );

        assert_eq!(
            split_target_spec("/path/to/cas:app", None, None, None).unwrap(),
            (RemoteTarget::Local(PathBuf::from("/path/to/cas")), "app.cfs".into())
        );
        assert_eq!(
            split_target_spec("/path/to/cas:nested/app", None, None, None).unwrap(),
            (
                RemoteTarget::Local(PathBuf::from("/path/to/cas")),
                "nested/app.cfs".into()
            )
        );
        assert_eq!(
            split_target_spec("./other-cas:app", None, None, None).unwrap(),
            (RemoteTarget::Local(PathBuf::from("./other-cas")), "app.cfs".into())
        );
        assert_eq!(
            split_target_spec("file:///path/to/cas:app", None, None, None).unwrap(),
            (RemoteTarget::Local(PathBuf::from("/path/to/cas")), "app.cfs".into())
        );
        assert_eq!(
            split_target_spec(&format!("{}/app", cas.display()), None, None, None).unwrap(),
            (RemoteTarget::Local(cas.clone()), "app.cfs".into())
        );
        assert_eq!(
            split_target_spec(&format!("{}/nested/app", cas.display()), None, None, None).unwrap(),
            (RemoteTarget::Local(cas.clone()), "nested/app.cfs".into())
        );
        assert_eq!(
            split_target_spec(&format!("{}/images/refs/app.cfs", cas.display()), None, None, None)
                .unwrap(),
            (RemoteTarget::Local(cas.clone()), "app.cfs".into())
        );
        assert_eq!(
            split_target_spec(
                &format!("file://{}/images/refs/nested/app", cas.display()),
                None,
                None,
                None
            )
            .unwrap(),
            (RemoteTarget::Local(cas.clone()), "nested/app.cfs".into())
        );
        assert_eq!(
            split_target_spec(&format!("{}/app", sock.display()), None, None, None).unwrap(),
            (RemoteTarget::Unix(sock), "app.cfs".into())
        );
        assert!(split_target_spec(cas.to_str().unwrap(), None, None, None).is_err());
        assert!(split_target_spec(&format!("{}/", cas.display()), None, None, None).is_err());
    }

    #[test]
    fn local_ref_from_oci_spec_normalizes_urls_and_tags() {
        assert_eq!(
            local_ref_from_oci_spec("http://127.0.0.1:15031/cfs/app:v2").unwrap(),
            "app.cfs"
        );
        assert_eq!(
            local_ref_from_oci_spec("initos-boot:latest").unwrap(),
            "initos-boot.cfs"
        );
        assert_eq!(
            local_ref_from_oci_spec("ghcr.io/myorg/pkg").unwrap(),
            "pkg.cfs"
        );
        assert!(local_ref_from_oci_spec("ocidir://").is_err());
    }
}
