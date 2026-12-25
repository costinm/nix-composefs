//! Read-only OCI Distribution API for composefs refs.

#![forbid(unsafe_code)]

mod layers;
pub mod prune;
pub mod pull;
mod stream;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read};
use std::net::SocketAddr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::time::{Duration, Instant};

use anyhow::{bail, ensure, Context, Result};
use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use cfs_cas::store::{validate_ref_name, CasStore};
use cfs_cas::sync::list_served_refs;
use fs_verity::{is_valid_sha256_hex, parse_sha256_digest};
use rustix::fs::{flock, FlockOperation};
use rustix::io::Errno;
use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use time::{macros::format_description, Date};
use tokio::sync::{mpsc, Mutex, Notify, Semaphore};
use tower::ServiceExt;
use tower_http::services::ServeFile;

const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const BLOB: &str = "application/octet-stream";
const DIGEST_HEADER: &str = "docker-content-digest";
const X_CFS_DIGEST: &str = "x-cfs-digest";
const X_CFS_SIG: &str = "x-cfs-sig";
const IMMUTABLE_CACHE: &str = "public, max-age=31536000, immutable";

struct Registry {
    cas: PathBuf,
    cache: PathBuf,
    generation: StdMutex<HashMap<PathBuf, Weak<Mutex<()>>>>,
    manifest_work: Arc<Semaphore>,
    streams: Arc<Semaphore>,
}

impl Registry {
    fn publication_lock(&self, path: &Path) -> Arc<Mutex<()>> {
        let mut locks = self.generation.lock().unwrap();
        if let Some(lock) = locks.get(path).and_then(Weak::upgrade) {
            return lock;
        }
        locks.retain(|_, lock| lock.strong_count() != 0);
        let lock = Arc::new(Mutex::new(()));
        locks.insert(path.to_owned(), Arc::downgrade(&lock));
        lock
    }
}

struct DropNotify(Arc<Notify>);

impl Drop for DropNotify {
    fn drop(&mut self) {
        self.0.notify_one();
    }
}

struct StdioIo {
    stdin: tokio::io::Stdin,
    stdout: tokio::io::Stdout,
    _done: DropNotify,
}

impl tokio::io::AsyncRead for StdioIo {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.stdin).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for StdioIo {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.stdout).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.stdout).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.stdout).poll_shutdown(cx)
    }
}

struct StdioListener {
    io: Option<StdioIo>,
}

impl axum::serve::Listener for StdioListener {
    type Io = StdioIo;
    type Addr = ();

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        if let Some(io) = self.io.take() {
            (io, ())
        } else {
            std::future::pending().await
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(())
    }
}

enum TagSelector {
    Incremental,
    Sharded,
    Single,
    From(String),
    Since(i64),
}

impl TagSelector {
    fn from_tag(tag: &str) -> Option<Self> {
        match tag {
            "latest" => Some(Self::Incremental),
            "sharded" => Some(Self::Sharded),
            "single" => Some(Self::Single),
            _ => {
                if let Some(hex) = tag
                    .strip_prefix("from-")
                    .filter(|hex| is_valid_sha256_hex(hex))
                {
                    return Some(Self::From(format!("sha256:{hex}")));
                }
                let date = tag.strip_prefix("since-").filter(|date| date.len() == 10)?;
                let date = Date::parse(date, format_description!("[year]-[month]-[day]")).ok()?;
                Some(Self::Since(date.midnight().assume_utc().unix_timestamp()))
            }
        }
    }
}

pub fn serve(cas: PathBuf, cache: PathBuf, listen: Option<SocketAddr>) -> Result<()> {
    let cas = CasStore::open_existing(&cas)?.root().to_path_buf();

    ensure!(
        !cache.join("blobs").try_exists()?,
        "{} is a legacy OCI cache containing stored layers; use a fresh cache directory",
        cache.display()
    );
    fs::create_dir_all(cache.join("configs"))?;
    fs::create_dir_all(cache.join("recipes"))?;

    let registry = Arc::new(Registry {
        cas,
        cache,
        generation: Default::default(),
        manifest_work: Arc::new(Semaphore::new(8)),
        streams: Arc::new(Semaphore::new(32)),
    });
    let app = Router::new().fallback(pull).with_state(registry);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let res: Result<()> = rt.block_on(async {
        if let Some(addr) = listen {
            let listener = tokio::net::TcpListener::bind(addr).await?;
            eprintln!(
                "OCI registry listening on http://{}",
                listener.local_addr()?
            );
            axum::serve(listener, app).await?;
            return Ok(());
        }

        let done = Arc::new(Notify::new());
        let listener = StdioListener {
            io: Some(StdioIo {
                stdin: tokio::io::stdin(),
                stdout: tokio::io::stdout(),
                _done: DropNotify(Arc::clone(&done)),
            }),
        };
        axum::serve(listener, app)
            .with_graceful_shutdown(async move { done.notified().await })
            .await?;
        Ok(())
    });
    rt.shutdown_timeout(Duration::from_millis(50));
    res
}

fn acquire_flock_fd_with_timeout(
    file: File,
    path: &Path,
    exclusive: bool,
    timeout: Duration,
    label: &str,
) -> Result<File> {
    let op = if exclusive {
        FlockOperation::NonBlockingLockExclusive
    } else {
        FlockOperation::NonBlockingLockShared
    };
    let deadline = Instant::now() + timeout;
    loop {
        match flock(&file, op) {
            Ok(()) => return Ok(file),
            Err(Errno::INTR) => continue,
            Err(Errno::WOULDBLOCK) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                return Err(anyhow::Error::new(e))
                    .with_context(|| format!("locking {label} {}", path.display()));
            }
        }
    }
}

pub(crate) fn acquire_flock_with_timeout(
    path: &Path,
    exclusive: bool,
    timeout: Duration,
    label: &str,
) -> Result<File> {
    let file =
        File::open(path).with_context(|| format!("opening {label} {}", path.display()))?;
    acquire_flock_fd_with_timeout(file, path, exclusive, timeout, label)
}

pub(crate) fn acquire_publish_locks(
    cache: &Path,
    publication: &Path,
    timeout: Duration,
) -> Result<(File, File)> {
    let cache_lock = acquire_flock_with_timeout(cache, false, timeout, "OCI cache")?;
    fs::create_dir_all(publication)
        .with_context(|| format!("creating OCI publication {}", publication.display()))?;
    let lock_path = publication.join(".publish.lock");
    let pub_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .with_context(|| format!("opening OCI publication lock {}", lock_path.display()))?;
    let pub_lock =
        acquire_flock_fd_with_timeout(pub_file, &lock_path, true, timeout, "OCI publication")?;
    Ok((cache_lock, pub_lock))
}

async fn pull(State(registry): State<Arc<Registry>>, request: Request) -> Response {
    let head = request.method() == Method::HEAD;
    let path = request.uri().path();
    let is_rest = path == "/refs" || path.starts_with("/refs/") || path.starts_with("/objects/");
    if !head && request.method() != Method::GET {
        let mut denied = if is_rest {
            rest_error(StatusCode::METHOD_NOT_ALLOWED, "read-only server")
        } else {
            let mut resp = error(
                StatusCode::METHOD_NOT_ALLOWED,
                "UNSUPPORTED",
                "read-only registry",
            );
            resp.headers_mut().insert(
                "docker-distribution-api-version",
                "registry/2.0".parse().unwrap(),
            );
            resp
        };
        denied
            .headers_mut()
            .insert(header::ALLOW, "GET, HEAD".parse().unwrap());
        return denied;
    }

    if is_rest {
        let mut response = match resolve_rest(registry, request, head).await {
            Ok(response) => response,
            Err(err) => {
                eprintln!("REST request failed: {err:#}");
                rest_error(StatusCode::INTERNAL_SERVER_ERROR, "could not serve request")
            }
        };
        if head {
            *response.body_mut() = axum::body::Body::empty();
        }
        return response;
    }

    let mut response = match resolve(registry, request).await {
        Ok(response) => response,
        Err(err) => {
            eprintln!("OCI request failed: {err:#}");
            error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "UNKNOWN",
                "could not serve image",
            )
        }
    };
    response.headers_mut().insert(
        "docker-distribution-api-version",
        "registry/2.0".parse().unwrap(),
    );
    if head {
        *response.body_mut() = axum::body::Body::empty();
    }
    response
}

#[derive(Serialize)]
struct RestRefEntry {
    ref_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    leaf_ref: Option<String>,
    erofs_digest: String,
    erofs_size: u64,
    sigs: Vec<String>,
}

async fn resolve_rest(registry: Arc<Registry>, request: Request, head: bool) -> Result<Response> {
    let path = request.uri().path().to_owned();
    let query = request.uri().query().map(str::to_owned);

    if path == "/refs" {
        let prefix = match parse_query_param(query.as_deref(), "prefix") {
            Ok(p) => p,
            Err(e) => return Ok(rest_error(StatusCode::BAD_REQUEST, format!("{e:#}"))),
        };
        if let Some(ref p) = prefix {
            if p.is_empty() {
                return Ok(rest_error(StatusCode::BAD_REQUEST, "empty prefix"));
            }
            if let Err(e) = validate_ref_name(p) {
                return Ok(rest_error(StatusCode::BAD_REQUEST, format!("{e:#}")));
            }
        }
        let cas = registry.cas.clone();
        let res = tokio::task::spawn_blocking(move || list_served_refs(&cas, prefix.as_deref()))
            .await
            .context("joining list_served_refs task")?;
        return match res {
            Ok(refs) => {
                let body: Vec<RestRefEntry> = refs
                    .into_iter()
                    .map(|e| RestRefEntry {
                        ref_name: e.ref_name,
                        leaf_ref: e.leaf_ref,
                        erofs_digest: hex::encode(e.erofs_digest),
                        erofs_size: e.erofs_size,
                        sigs: e.sidecars,
                    })
                    .collect();
                let mut resp = Json(body).into_response();
                resp.headers_mut()
                    .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
                Ok(resp)
            }
            Err(e) => Ok(rest_error(StatusCode::NOT_FOUND, format!("{e:#}"))),
        };
    }

    if let Some(raw_ref) = path.strip_prefix("/refs/") {
        let ref_name = match percent_decode(raw_ref)
            .and_then(|name| validate_ref_name(&name).map(|_| name))
        {
            Ok(n) => n,
            Err(e) => return Ok(rest_error(StatusCode::BAD_REQUEST, format!("{e:#}"))),
        };
        let cas = registry.cas.clone();
        let res = tokio::task::spawn_blocking(move || -> Result<Option<_>> {
            let store = CasStore::open_existing(&cas)?;
            store.read_ref_bundle(&ref_name)
        })
        .await
        .context("joining read_ref_bundle task")?;
        return match res {
            Ok(Some(bundle)) => {
                let digest_hex = hex::encode(bundle.digest);
                let mut resp = axum::response::Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, BLOB)
                    .header(header::CONTENT_LENGTH, bundle.erofs.len())
                    .header(header::CACHE_CONTROL, "no-cache")
                    .header(header::ETAG, format!("\"{digest_hex}\""))
                    .header(X_CFS_DIGEST, &digest_hex);
                for sc in &bundle.sidecars {
                    let val = format!("{}:{}", sc.suffix, BASE64.encode(&sc.data));
                    resp = resp.header(X_CFS_SIG, val);
                }
                let body = if head {
                    axum::body::Body::empty()
                } else {
                    axum::body::Body::from(bundle.erofs)
                };
                Ok(resp.body(body)?)
            }
            Ok(None) => Ok(rest_error(StatusCode::NOT_FOUND, "composefs ref not found")),
            Err(e) => Ok(rest_error(StatusCode::NOT_FOUND, format!("{e:#}"))),
        };
    }

    if let Some(rest) = path.strip_prefix("/objects/") {
        let (digest, shard, tail) = match parse_object_digest_path(rest) {
            Ok(v) => v,
            Err(e) => return Ok(rest_error(StatusCode::BAD_REQUEST, format!("{e:#}"))),
        };
        let digest_hex = format!("{shard}{tail}");
        let cas = registry.cas.clone();
        let cas_path = cas.join("objects").join(&shard).join(&tail);
        let res = tokio::task::spawn_blocking(move || -> Result<Option<(File, u64)>> {
            let store = match CasStore::open_existing(&cas) {
                Ok(s) => s,
                Err(_) => return Ok(None),
            };
            store.open_object_for_send(&digest)
        })
        .await
        .context("joining open_object_for_send task")?;
        return match res {
            Ok(Some((file, size))) => {
                if head {
                    return Ok(axum::response::Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, BLOB)
                        .header(header::CONTENT_LENGTH, size)
                        .header(header::ETAG, format!("\"{digest_hex}\""))
                        .header(header::CACHE_CONTROL, IMMUTABLE_CACHE)
                        .body(axum::body::Body::empty())?);
                }
                if cas_path.is_file() {
                    let mut resp = ServeFile::new_with_mime(cas_path, &BLOB.parse()?)
                        .oneshot(request)
                        .await?
                        .into_response();
                    if resp.status().is_success() || resp.status() == StatusCode::NOT_MODIFIED {
                        resp.headers_mut().insert(
                            header::CACHE_CONTROL,
                            HeaderValue::from_static(IMMUTABLE_CACHE),
                        );
                        resp.headers_mut()
                            .insert(header::ETAG, HeaderValue::from_str(&format!("\"{digest_hex}\""))?);
                    }
                    return Ok(resp);
                }
                // Fallback for indexed (`--no-copy`) objects not materialized at objects/xx/<62-hex>.
                let (tx, rx) = mpsc::channel::<io::Result<Vec<u8>>>(4);
                tokio::task::spawn_blocking(move || {
                    let mut file = file;
                    let mut buf = vec![0u8; 64 * 1024];
                    loop {
                        match file.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                if tx.blocking_send(Ok(buf[..n].to_vec())).is_err() {
                                    break;
                                }
                            }
                            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                            Err(e) => {
                                let _ = tx.blocking_send(Err(e));
                                break;
                            }
                        }
                    }
                });
                let body =
                    axum::body::Body::from_stream(tokio_stream::wrappers::ReceiverStream::new(rx));
                Ok(axum::response::Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, BLOB)
                    .header(header::CONTENT_LENGTH, size)
                    .header(header::ETAG, format!("\"{digest_hex}\""))
                    .header(header::CACHE_CONTROL, IMMUTABLE_CACHE)
                    .body(body)?)
            }
            Ok(None) => Ok(rest_error(StatusCode::NOT_FOUND, "object not found")),
            Err(e) => Ok(rest_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}"))),
        };
    }

    Ok(rest_error(StatusCode::NOT_FOUND, "not found"))
}

fn rest_error(status: StatusCode, message: impl Into<String>) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        message.into(),
    )
        .into_response()
}

fn parse_object_digest_path(rest: &str) -> Result<([u8; 32], String, String)> {
    let (shard, tail) = rest
        .split_once('/')
        .with_context(|| format!("invalid object digest path {rest:?}"))?;
    ensure!(
        shard.len() == 2 && tail.len() == 62 && !tail.contains('/'),
        "invalid object digest path {rest:?}"
    );
    let full = format!("{shard}{tail}");
    ensure!(
        is_valid_sha256_hex(&full),
        "expected 64 lowercase hex chars, got {full:?}"
    );
    let raw = hex::decode(&full).context("decoding digest hex")?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok((out, shard.to_owned(), tail.to_owned()))
}

fn percent_decode(s: &str) -> Result<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            ensure!(i + 2 < bytes.len(), "truncated percent-encoding in {s:?}");
            let hi = from_hex_nibble(bytes[i + 1])?;
            let lo = from_hex_nibble(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).with_context(|| format!("percent-decoded value is not UTF-8: {s:?}"))
}

fn from_hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => bail!("invalid hex digit {:?}", b as char),
    }
}

fn parse_query_param(query: Option<&str>, key: &str) -> Result<Option<String>> {
    let Some(q) = query else {
        return Ok(None);
    };
    if q.is_empty() {
        return Ok(None);
    }
    let mut found = None;
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair
            .split_once('=')
            .with_context(|| format!("malformed query parameter {pair:?}"))?;
        if k == key {
            found = Some(percent_decode(v)?);
        }
    }
    Ok(found)
}

async fn resolve(registry: Arc<Registry>, mut request: Request) -> Result<Response> {
    let path = request.uri().path();
    if path == "/v2/" {
        return Ok(Json(json!({})).into_response());
    }
    let Some((repo, endpoint, reference)) = path
        .strip_prefix("/v2/composefs/")
        .or_else(|| path.strip_prefix("/v2/cfs/"))
        .and_then(|path| path.rsplit_once('/'))
        .and_then(|(path, reference)| {
            path.rsplit_once('/')
                .map(|(repo, endpoint)| (repo, endpoint, reference))
        })
        .filter(|(repo, _, _)| valid_ref(repo))
    else {
        return Ok(unknown("NAME_UNKNOWN"));
    };
    let mut publication_key = Sha256::new();
    publication_key.update(registry.cas.as_os_str().as_bytes());
    publication_key.update(b"\0");
    publication_key.update(repo);
    let publication = registry
        .cache
        .join(format!("repos/{:x}", publication_key.finalize()));

    let selector = TagSelector::from_tag(reference);
    let mutable_tag = endpoint == "manifests" && selector.is_some();
    let (path, digest, media_type) = match (endpoint, parse_sha256_digest(reference), selector) {
        ("blobs", Some(hex), _) => {
            let dir = publication.join("layers").join(hex);
            if let Some(record) = optional(tokio::fs::read(dir.join("recipe.json")).await)? {
                let headers = request.headers();
                let mut ranges = headers.get_all(header::RANGE).iter();
                let range = ranges.next().filter(|_| {
                    ranges.next().is_none()
                        && headers.get(header::IF_RANGE).is_none_or(|if_range| {
                            if_range
                                .as_bytes()
                                .strip_prefix(b"\"")
                                .and_then(|etag| etag.strip_suffix(b"\""))
                                == Some(reference.as_bytes())
                        })
                });
                return stream::respond(
                    registry,
                    serde_json::from_slice(&record)?,
                    dir,
                    reference,
                    request.method() == Method::HEAD,
                    range.cloned(),
                )
                .await;
            }
            (
                publication.join("configs").join(hex),
                reference.to_owned(),
                BLOB,
            )
        }
        ("blobs", None, _) => return Ok(unknown("BLOB_UNKNOWN")),
        ("manifests", Some(hex), _) => {
            let digest = reference.to_owned();
            let path = publication.join("manifests").join(hex);
            let checked_digest = digest.clone();
            let permit = registry.manifest_work.clone().acquire_owned().await?;
            if !tokio::task::spawn_blocking(move || {
                let _permit = permit;
                registry.manifest_available(&publication, &checked_digest, usize::MAX)
            })
            .await??
            {
                return Ok(unknown("MANIFEST_UNKNOWN"));
            }
            (path, digest, MANIFEST)
        }
        ("manifests", None, Some(selector)) => {
            let guard = registry.publication_lock(&publication).lock_owned().await;
            let permit = registry.manifest_work.clone().acquire_owned().await?;
            let repo = repo.to_owned();
            let tag = reference.to_owned();
            let digest = tokio::task::spawn_blocking(move || {
                let _guard = guard;
                let _permit = permit;
                registry
                    .publish(&repo, &tag, selector, &publication)
                    .map(|digest| digest.map(|digest| (publication, digest)))
            })
            .await??;
            let Some((publication, digest)) = digest else {
                return Ok(unknown("MANIFEST_UNKNOWN"));
            };
            let hex = parse_sha256_digest(&digest).context("invalid cached OCI tag digest")?;
            let path = publication.join("manifests").join(hex);
            (path, digest, MANIFEST)
        }
        ("manifests", _, _) => return Ok(unknown("MANIFEST_UNKNOWN")),
        _ => return Ok(unknown("NAME_UNKNOWN")),
    };

    if mutable_tag {
        // Distinct versions of a tag can be generated in the same second.
        request.headers_mut().remove(header::IF_MODIFIED_SINCE);
    }
    let mut response = ServeFile::new_with_mime(path, &media_type.parse()?)
        .oneshot(request)
        .await?
        .into_response();
    if response.status() == StatusCode::NOT_FOUND {
        return Ok(unknown(if media_type == BLOB {
            "BLOB_UNKNOWN"
        } else {
            "MANIFEST_UNKNOWN"
        }));
    }
    if response.status().is_success() {
        response
            .headers_mut()
            .insert(DIGEST_HEADER, digest.parse()?);
    }
    if mutable_tag {
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, "no-cache".parse()?);
    }
    Ok(response)
}

fn valid_ref(name: &str) -> bool {
    fn alnum(byte: u8) -> bool {
        byte.is_ascii_lowercase() || byte.is_ascii_digit()
    }

    // OCI repository path components: alphanumeric runs separated by a dot,
    // one or two underscores, or one or more hyphens.
    name.len() <= 255 - "composefs/".len()
        && name.split('/').all(|component| {
            let mut rest = component.as_bytes();
            loop {
                let run = rest.iter().take_while(|&&byte| alnum(byte)).count();
                if run == 0 {
                    return false;
                }
                rest = &rest[run..];
                rest = match rest {
                    [] => return true,
                    [b'.', rest @ ..] | [b'_', b'_', rest @ ..] | [b'_', rest @ ..] => rest,
                    [b'-', ..] => &rest[rest.iter().take_while(|&&b| b == b'-').count()..],
                    _ => return false,
                };
            }
        })
}

fn unknown(code: &'static str) -> Response {
    error(StatusCode::NOT_FOUND, code, "reference not found")
}

fn error(status: StatusCode, code: &'static str, message: &'static str) -> Response {
    (
        status,
        Json(json!({"errors": [{"code": code, "message": message}]})),
    )
        .into_response()
}

fn optional<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}
