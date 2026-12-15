//! Read-only OCI Distribution API for composefs refs.

#![forbid(unsafe_code)]

mod layers;
pub mod prune;
mod stream;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::time::{Duration, Instant};

use anyhow::{ensure, Context, Result};
use axum::extract::{Request, State};
use axum::http::{header, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use cfs_cas::store::CasStore;
use rustix::fs::{flock, FlockOperation};
use rustix::io::Errno;
use serde_json::json;
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;
use time::{macros::format_description, Date};
use tokio::sync::{Mutex, Notify, Semaphore};
use tower::ServiceExt;
use tower_http::services::ServeFile;

const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const BLOB: &str = "application/octet-stream";
const DIGEST_HEADER: &str = "docker-content-digest";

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
                    .filter(|hex| valid_digest_hex(hex))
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
    let mut response = if !head && request.method() != Method::GET {
        let mut denied = error(
            StatusCode::METHOD_NOT_ALLOWED,
            "UNSUPPORTED",
            "read-only registry",
        );
        denied
            .headers_mut()
            .insert(header::ALLOW, "GET, HEAD".parse().unwrap());
        denied
    } else {
        match resolve(registry, request).await {
            Ok(response) => response,
            Err(err) => {
                eprintln!("OCI request failed: {err:#}");
                error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "UNKNOWN",
                    "could not serve image",
                )
            }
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
    let (path, digest, media_type) = match (endpoint, digest_hex(reference), selector) {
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
            let hex = digest_hex(&digest).context("invalid cached OCI tag digest")?;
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

fn digest_hex(digest: &str) -> Option<&str> {
    digest
        .strip_prefix("sha256:")
        .filter(|hex| valid_digest_hex(hex))
}

fn valid_digest_hex(hex: &str) -> bool {
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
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

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;

    let parent = path.parent().unwrap();
    let mut file = NamedTempFile::new_in(parent)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    File::open(parent)?.sync_all()?;
    Ok(())
}
