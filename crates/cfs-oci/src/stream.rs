use std::io::{self, BufWriter, ErrorKind, Write};
use std::ops::RangeInclusive;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{ensure, Result};
use axum::body::{Body, Bytes};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::Response;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

use super::{layers::Layer, unknown, Registry, BLOB, DIGEST_HEADER};

const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

pub(super) async fn respond(
    registry: Arc<Registry>,
    layer: Layer,
    dir: PathBuf,
    digest: &str,
    head: bool,
    range: Option<HeaderValue>,
) -> Result<Response> {
    let layer = Arc::new(layer);
    let permit = registry.streams.clone().acquire_owned().await?;
    let live = {
        let (registry, layer, dir) = (registry.clone(), layer.clone(), dir.clone());
        tokio::task::spawn_blocking(move || layer.available(&registry, &dir)).await??
    };
    if !live {
        return Ok(unknown("BLOB_UNKNOWN"));
    }

    let range = range
        .filter(|_| !head)
        .and_then(|value| parse_range(value.to_str().ok()?, layer.size));
    let mut response = Response::builder().header(header::ACCEPT_RANGES, "bytes");
    let (start, length, partial) = match range {
        Some(Ok(range)) => {
            response = response.status(StatusCode::PARTIAL_CONTENT).header(
                header::CONTENT_RANGE,
                format!("bytes {}-{}/{}", range.start(), range.end(), layer.size),
            );
            (*range.start(), range.end() - range.start() + 1, true)
        }
        Some(Err(())) => {
            return Ok(response
                .status(StatusCode::RANGE_NOT_SATISFIABLE)
                .header(header::CONTENT_RANGE, format!("bytes */{}", layer.size))
                .body(Body::empty())?);
        }
        None => (0, layer.size, false),
    };
    response = response
        .header(header::CONTENT_TYPE, BLOB)
        .header(header::CONTENT_LENGTH, length)
        .header(header::ETAG, format!("\"{digest}\""))
        .header(DIGEST_HEADER, digest);
    if head {
        return Ok(response.body(Body::empty())?);
    }

    let (sender, receiver) = mpsc::channel(4);
    let digest = digest.to_owned();
    let stream_guard = registry.begin_request();
    tokio::task::spawn_blocking(move || {
        let _stream_guard = stream_guard;
        let _permit = permit;
        let indexed_range = partial && layer.indexed;
        let mut writer = StreamWriter {
            sender,
            input_remaining: if indexed_range { length } else { layer.size },
            skip: if indexed_range { 0 } else { start },
            remaining: length,
            hash: (!indexed_range).then(Sha256::new),
            tail: None,
            failed: false,
        };
        let output = BufWriter::with_capacity(128 * 1024, &mut writer);
        let result = if indexed_range {
            layer.render_range(&registry, &dir, output, start, length)
        } else {
            layer.render(&registry, &dir, output)
        };
        if let Err(error) = result.and_then(|()| writer.finish(&digest)) {
            if !writer.sender.is_closed() {
                let message = format!("rendering OCI layer {digest}: {error:#}");
                eprintln!("{message}");
                let _ = writer.sender.try_send(Err(io::Error::other(message)));
            }
        }
    });
    Ok(response.body(Body::from_stream(ReceiverStream::new(receiver)))?)
}

// None means ignore an invalid or unsupported header; Err means a valid
// single byte range that cannot overlap the representation.
fn parse_range(value: &str, size: u64) -> Option<Result<RangeInclusive<u64>, ()>> {
    fn number(value: &str) -> Option<u64> {
        if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        Some(value.bytes().fold(0u64, |parsed, byte| {
            parsed
                .saturating_mul(10)
                .saturating_add(u64::from(byte - b'0'))
        }))
    }

    let (unit, range) = value.trim().split_once('=')?;
    if !unit.eq_ignore_ascii_case("bytes") || range.contains(',') {
        return None;
    }
    let (start, end) = range.split_once('-')?;
    if start.is_empty() {
        let suffix = number(end)?;
        return Some(if suffix == 0 || size == 0 {
            Err(())
        } else {
            Ok(size.saturating_sub(suffix)..=size - 1)
        });
    }
    let start = number(start)?;
    let end = if end.is_empty() {
        u64::MAX
    } else {
        number(end)?
    };
    if end < start {
        return None;
    }
    Some(if start >= size {
        Err(())
    } else {
        Ok(start..=end.min(size - 1))
    })
}

struct StreamWriter {
    sender: mpsc::Sender<io::Result<Bytes>>,
    input_remaining: u64,
    skip: u64,
    remaining: u64,
    hash: Option<Sha256>,
    tail: Option<Bytes>,
    failed: bool,
}

impl StreamWriter {
    fn send(&self, bytes: Bytes) -> io::Result<()> {
        tokio::runtime::Handle::current().block_on(async {
            tokio::time::timeout(WRITE_TIMEOUT, self.sender.send(Ok(bytes)))
                .await
                .map_err(|_| ErrorKind::TimedOut)?
                .map_err(|_| ErrorKind::BrokenPipe.into())
        })
    }

    fn finish(&mut self, digest: &str) -> Result<()> {
        ensure!(
            self.input_remaining == 0 && self.remaining == 0,
            "OCI layer ended before its published size"
        );
        if let Some(hash) = self.hash.take() {
            ensure!(
                format!("sha256:{:x}", hash.finalize()) == digest,
                "OCI layer digest changed"
            );
        }
        // Do not let the client receive its complete Content-Length until
        // the encoder has finished and the full response has been verified.
        if let Some(tail) = self.tail.take() {
            self.send(tail)?;
        }
        Ok(())
    }
}

impl Write for StreamWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.failed || self.sender.is_closed() {
            return Err(ErrorKind::BrokenPipe.into());
        }
        let Some(input_remaining) = self.input_remaining.checked_sub(bytes.len() as u64) else {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "OCI layer exceeded its published size",
            ));
        };
        self.input_remaining = input_remaining;
        if let Some(hash) = &mut self.hash {
            hash.update(bytes);
        }
        let skipped = self.skip.min(bytes.len() as u64) as usize;
        self.skip -= skipped as u64;
        let count = self.remaining.min((bytes.len() - skipped) as u64) as usize;
        if count != 0 {
            let part = Bytes::copy_from_slice(&bytes[skipped..skipped + count]);
            self.remaining -= count as u64;
            if self.remaining == 0 {
                self.tail = Some(part);
            } else {
                if let Err(error) = self.send(part) {
                    self.failed = true;
                    return Err(error);
                }
            }
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
