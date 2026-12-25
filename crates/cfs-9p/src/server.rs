//! Generic single-connection async `9P2000.L` server loop backed by [`BufPool`].
//!
//! Handlers run inline per connection with no global fid-table mutex or per-read task spawn,
//! writing `Rread` payloads straight into pooled frames via [`proto::enc_rread_with`].

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::Path;

use anyhow::{Context, Result};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, BufWriter};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::mpsc;

use crate::pool::{BufPool, DEFAULT_MAX_LARGE, PooledBuf};
use crate::proto::{
    self, DEFAULT_MSIZE, Dec, DirEntry, EBADF, EINVAL, EIO, EOPNOTSUPP, IOHDRSZ, MAX_MSIZE,
    P9_VERSION, Qid, TATTACH, TCLUNK, TGETATTR, TLOPEN, TREAD, TREADDIR, TVERSION, TWALK,
};

pub const DEFAULT_SERVER_QUEUE: usize = 64;
const STREAM_BUF: usize = 256 * 1024;

/// Result of `Handler9p::getattr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attr9p {
    pub qid: Qid,
    pub mode: u32,
    pub size: u64,
}

/// Result of `Handler9p::read`.
pub enum ReadResult {
    /// Read completed directly into a pooled `Rread` frame.
    Frame(PooledBuf),
}

/// Per-connection synchronous `9P2000.L` read-only handler.
///
/// Each connection owns its own `Handler9p` instance, so fid maps and open file
/// descriptors require no mutexes. Return Linux errno values (`proto::ENOENT`, etc.)
/// to emit `Rlerror`.
pub trait Handler9p: Send + 'static {
    /// Clear all fids after `Tversion` negotiation.
    fn reset(&mut self);

    fn attach(&mut self, fid: u32, uname: &str, aname: &str) -> Result<Qid, u32>;

    fn walk(&mut self, fid: u32, newfid: u32, names: &[&str]) -> Result<Vec<Qid>, u32>;

    fn lopen(&mut self, fid: u32, flags: u32) -> Result<(Qid, u32), u32>;

    fn getattr(&mut self, fid: u32, req_mask: u64) -> Result<Attr9p, u32>;

    fn readdir(&mut self, fid: u32, offset: u64, max_bytes: usize) -> Result<Vec<DirEntry>, u32>;

    /// Serve `Tread(fid, offset, count)` by encoding into `pool` with `tag`
    /// (typically via [`proto::enc_rread_with`] or [`proto::enc_rread_pooled`]).
    fn read(
        &mut self,
        fid: u32,
        offset: u64,
        max_read: usize,
        tag: u16,
        pool: &BufPool,
    ) -> Result<PooledBuf, u32>;

    fn clunk(&mut self, fid: u32) -> Result<(), u32>;

    /// Optional hook for opcodes outside the minimal read-only subset.
    fn other(
        &mut self,
        _msg_type: u8,
        _tag: u16,
        _body: &[u8],
        _pool: &BufPool,
    ) -> Result<PooledBuf, u32> {
        Err(EOPNOTSUPP)
    }
}

/// Serve one multiplexed `9P2000.L` session over `stream` using pooled buffers.
pub async fn serve_stream<S, H>(stream: S, mut handler: H) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    H: Handler9p,
{
    let (rd, wr) = tokio::io::split(stream);
    let mut reader = BufReader::with_capacity(STREAM_BUF, rd);
    let (tx, mut rx) = mpsc::channel::<PooledBuf>(DEFAULT_SERVER_QUEUE);

    let writer_task = tokio::spawn(async move {
        let mut writer = BufWriter::with_capacity(STREAM_BUF, wr);
        while let Some(frame) = rx.recv().await {
            if writer.write_all(frame.as_slice()).await.is_err() {
                break;
            }
            while let Ok(next) = rx.try_recv() {
                if writer.write_all(next.as_slice()).await.is_err() {
                    return;
                }
            }
            if writer.flush().await.is_err() {
                break;
            }
        }
        let _ = writer.shutdown().await;
    });

    let mut msize = DEFAULT_MSIZE;
    let mut pool = BufPool::new(msize as usize, DEFAULT_MAX_LARGE);

    while let Some((msg_type, tag, body)) =
        proto::read_frame_pooled(&mut reader, msize.max(DEFAULT_MSIZE), &pool).await?
    {
        if msg_type == TVERSION {
            let mut dec = Dec::new(body.as_slice());
            let client_msize = dec.u32()?;
            let _ver = dec.str_ref()?;
            msize = client_msize.clamp(4096, MAX_MSIZE);
            if msize as usize != pool.large_slot_size() {
                pool = BufPool::new(msize as usize, DEFAULT_MAX_LARGE);
            }
            handler.reset();
            let resp = proto::enc_rversion_p(&pool, msize, P9_VERSION)?;
            drop(body);
            if tx.send(resp).await.is_err() {
                break;
            }
            continue;
        }

        let resp = match dispatch_inline(msg_type, tag, body.as_slice(), msize, &mut handler, &pool)
        {
            Ok(frame) => frame,
            Err(ecode) => proto::enc_rlerror_p(&pool, tag, ecode),
        };
        drop(body);
        if tx.send(resp).await.is_err() {
            break;
        }
    }

    drop(tx);
    let _ = writer_task.await;
    Ok(())
}

fn dispatch_inline<H: Handler9p>(
    msg_type: u8,
    tag: u16,
    body: &[u8],
    msize: u32,
    handler: &mut H,
    pool: &BufPool,
) -> Result<PooledBuf, u32> {
    let mut dec = Dec::new(body);
    match msg_type {
        TATTACH => {
            let fid = dec.u32().map_err(|_| EINVAL)?;
            let _afid = dec.u32().map_err(|_| EINVAL)?;
            let uname = dec.str_ref().map_err(|_| EINVAL)?;
            let aname = dec.str_ref().map_err(|_| EINVAL)?;
            let qid = handler.attach(fid, uname, aname)?;
            Ok(proto::enc_rattach_p(pool, tag, &qid))
        }
        TWALK => {
            let fid = dec.u32().map_err(|_| EINVAL)?;
            let newfid = dec.u32().map_err(|_| EINVAL)?;
            let nwname = dec.u16().map_err(|_| EINVAL)? as usize;
            if nwname > 16 {
                return Err(EINVAL);
            }
            let mut names = [""; 16];
            for slot in &mut names[..nwname] {
                *slot = dec.str_ref().map_err(|_| EINVAL)?;
            }
            let qids = handler.walk(fid, newfid, &names[..nwname])?;
            Ok(proto::enc_rwalk_p(pool, tag, &qids))
        }
        TLOPEN => {
            let fid = dec.u32().map_err(|_| EINVAL)?;
            let flags = dec.u32().map_err(|_| EINVAL)?;
            let (qid, iounit) = handler.lopen(fid, flags)?;
            let clamped = if iounit == 0 {
                msize.saturating_sub(IOHDRSZ)
            } else {
                iounit.min(msize.saturating_sub(IOHDRSZ))
            };
            Ok(proto::enc_rlopen_p(pool, tag, &qid, clamped))
        }
        TGETATTR => {
            let fid = dec.u32().map_err(|_| EINVAL)?;
            let req_mask = dec.u64().map_err(|_| EINVAL)?;
            let attr = handler.getattr(fid, req_mask)?;
            Ok(proto::enc_rgetattr_p(
                pool, tag, &attr.qid, attr.mode, attr.size,
            ))
        }
        TREADDIR => {
            let fid = dec.u32().map_err(|_| EINVAL)?;
            let offset = dec.u64().map_err(|_| EINVAL)?;
            let count = dec.u32().map_err(|_| EINVAL)?;
            let max_bytes = (count as usize).min(msize.saturating_sub(IOHDRSZ) as usize);
            let entries = handler.readdir(fid, offset, max_bytes)?;
            proto::enc_rreaddir_p(pool, tag, &entries, max_bytes).map_err(|_| EIO)
        }
        TREAD => {
            let fid = dec.u32().map_err(|_| EINVAL)?;
            let offset = dec.u64().map_err(|_| EINVAL)?;
            let count = dec.u32().map_err(|_| EINVAL)?;
            let max_read = (count as usize).min(msize.saturating_sub(IOHDRSZ) as usize);
            handler.read(fid, offset, max_read, tag, pool)
        }
        TCLUNK => {
            let fid = dec.u32().map_err(|_| EINVAL)?;
            handler.clunk(fid)?;
            Ok(proto::enc_rclunk_p(pool, tag))
        }
        other => {
            let _ = EBADF;
            handler.other(other, tag, body, pool)
        }
    }
}

/// Serve one `9P2000.L` session over stdin/stdout.
pub async fn serve_stdio<H: Handler9p>(handler: H) -> Result<()> {
    serve_stream(
        DuplexStdio {
            stdin: tokio::io::stdin(),
            stdout: tokio::io::stdout(),
        },
        handler,
    )
    .await
}

/// Accept loop on an already-bound TCP listener, spawning one `serve_stream` per peer.
pub async fn serve_tcp_listener<H, F>(listener: TcpListener, mut make_handler: F) -> Result<()>
where
    H: Handler9p,
    F: FnMut() -> Result<H>,
{
    loop {
        let (stream, _peer) = listener
            .accept()
            .await
            .context("accepting 9P TCP connection")?;
        let _ = stream.set_nodelay(true);
        let handler = make_handler()?;
        tokio::spawn(async move {
            let _ = serve_stream(stream, handler).await;
        });
    }
}

/// Bind `addr` and accept `9P2000.L` TCP sessions.
pub async fn serve_tcp<H, F>(addr: SocketAddr, make_handler: F) -> Result<()>
where
    H: Handler9p,
    F: FnMut() -> Result<H>,
{
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("binding 9P TCP listener on {addr}"))?;
    serve_tcp_listener(listener, make_handler).await
}

/// Accept loop on an already-bound Unix domain socket listener.
pub async fn serve_unix_listener<H, F>(listener: UnixListener, mut make_handler: F) -> Result<()>
where
    H: Handler9p,
    F: FnMut() -> Result<H>,
{
    loop {
        let (stream, _peer) = listener
            .accept()
            .await
            .context("accepting 9P Unix connection")?;
        let handler = make_handler()?;
        tokio::spawn(async move {
            let _ = serve_stream(stream, handler).await;
        });
    }
}

/// Bind `path` and accept `9P2000.L` Unix socket sessions.
pub async fn serve_unix<H, F>(path: &Path, make_handler: F) -> Result<()>
where
    H: Handler9p,
    F: FnMut() -> Result<H>,
{
    let listener = UnixListener::bind(path)
        .with_context(|| format!("binding 9P Unix listener on {path:?}"))?;
    serve_unix_listener(listener, make_handler).await
}

struct DuplexStdio {
    stdin: tokio::io::Stdin,
    stdout: tokio::io::Stdout,
}

impl AsyncRead for DuplexStdio {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stdin).poll_read(cx, buf)
    }
}

impl AsyncWrite for DuplexStdio {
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
