//! Pipelined async `9P2000.L` client backed by [`BufPool`].

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use anyhow::{Context, Result, bail, ensure};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, BufWriter};
use tokio::net::{TcpStream, UnixStream};
use tokio::sync::{mpsc, oneshot};

use crate::pool::{BufPool, DEFAULT_MAX_LARGE, PooledBuf};
use crate::proto::{
    self, DEFAULT_MSIZE, Dec, DirEntry, EIO, GETATTR_BASIC, IOHDRSZ, MAX_MSIZE, NOFID, NOTAG,
    P9_VERSION, RATTACH, RGETATTR, RLERROR, RLOPEN, RREAD, RREADDIR, RVERSION, RWALK, TATTACH,
    TCLUNK, TGETATTR, TLOPEN, TREAD, TREADDIR, TWALK,
};

const MAX_IN_FLIGHT_QUEUE: usize = 64;
const STREAM_BUF: usize = 256 * 1024;

type PendingMap = Arc<StdMutex<HashMap<u16, oneshot::Sender<Result<(u8, PooledBuf)>>>>>;

/// Pipelined async `9P2000.L` client sharing a single multiplexed stream via `tag[2]`.
pub struct Client9p {
    tx: mpsc::Sender<PooledBuf>,
    pending: PendingMap,
    pool: Arc<BufPool>,
    next_tag: AtomicU16,
    next_fid: AtomicU32,
    msize: u32,
    max_io: u32,
    reader_task: tokio::task::JoinHandle<()>,
    writer_task: tokio::task::JoinHandle<()>,
}

impl Drop for Client9p {
    fn drop(&mut self) {
        self.reader_task.abort();
        self.writer_task.abort();
    }
}

impl Client9p {
    pub async fn connect_stream<S>(stream: S) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::connect_stream_with_msize(stream, DEFAULT_MSIZE).await
    }

    pub async fn connect_stream_with_msize<S>(stream: S, requested_msize: u32) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let req_msize = requested_msize.clamp(4096, MAX_MSIZE);
        let pool = Arc::new(BufPool::new(
            req_msize.max(DEFAULT_MSIZE) as usize,
            DEFAULT_MAX_LARGE,
        ));
        let (rd, wr) = tokio::io::split(stream);
        let mut reader = BufReader::with_capacity(STREAM_BUF, rd);
        let (tx, mut rx) = mpsc::channel::<PooledBuf>(MAX_IN_FLIGHT_QUEUE);
        let pending: PendingMap = Arc::new(StdMutex::new(HashMap::new()));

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
        });

        let (ver_tx, ver_rx) = oneshot::channel();
        pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(NOTAG, ver_tx);
        tx.send(proto::enc_tversion_p(&pool, req_msize, P9_VERSION)?)
            .await?;

        let pending_rd = Arc::clone(&pending);
        let pool_rd = Arc::clone(&pool);
        let reader_task = tokio::spawn(async move {
            loop {
                match proto::read_frame_pooled(&mut reader, MAX_MSIZE, &pool_rd).await {
                    Ok(Some((msg_type, tag, body))) => {
                        let waiter = pending_rd
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&tag);
                        if let Some(w) = waiter {
                            let _ = w.send(Ok((msg_type, body)));
                        }
                    }
                    Ok(None) => {
                        let mut map = pending_rd.lock().unwrap_or_else(|e| e.into_inner());
                        for (_, waiter) in map.drain() {
                            let _ = waiter.send(Err(anyhow::anyhow!("9P peer closed stream")));
                        }
                        break;
                    }
                    Err(err) => {
                        let msg = format!("{err:#}");
                        let mut map = pending_rd.lock().unwrap_or_else(|e| e.into_inner());
                        for (_, waiter) in map.drain() {
                            let _ = waiter.send(Err(anyhow::anyhow!(msg.clone())));
                        }
                        break;
                    }
                }
            }
        });

        let (mtype, vbody) = ver_rx.await.context("waiting for 9P Rversion")??;
        ensure!(mtype == RVERSION, "expected Rversion, got {mtype}");
        let mut dec = Dec::new(vbody.as_slice());
        let msize = dec.u32()?;
        let ver = dec.str_ref()?;
        ensure!(
            ver == P9_VERSION,
            "server negotiated unsupported version {ver:?}"
        );
        let max_io = msize.saturating_sub(IOHDRSZ);
        drop(vbody);

        let client = Self {
            tx,
            pending,
            pool,
            next_tag: AtomicU16::new(1),
            next_fid: AtomicU32::new(1),
            msize,
            max_io,
            reader_task,
            writer_task,
        };

        let (atype, _) = client
            .call(TATTACH, |pool, tag| proto::enc_tattach_p(pool, tag, 0))
            .await?;
        ensure!(atype == RATTACH, "expected Rattach, got {atype}");
        Ok(client)
    }

    pub fn msize(&self) -> u32 {
        self.msize
    }

    pub fn max_io(&self) -> u32 {
        self.max_io
    }

    pub fn pool(&self) -> &Arc<BufPool> {
        &self.pool
    }

    fn alloc_tag(&self) -> u16 {
        loop {
            let t = self.next_tag.fetch_add(1, Ordering::Relaxed);
            if t != 0 && t != NOTAG {
                return t;
            }
        }
    }

    fn alloc_fid(&self) -> u32 {
        loop {
            let f = self.next_fid.fetch_add(1, Ordering::Relaxed);
            if f != 0 && f != NOFID {
                return f;
            }
        }
    }

    async fn call<F>(&self, _op: u8, build: F) -> Result<(u8, PooledBuf)>
    where
        F: FnOnce(&BufPool, u16) -> Result<PooledBuf>,
    {
        let tag = self.alloc_tag();
        let frame = build(&self.pool, tag)?;
        let (resp_tx, resp_rx) = oneshot::channel();
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(tag, resp_tx);
        if self.tx.send(frame).await.is_err() {
            self.pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&tag);
            bail!("9P connection closed");
        }
        let (mtype, body) = resp_rx.await.context("9P response channel closed")??;
        if mtype == RLERROR {
            let ecode = Dec::new(body.as_slice()).u32().unwrap_or(EIO);
            bail!("9P error (errno={ecode})");
        }
        Ok((mtype, body))
    }

    /// Enqueue a `Tread` without awaiting its reply, enabling pipelined range fetches.
    pub async fn start_read_range(
        &self,
        fid: u32,
        offset: u64,
        count: u32,
    ) -> Result<oneshot::Receiver<Result<(u8, PooledBuf)>>> {
        let tag = self.alloc_tag();
        let frame = proto::enc_tread_p(&self.pool, tag, fid, offset, count);
        let (resp_tx, resp_rx) = oneshot::channel();
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(tag, resp_tx);
        if self.tx.send(frame).await.is_err() {
            self.pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&tag);
            bail!("9P connection closed");
        }
        Ok(resp_rx)
    }

    /// Decode an `Rread` reply into a zero-copy [`PooledBuf`] view over the payload bytes.
    pub fn decode_rread(res: (u8, PooledBuf)) -> Result<PooledBuf> {
        let (mtype, mut body) = res;
        if mtype == RLERROR {
            let ecode = Dec::new(body.as_slice()).u32().unwrap_or(EIO);
            bail!("9P error (errno={ecode})");
        }
        ensure!(mtype == RREAD, "expected Rread, got {mtype}");
        ensure!(body.len() >= 4, "truncated Rread count");
        let len = u32::from_le_bytes(body.as_slice()[0..4].try_into().unwrap()) as usize;
        ensure!(body.len() == 4 + len, "Rread length mismatch");
        body.advance(4);
        Ok(body)
    }

    /// Walk `path` from the attached root fid (0) and open it read-only.
    pub async fn walk_open(&self, path: &[&str]) -> Result<u32> {
        self.walk_open_iounit(path).await.map(|(fid, _)| fid)
    }

    /// Walk `path` from the attached root fid (0), open it read-only, and return
    /// `(fid, effective_max_io)` clamped to any non-zero `Rlopen.iounit`.
    pub async fn walk_open_iounit(&self, path: &[&str]) -> Result<(u32, u32)> {
        let fid = self.alloc_fid();
        let (mtype, body) = self
            .call(TWALK, |pool, tag| proto::enc_twalk_p(pool, tag, 0, fid, path))
            .await?;
        ensure!(mtype == RWALK, "expected Rwalk, got {mtype}");
        let nwqid = Dec::new(body.as_slice()).u16()? as usize;
        drop(body);
        if nwqid != path.len() {
            self.clunk(fid).await;
            bail!("incomplete 9P walk ({nwqid} != {})", path.len());
        }
        let (otype, obody) = match self
            .call(TLOPEN, |pool, tag| Ok(proto::enc_tlopen_p(pool, tag, fid, 0)))
            .await
        {
            Ok(v) => v,
            Err(e) => {
                self.clunk(fid).await;
                return Err(e);
            }
        };
        if otype != RLOPEN {
            self.clunk(fid).await;
            bail!("expected Rlopen, got {otype}");
        }
        let mut dec = Dec::new(obody.as_slice());
        let _qid = dec.qid()?;
        let iounit = dec.u32()?;
        let effective_io = if iounit == 0 {
            self.max_io
        } else {
            iounit.min(self.max_io)
        };
        Ok((fid, effective_io))
    }

    /// Query basic attributes (`mode`, `size`) for an open or walked `fid`.
    pub async fn getattr(&self, fid: u32) -> Result<(u32, u64)> {
        let (mtype, body) = self
            .call(TGETATTR, |pool, tag| {
                Ok(proto::enc_tgetattr_p(pool, tag, fid, GETATTR_BASIC))
            })
            .await?;
        ensure!(mtype == RGETATTR, "expected Rgetattr, got {mtype}");
        let mut dec = Dec::new(body.as_slice());
        let _valid = dec.u64()?;
        let _qid = dec.qid()?;
        let mode = dec.u32()?;
        let _uid = dec.u32()?;
        let _gid = dec.u32()?;
        let _nlink = dec.u64()?;
        let _rdev = dec.u64()?;
        let size = dec.u64()?;
        Ok((mode, size))
    }

    /// Walk `path` without opening and return `(mode, size)` via `Tgetattr`.
    pub async fn stat_path(&self, path: &[&str]) -> Result<(u32, u64)> {
        let fid = self.alloc_fid();
        let (mtype, body) = self
            .call(TWALK, |pool, tag| proto::enc_twalk_p(pool, tag, 0, fid, path))
            .await?;
        ensure!(mtype == RWALK, "expected Rwalk, got {mtype}");
        let nwqid = Dec::new(body.as_slice()).u16()? as usize;
        drop(body);
        if nwqid != path.len() {
            self.clunk(fid).await;
            bail!("incomplete 9P walk ({nwqid} != {})", path.len());
        }
        let res = self.getattr(fid).await;
        self.clunk(fid).await;
        res
    }

    /// Read all directory entries under `fid`.
    pub async fn readdir_all(&self, fid: u32) -> Result<Vec<DirEntry>> {
        let mut entries = Vec::new();
        let mut offset = 0u64;
        loop {
            let (mtype, body) = self
                .call(TREADDIR, |pool, tag| {
                    Ok(proto::enc_treaddir_p(pool, tag, fid, offset, self.max_io))
                })
                .await?;
            ensure!(mtype == RREADDIR, "expected Rreaddir, got {mtype}");
            let batch = proto::dec_rreaddir(body.as_slice())?;
            drop(body);
            if batch.is_empty() {
                break;
            }
            offset = batch.last().unwrap().offset;
            entries.extend(batch);
        }
        Ok(entries)
    }

    /// Clunk (release) a fid on the server.
    pub async fn clunk(&self, fid: u32) {
        let _ = self
            .call(TCLUNK, |pool, tag| Ok(proto::enc_tclunk_p(pool, tag, fid)))
            .await;
    }

    /// Walk, open, read all bytes, and clunk `path`.
    pub async fn read_all(&self, path: &[&str]) -> Result<Vec<u8>> {
        let (fid, max_io) = self.walk_open_iounit(path).await?;
        let res = self.read_fid_all_with_io(fid, max_io).await;
        self.clunk(fid).await;
        res
    }

    /// Read all bytes starting at offset 0 from an opened `fid`.
    pub async fn read_fid_all(&self, fid: u32) -> Result<Vec<u8>> {
        self.read_fid_all_with_io(fid, self.max_io).await
    }

    async fn read_fid_all_with_io(&self, fid: u32, max_io: u32) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut offset = 0u64;
        loop {
            let chunk = self.read_range(fid, offset, max_io).await?;
            if chunk.is_empty() {
                break;
            }
            offset += chunk.len() as u64;
            out.extend_from_slice(chunk.as_slice());
        }
        Ok(out)
    }

    /// Read up to `count` bytes from `fid` starting at `offset` into a pooled buffer.
    pub async fn read_range(&self, fid: u32, offset: u64, count: u32) -> Result<PooledBuf> {
        let res = self
            .call(TREAD, |pool, tag| {
                Ok(proto::enc_tread_p(pool, tag, fid, offset, count))
            })
            .await?;
        Self::decode_rread(res)
    }
}

pub async fn connect_tcp(addr: &str) -> Result<Arc<Client9p>> {
    connect_tcp_with_msize(addr, DEFAULT_MSIZE).await
}

pub async fn connect_tcp_with_msize(addr: &str, requested_msize: u32) -> Result<Arc<Client9p>> {
    let stream = TcpStream::connect(addr)
        .await
        .with_context(|| format!("connecting 9P TCP to {addr}"))?;
    let _ = stream.set_nodelay(true);
    Ok(Arc::new(
        Client9p::connect_stream_with_msize(stream, requested_msize).await?,
    ))
}

pub async fn connect_unix(path: &Path) -> Result<Arc<Client9p>> {
    connect_unix_with_msize(path, DEFAULT_MSIZE).await
}

pub async fn connect_unix_with_msize(path: &Path, requested_msize: u32) -> Result<Arc<Client9p>> {
    let stream = UnixStream::connect(path)
        .await
        .with_context(|| format!("connecting 9P Unix socket {path:?}"))?;
    Ok(Arc::new(
        Client9p::connect_stream_with_msize(stream, requested_msize).await?,
    ))
}
