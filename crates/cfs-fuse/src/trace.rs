//! Access counters and opt-in non-blocking NDJSON access-order tracing.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use anyhow::{Context, Result};
use soft_verity::VerifyStats;
use tokio::sync::mpsc;

const TRACE_CHANNEL_CAP: usize = 4096;

/// Always-on lightweight atomic counters emitted on unmount when requested.
#[derive(Debug, Default)]
pub struct FuseStats {
    pub lookups: AtomicU64,
    pub getattrs: AtomicU64,
    pub readdirs: AtomicU64,
    pub opens: AtomicU64,
    pub reads: AtomicU64,
    pub read_bytes: AtomicU64,
    pub unique_files_opened: AtomicU64,
    pub dropped_trace_events: AtomicU64,
    pub erofs_verify: VerifyStats,
    pub data_verify: VerifyStats,
}

impl FuseStats {
    /// Create zeroed counters.
    pub fn new() -> Self {
        Self::default()
    }

    /// Render a compact JSON summary (manual formatting, zero `serde` dependency).
    pub fn to_json_string(&self) -> String {
        format!(
            concat!(
                "{{\n",
                "  \"lookups\": {},\n",
                "  \"getattrs\": {},\n",
                "  \"readdirs\": {},\n",
                "  \"opens\": {},\n",
                "  \"unique_files_opened\": {},\n",
                "  \"reads\": {},\n",
                "  \"read_bytes\": {},\n",
                "  \"dropped_trace_events\": {},\n",
                "  \"erofs_data_blocks_verified\": {},\n",
                "  \"erofs_merkle_blocks_verified\": {},\n",
                "  \"erofs_merkle_cache_hits\": {},\n",
                "  \"erofs_merkle_cache_misses\": {},\n",
                "  \"erofs_verify_errors\": {},\n",
                "  \"data_blocks_verified\": {},\n",
                "  \"data_merkle_blocks_verified\": {},\n",
                "  \"data_merkle_cache_hits\": {},\n",
                "  \"data_merkle_cache_misses\": {},\n",
                "  \"data_verify_errors\": {}\n",
                "}}\n"
            ),
            self.lookups.load(Ordering::Relaxed),
            self.getattrs.load(Ordering::Relaxed),
            self.readdirs.load(Ordering::Relaxed),
            self.opens.load(Ordering::Relaxed),
            self.unique_files_opened.load(Ordering::Relaxed),
            self.reads.load(Ordering::Relaxed),
            self.read_bytes.load(Ordering::Relaxed),
            self.dropped_trace_events.load(Ordering::Relaxed),
            self.erofs_verify.data_blocks_verified.load(Ordering::Relaxed),
            self.erofs_verify.merkle_blocks_verified.load(Ordering::Relaxed),
            self.erofs_verify.merkle_cache_hits.load(Ordering::Relaxed),
            self.erofs_verify.merkle_cache_misses.load(Ordering::Relaxed),
            self.erofs_verify.verify_errors.load(Ordering::Relaxed),
            self.data_verify.data_blocks_verified.load(Ordering::Relaxed),
            self.data_verify.merkle_blocks_verified.load(Ordering::Relaxed),
            self.data_verify.merkle_cache_hits.load(Ordering::Relaxed),
            self.data_verify.merkle_cache_misses.load(Ordering::Relaxed),
            self.data_verify.verify_errors.load(Ordering::Relaxed),
        )
    }

    /// Render a single-line human-readable summary.
    pub fn to_summary_line(&self) -> String {
        format!(
            "lookups={} opens={} unique_files={} reads={} read_bytes={} erofs_blk_verified={} data_blk_verified={} merkle_hits={} merkle_misses={} verify_errors={}",
            self.lookups.load(Ordering::Relaxed),
            self.opens.load(Ordering::Relaxed),
            self.unique_files_opened.load(Ordering::Relaxed),
            self.reads.load(Ordering::Relaxed),
            self.read_bytes.load(Ordering::Relaxed),
            self.erofs_verify.data_blocks_verified.load(Ordering::Relaxed),
            self.data_verify.data_blocks_verified.load(Ordering::Relaxed),
            self.erofs_verify.merkle_cache_hits.load(Ordering::Relaxed)
                + self.data_verify.merkle_cache_hits.load(Ordering::Relaxed),
            self.erofs_verify.merkle_cache_misses.load(Ordering::Relaxed)
                + self.data_verify.merkle_cache_misses.load(Ordering::Relaxed),
            self.erofs_verify.verify_errors.load(Ordering::Relaxed)
                + self.data_verify.verify_errors.load(Ordering::Relaxed),
        )
    }
}

/// Configuration for optional access-order tracing.
#[derive(Debug, Clone, Default)]
pub struct TraceConfig {
    pub trace_path: Option<PathBuf>,
    pub trace_blocks: bool,
    pub trace_erofs: bool,
    pub prefetch_path: Option<PathBuf>,
}

impl TraceConfig {
    /// Returns `true` when any trace or prefetch output is requested.
    pub fn is_enabled(&self) -> bool {
        self.trace_path.is_some() || self.prefetch_path.is_some()
    }
}

#[derive(Debug)]
enum TraceEvent {
    Open {
        seq: u64,
        t_us: u64,
        ino: u64,
        path: String,
        digest: Option<[u8; 32]>,
        size: u64,
        kind: &'static str,
        first_open: bool,
    },
    Read {
        seq: u64,
        t_us: u64,
        ino: u64,
        path: String,
        digest: Option<[u8; 32]>,
        offset: u64,
        len: usize,
        first_blk: u64,
        num_blks: u64,
        verify_us: u64,
        ok: bool,
    },
    ErofsBlock {
        seq: u64,
        t_us: u64,
        block_index: u64,
    },
    Close,
}

/// Non-blocking recorder that reconstructs canonical paths only when tracing is enabled.
pub struct AccessTracer {
    start: Instant,
    seq: AtomicU64,
    trace_blocks: bool,
    trace_erofs: bool,
    stats: Arc<FuseStats>,
    paths: Mutex<HashMap<u64, (u64, Box<[u8]>)>>,
    seen_opens: Mutex<HashSet<u64>>,
    prefetch_order: Mutex<Vec<(Option<[u8; 32]>, String)>>,
    prefetch_path: Option<PathBuf>,
    tx: mpsc::Sender<TraceEvent>,
    writer_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl fmt::Debug for AccessTracer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessTracer")
            .field("trace_blocks", &self.trace_blocks)
            .field("trace_erofs", &self.trace_erofs)
            .field("prefetch_path", &self.prefetch_path)
            .finish_non_exhaustive()
    }
}

impl AccessTracer {
    /// Start an [`AccessTracer`] if `cfg.is_enabled()`, returning `None` otherwise.
    pub fn start(cfg: &TraceConfig, stats: Arc<FuseStats>) -> Result<Option<Arc<Self>>> {
        if !cfg.is_enabled() {
            return Ok(None);
        }
        let mut trace_writer = match &cfg.trace_path {
            Some(path) => {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent).with_context(|| {
                            format!("creating trace parent directory {parent:?}")
                        })?;
                    }
                }
                let f = File::create(path)
                    .with_context(|| format!("creating trace file {path:?}"))?;
                Some(BufWriter::new(f))
            }
            None => None,
        };

        let (tx, mut rx) = mpsc::channel::<TraceEvent>(TRACE_CHANNEL_CAP);
        let handle = tokio::spawn(async move {
            while let Some(ev) = rx.recv().await {
                match ev {
                    TraceEvent::Close => break,
                    other => {
                        if let Some(w) = trace_writer.as_mut() {
                            let _ = write_trace_event(w, &other);
                        }
                    }
                }
            }
            if let Some(mut w) = trace_writer {
                let _ = w.flush();
            }
        });

        Ok(Some(Arc::new(Self {
            start: Instant::now(),
            seq: AtomicU64::new(1),
            trace_blocks: cfg.trace_blocks,
            trace_erofs: cfg.trace_erofs,
            stats,
            paths: Mutex::new(HashMap::new()),
            seen_opens: Mutex::new(HashSet::new()),
            prefetch_order: Mutex::new(Vec::new()),
            prefetch_path: cfg.prefetch_path.clone(),
            tx,
            writer_task: Mutex::new(Some(handle)),
        })))
    }

    #[inline]
    fn elapsed_us(&self) -> u64 {
        self.start.elapsed().as_micros().min(u64::MAX as u128) as u64
    }

    #[inline]
    fn next_seq(&self) -> u64 {
        self.seq.fetch_add(1, Ordering::Relaxed)
    }

    /// Record a `(parent_ino, name) -> child_ino` edge observed during `LOOKUP`.
    pub fn record_lookup(&self, parent_ino: u64, name: &[u8], child_ino: u64) {
        if child_ino == 1 {
            return;
        }
        let mut map = self.paths.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(child_ino)
            .or_insert_with(|| (parent_ino, name.to_vec().into_boxed_slice()));
    }

    /// Reconstruct the best-known absolute path for `ino`.
    pub fn resolve_path(&self, ino: u64) -> String {
        if ino == 1 {
            return "/".to_owned();
        }
        let map = self.paths.lock().unwrap_or_else(|e| e.into_inner());
        let mut parts: Vec<Vec<u8>> = Vec::new();
        let mut cur = ino;
        for _ in 0..256 {
            if cur == 1 {
                break;
            }
            let Some((parent, name)) = map.get(&cur) else {
                break;
            };
            parts.push(name.to_vec());
            cur = *parent;
        }
        if parts.is_empty() {
            return format!("<ino:{ino}>");
        }
        let mut out = String::new();
        for seg in parts.into_iter().rev() {
            out.push('/');
            out.push_str(&String::from_utf8_lossy(&seg));
        }
        out
    }

    /// Record a file `OPEN` event (and append to ordered prefetch list on first open).
    pub fn record_open(&self, ino: u64, digest: Option<[u8; 32]>, size: u64, kind: &'static str) {
        let first_open = {
            let mut seen = self.seen_opens.lock().unwrap_or_else(|e| e.into_inner());
            seen.insert(ino)
        };
        let path = self.resolve_path(ino);
        if first_open && self.prefetch_path.is_some() {
            self.prefetch_order
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push((digest, path.clone()));
        }
        let ev = TraceEvent::Open {
            seq: self.next_seq(),
            t_us: self.elapsed_us(),
            ino,
            path,
            digest,
            size,
            kind,
            first_open,
        };
        if self.tx.try_send(ev).is_err() {
            self.stats
                .dropped_trace_events
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Record a block-level `READ` event when `--trace-blocks` is active.
    #[allow(clippy::too_many_arguments)]
    pub fn record_read(
        &self,
        ino: u64,
        digest: Option<[u8; 32]>,
        offset: u64,
        len: usize,
        verify_us: u64,
        ok: bool,
    ) {
        if !self.trace_blocks {
            return;
        }
        let first_blk = offset / 4096;
        let num_blks = if len == 0 {
            0
        } else {
            (offset + len as u64).div_ceil(4096) - first_blk
        };
        let ev = TraceEvent::Read {
            seq: self.next_seq(),
            t_us: self.elapsed_us(),
            ino,
            path: self.resolve_path(ino),
            digest,
            offset,
            len,
            first_blk,
            num_blks,
            verify_us,
            ok,
        };
        if self.tx.try_send(ev).is_err() {
            self.stats
                .dropped_trace_events
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Record an EROFS metadata block access when `--trace-erofs` is active.
    pub fn record_erofs_block(&self, block_index: u64) {
        if !self.trace_erofs {
            return;
        }
        let ev = TraceEvent::ErofsBlock {
            seq: self.next_seq(),
            t_us: self.elapsed_us(),
            block_index,
        };
        if self.tx.try_send(ev).is_err() {
            self.stats
                .dropped_trace_events
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Flush the background NDJSON writer and persist `--prefetch-out` if configured.
    pub async fn flush_and_close(&self) -> Result<()> {
        let _ = self.tx.send(TraceEvent::Close).await;
        let handle = self
            .writer_task
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(h) = handle {
            let _ = h.await;
        }
        if let Some(path) = &self.prefetch_path {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent).with_context(|| {
                        format!("creating prefetch parent directory {parent:?}")
                    })?;
                }
            }
            let mut out = String::new();
            let list = self
                .prefetch_order
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for (digest, p) in list.iter() {
                match digest {
                    Some(d) => {
                        out.push_str(&hex::encode(d));
                        out.push(' ');
                        out.push_str(p);
                        out.push('\n');
                    }
                    None => {
                        out.push_str("- ");
                        out.push_str(p);
                        out.push('\n');
                    }
                }
            }
            std::fs::write(path, out.as_bytes())
                .with_context(|| format!("writing prefetch order file {path:?}"))?;
        }
        Ok(())
    }
}

fn write_json_escaped(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_trace_event(w: &mut BufWriter<File>, ev: &TraceEvent) -> std::io::Result<()> {
    let mut line = String::with_capacity(160);
    match ev {
        TraceEvent::Open {
            seq,
            t_us,
            ino,
            path,
            digest,
            size,
            kind,
            first_open,
        } => {
            line.push_str(&format!(
                "{{\"seq\":{seq},\"t_us\":{t_us},\"op\":\"open\",\"ino\":{ino},\"path\":"
            ));
            write_json_escaped(&mut line, path);
            line.push_str(",\"digest\":");
            match digest {
                Some(d) => {
                    line.push('"');
                    line.push_str(&hex::encode(d));
                    line.push('"');
                }
                None => line.push_str("null"),
            }
            line.push_str(&format!(
                ",\"size\":{size},\"kind\":\"{kind}\",\"first_open\":{first_open}}}\n"
            ));
        }
        TraceEvent::Read {
            seq,
            t_us,
            ino,
            path,
            digest,
            offset,
            len,
            first_blk,
            num_blks,
            verify_us,
            ok,
        } => {
            line.push_str(&format!(
                "{{\"seq\":{seq},\"t_us\":{t_us},\"op\":\"read\",\"ino\":{ino},\"path\":"
            ));
            write_json_escaped(&mut line, path);
            line.push_str(",\"digest\":");
            match digest {
                Some(d) => {
                    line.push('"');
                    line.push_str(&hex::encode(d));
                    line.push('"');
                }
                None => line.push_str("null"),
            }
            line.push_str(&format!(
                ",\"offset\":{offset},\"len\":{len},\"first_blk\":{first_blk},\"num_blks\":{num_blks},\"verify_us\":{verify_us},\"ok\":{ok}}}\n"
            ));
        }
        TraceEvent::ErofsBlock {
            seq,
            t_us,
            block_index,
        } => {
            line.push_str(&format!(
                "{{\"seq\":{seq},\"t_us\":{t_us},\"op\":\"erofs_blk\",\"blk\":{block_index}}}\n"
            ));
        }
        TraceEvent::Close => return Ok(()),
    }
    w.write_all(line.as_bytes())
}
