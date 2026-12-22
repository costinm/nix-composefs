//! Bounded binary wire protocol (`CFSSYNC1`) for `composefs-sync`.

use std::collections::HashSet;
use std::io::{self, ErrorKind, Read, Write};

use anyhow::{ensure, Context, Result};

pub const MAGIC: &[u8; 8] = b"CFSSYNC1";
// Bit 0 is reserved (formerly FLAG_ZSTD).
pub const FLAG_READ_ONLY: u32 = 1 << 1;

pub use cfs_cas::store::{
    is_valid_sidecar_suffix, RefPayload, Sidecar, MAX_CONTROL_FRAME, MAX_SIDECARS, MAX_SIDECAR_SIZE,
};

pub const IO_CHUNK_SIZE: usize = 64 * 1024;
pub const MAX_CHUNK_LEN: usize = 1024 * 1024;
pub const MAX_BATCH_DIGESTS: usize = 16_384;
pub const MAX_MISSING_DIGESTS: usize = 524_288;
pub const MAX_LIST_REFS: usize = 16_384;

// Request opcodes (client -> server).
pub const REQ_GET_REF: u8 = 0x01;
pub const REQ_GET_OBJECTS: u8 = 0x02;
pub const REQ_STAGE_REF: u8 = 0x03;
pub const REQ_PUT_OBJECTS: u8 = 0x04;
pub const REQ_BYE: u8 = 0x05;
pub const REQ_LIST_REFS: u8 = 0x06;

// Response opcodes (server -> client).
pub const RESP_OK: u8 = 0x10;
pub const RESP_REF_DATA: u8 = 0x11;
pub const RESP_REF_LIST: u8 = 0x12;
pub const RESP_MISSING_OBJECTS: u8 = 0x13;

// Object stream framing (bidirectional).
pub const MSG_OBJ_START: u8 = 0x20;
pub const MSG_OBJ_CHUNK: u8 = 0x21;
pub const MSG_OBJ_END: u8 = 0x22;
pub const MSG_OBJ_MISSING: u8 = 0x23;
pub const MSG_STREAM_END: u8 = 0x24;

// Error response.
pub const RESP_ERROR: u8 = 0x7F;

// Error codes.
pub const ERR_NOT_FOUND: u8 = 1;
pub const ERR_DENIED: u8 = 2;
pub const ERR_INVALID: u8 = 3;
pub const ERR_VERIFY_FAILED: u8 = 4;
pub const ERR_INTERNAL: u8 = 5;

pub const ENC_RAW: u8 = 0;

/// Negotiated session capabilities from the `CFSSYNC1` handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Negotiated {
    pub read_only: bool,
}

/// Perform client-side `CFSSYNC1` handshake.
pub fn client_handshake(r: &mut impl Read, w: &mut impl Write) -> Result<Negotiated> {
    w.write_all(MAGIC)?;
    w.write_all(&0u32.to_le_bytes())?;
    w.flush()?;

    let mut greeting = [0u8; 12];
    r.read_exact(&mut greeting)
        .context("reading server CFSSYNC1 handshake")?;
    ensure!(&greeting[..8] == MAGIC, "unexpected server protocol header");
    let server_flags = u32::from_le_bytes(greeting[8..12].try_into().unwrap());
    Ok(Negotiated {
        read_only: (server_flags & FLAG_READ_ONLY) != 0,
    })
}

/// Perform server-side `CFSSYNC1` handshake.
pub fn server_handshake(
    r: &mut impl Read,
    w: &mut impl Write,
    read_only: bool,
) -> Result<Negotiated> {
    let mut greeting = [0u8; 12];
    r.read_exact(&mut greeting)
        .context("reading client CFSSYNC1 handshake")?;
    ensure!(&greeting[..8] == MAGIC, "unexpected client protocol header");
    let _client_flags = u32::from_le_bytes(greeting[8..12].try_into().unwrap());

    let neg_flags = if read_only { FLAG_READ_ONLY } else { 0 };
    w.write_all(MAGIC)?;
    w.write_all(&neg_flags.to_le_bytes())?;
    w.flush()?;

    Ok(Negotiated { read_only })
}

/// Write one length-prefixed protocol frame without flushing.
pub fn write_frame(w: &mut impl Write, kind: u8, payload: &[u8]) -> io::Result<()> {
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "frame payload exceeds u32::MAX"))?;
    let mut header = [0u8; 5];
    header[0] = kind;
    header[1..5].copy_from_slice(&len.to_le_bytes());
    w.write_all(&header)?;
    if !payload.is_empty() {
        w.write_all(payload)?;
    }
    Ok(())
}

/// Write an error frame (`RESP_ERROR`) and flush immediately.
pub fn write_error(w: &mut impl Write, code: u8, message: &str) -> io::Result<()> {
    let max_msg = 64 * 1024;
    let msg = if message.len() > max_msg {
        let mut end = max_msg;
        while !message.is_char_boundary(end) {
            end -= 1;
        }
        &message[..end]
    } else {
        message
    };
    let mut payload = Vec::with_capacity(1 + msg.len());
    payload.push(code);
    payload.extend_from_slice(msg.as_bytes());
    write_frame(w, RESP_ERROR, &payload)?;
    w.flush()
}

/// Read one frame header and payload.
///
/// Returns `Ok(None)` only on a clean EOF before the first header byte.
pub fn read_frame(r: &mut impl Read, max_len: usize) -> Result<Option<(u8, Vec<u8>)>> {
    let mut buf = Vec::new();
    match read_frame_into(r, max_len, &mut buf)? {
        Some(kind) => Ok(Some((kind, buf))),
        None => Ok(None),
    }
}

/// Read one frame into a caller-owned reusable buffer.
pub fn read_frame_into(r: &mut impl Read, max_len: usize, buf: &mut Vec<u8>) -> Result<Option<u8>> {
    let mut first = [0u8; 1];
    loop {
        match r.read(&mut first) {
            Ok(0) => return Ok(None),
            Ok(1) => break,
            Ok(_) => unreachable!(),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    let kind = first[0];
    let mut len_bytes = [0u8; 4];
    r.read_exact(&mut len_bytes)
        .context("reading frame length header")?;
    let len = u32::from_le_bytes(len_bytes) as usize;
    ensure!(
        len <= max_len,
        "frame 0x{kind:02x} length {len} exceeds maximum {max_len}"
    );
    buf.resize(len, 0);
    if len > 0 {
        r.read_exact(buf).context("reading frame payload")?;
    }
    Ok(Some(kind))
}

/// Decode a `RESP_ERROR` payload into `(code, message)`.
pub fn decode_error(payload: &[u8]) -> Result<(u8, String)> {
    ensure!(!payload.is_empty(), "empty RESP_ERROR payload");
    let code = payload[0];
    let msg = String::from_utf8_lossy(&payload[1..]).into_owned();
    Ok((code, msg))
}

pub fn encode_get_ref(ref_name: &str) -> Result<Vec<u8>> {
    let len = u16::try_from(ref_name.len()).context("ref name exceeds u16::MAX")?;
    let mut out = Vec::with_capacity(2 + ref_name.len());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(ref_name.as_bytes());
    Ok(out)
}

pub fn decode_get_ref(payload: &[u8]) -> Result<String> {
    let mut cur = Cursor::new(payload);
    let name = cur.read_str_u16("ref name")?;
    cur.ensure_end()?;
    Ok(name)
}

pub fn encode_digest_list(digests: &[[u8; 32]], max_digests: usize) -> Result<Vec<u8>> {
    ensure!(
        digests.len() <= max_digests,
        "digest count {} exceeds maximum {max_digests}",
        digests.len()
    );
    let count = u32::try_from(digests.len()).context("digest count overflow")?;
    let mut out = Vec::with_capacity(4 + digests.len() * 32);
    out.extend_from_slice(&count.to_le_bytes());
    for d in digests {
        out.extend_from_slice(d);
    }
    Ok(out)
}

pub fn decode_digest_list(payload: &[u8], max_digests: usize) -> Result<Vec<[u8; 32]>> {
    let mut cur = Cursor::new(payload);
    let count = cur.read_u32("digest count")? as usize;
    ensure!(
        count <= max_digests,
        "digest count {count} exceeds maximum {max_digests}"
    );
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(cur.read_digest()?);
    }
    cur.ensure_end()?;
    Ok(out)
}

pub fn encode_ref_data(data: &RefPayload) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(32 + 8 + data.erofs.len() + 1);
    append_ref_payload(&mut out, data)?;
    ensure!(
        out.len() <= MAX_CONTROL_FRAME,
        "RESP_REF_DATA exceeds MAX_CONTROL_FRAME ({} > {MAX_CONTROL_FRAME})",
        out.len()
    );
    Ok(out)
}

pub fn decode_ref_data(payload: &[u8]) -> Result<RefPayload> {
    let mut cur = Cursor::new(payload);
    let data = read_ref_payload(&mut cur)?;
    cur.ensure_end()?;
    Ok(data)
}

pub fn encode_stage_ref(ref_name: &str, data: &RefPayload) -> Result<Vec<u8>> {
    let name_len = u16::try_from(ref_name.len()).context("ref name exceeds u16::MAX")?;
    let mut out = Vec::with_capacity(2 + ref_name.len() + 32 + 8 + data.erofs.len() + 1);
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(ref_name.as_bytes());
    append_ref_payload(&mut out, data)?;
    ensure!(
        out.len() <= MAX_CONTROL_FRAME,
        "REQ_STAGE_REF exceeds MAX_CONTROL_FRAME ({} > {MAX_CONTROL_FRAME})",
        out.len()
    );
    Ok(out)
}

pub fn decode_stage_ref(payload: &[u8]) -> Result<(String, RefPayload)> {
    let mut cur = Cursor::new(payload);
    let ref_name = cur.read_str_u16("ref name")?;
    let data = read_ref_payload(&mut cur)?;
    cur.ensure_end()?;
    Ok((ref_name, data))
}

/// Metadata entry returned in `RESP_REF_LIST` for `cfs-sync ls`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteRefEntry {
    pub ref_name: String,
    pub leaf_ref: Option<String>,
    pub erofs_digest: [u8; 32],
    pub erofs_size: u64,
    pub sidecars: Vec<String>,
}

pub fn encode_list_refs_req(prefix: Option<&str>) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    if let Some(p) = prefix {
        let len = u16::try_from(p.len()).context("ref prefix exceeds u16::MAX")?;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(p.as_bytes());
    }
    Ok(out)
}

pub fn decode_list_refs_req(payload: &[u8]) -> Result<Option<String>> {
    if payload.is_empty() {
        return Ok(None);
    }
    let mut cur = Cursor::new(payload);
    let prefix = cur.read_str_u16("ref prefix")?;
    cur.ensure_end()?;
    ensure!(!prefix.is_empty(), "empty ref prefix in REQ_LIST_REFS");
    Ok(Some(prefix))
}

pub fn encode_ref_list(entries: &[RemoteRefEntry]) -> Result<Vec<u8>> {
    ensure!(
        entries.len() <= MAX_LIST_REFS,
        "ref count {} exceeds MAX_LIST_REFS ({MAX_LIST_REFS})",
        entries.len()
    );
    let mut out = Vec::with_capacity(4 + entries.len() * 64);
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for entry in entries {
        let name_len = u16::try_from(entry.ref_name.len()).context("ref_name exceeds u16::MAX")?;
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(entry.ref_name.as_bytes());

        let leaf = entry.leaf_ref.as_deref().unwrap_or("");
        let leaf_len = u16::try_from(leaf.len()).context("leaf_ref exceeds u16::MAX")?;
        out.extend_from_slice(&leaf_len.to_le_bytes());
        out.extend_from_slice(leaf.as_bytes());

        out.extend_from_slice(&entry.erofs_digest);
        out.extend_from_slice(&entry.erofs_size.to_le_bytes());

        ensure!(
            entry.sidecars.len() <= MAX_SIDECARS,
            "too many sidecars on {:?}: {}",
            entry.ref_name,
            entry.sidecars.len()
        );
        out.push(entry.sidecars.len() as u8);
        for sc in &entry.sidecars {
            ensure!(
                is_valid_sidecar_suffix(sc),
                "invalid sidecar suffix {:?}",
                sc
            );
            let sfx_len = u8::try_from(sc.len()).context("sidecar suffix exceeds u8::MAX")?;
            out.push(sfx_len);
            out.extend_from_slice(sc.as_bytes());
        }
    }
    ensure!(
        out.len() <= MAX_CONTROL_FRAME,
        "RESP_REF_LIST exceeds MAX_CONTROL_FRAME ({} > {MAX_CONTROL_FRAME})",
        out.len()
    );
    Ok(out)
}

pub fn decode_ref_list(payload: &[u8]) -> Result<Vec<RemoteRefEntry>> {
    let mut cur = Cursor::new(payload);
    let count = cur.read_u32("ref list count")? as usize;
    ensure!(
        count <= MAX_LIST_REFS,
        "ref count {count} exceeds MAX_LIST_REFS ({MAX_LIST_REFS})"
    );
    let mut out = Vec::with_capacity(count.min(4096));
    for _ in 0..count {
        let ref_name = cur.read_str_u16("ref name")?;
        let leaf_raw = cur.read_str_u16("leaf ref")?;
        let leaf_ref = (!leaf_raw.is_empty()).then_some(leaf_raw);
        let erofs_digest = cur.read_digest()?;
        let erofs_size = cur.read_u64("erofs size")?;
        let sc_count = cur.read_u8("sidecar count")? as usize;
        ensure!(
            sc_count <= MAX_SIDECARS,
            "sidecar count {sc_count} exceeds MAX_SIDECARS"
        );
        let mut sidecars = Vec::with_capacity(sc_count);
        for _ in 0..sc_count {
            let sfx_len = cur.read_u8("sidecar suffix length")? as usize;
            let suffix = cur.read_utf8(sfx_len, "sidecar suffix")?;
            ensure!(
                is_valid_sidecar_suffix(&suffix),
                "unsupported sidecar suffix {suffix:?}"
            );
            sidecars.push(suffix);
        }
        out.push(RemoteRefEntry {
            ref_name,
            leaf_ref,
            erofs_digest,
            erofs_size,
            sidecars,
        });
    }
    cur.ensure_end()?;
    Ok(out)
}

fn append_ref_payload(out: &mut Vec<u8>, data: &RefPayload) -> Result<()> {
    ensure!(
        data.sidecars.len() <= MAX_SIDECARS,
        "too many sidecars: {}",
        data.sidecars.len()
    );
    out.extend_from_slice(&data.erofs_digest);
    out.extend_from_slice(&(data.erofs.len() as u64).to_le_bytes());
    out.extend_from_slice(&data.erofs);
    out.push(data.sidecars.len() as u8);
    let mut seen = HashSet::with_capacity(data.sidecars.len());
    for sc in &data.sidecars {
        ensure!(
            is_valid_sidecar_suffix(&sc.suffix),
            "unsupported sidecar suffix {:?}",
            sc.suffix
        );
        ensure!(
            seen.insert(sc.suffix.as_str()),
            "duplicate sidecar suffix {:?}",
            sc.suffix
        );
        ensure!(
            sc.data.len() <= MAX_SIDECAR_SIZE,
            "sidecar {:?} exceeds MAX_SIDECAR_SIZE",
            sc.suffix
        );
        let sfx_len = u8::try_from(sc.suffix.len()).context("sidecar suffix too long")?;
        let data_len = u32::try_from(sc.data.len()).context("sidecar data too long")?;
        out.push(sfx_len);
        out.extend_from_slice(sc.suffix.as_bytes());
        out.extend_from_slice(&data_len.to_le_bytes());
        out.extend_from_slice(&sc.data);
    }
    Ok(())
}

fn read_ref_payload(cur: &mut Cursor<'_>) -> Result<RefPayload> {
    let erofs_digest = cur.read_digest()?;
    let erofs_len_u64 = cur.read_u64("erofs length")?;
    let erofs_len = usize::try_from(erofs_len_u64).context("erofs length overflow")?;
    ensure!(
        erofs_len <= MAX_CONTROL_FRAME,
        "erofs length {erofs_len} exceeds MAX_CONTROL_FRAME"
    );
    let erofs = cur.read_bytes(erofs_len, "erofs image")?.to_vec();
    let num_sidecars = cur.read_u8("sidecar count")? as usize;
    ensure!(
        num_sidecars <= MAX_SIDECARS,
        "sidecar count {num_sidecars} exceeds MAX_SIDECARS ({MAX_SIDECARS})"
    );
    let mut sidecars = Vec::with_capacity(num_sidecars);
    let mut seen = HashSet::with_capacity(num_sidecars);
    for _ in 0..num_sidecars {
        let sfx_len = cur.read_u8("sidecar suffix length")? as usize;
        let suffix = cur.read_utf8(sfx_len, "sidecar suffix")?;
        ensure!(
            is_valid_sidecar_suffix(&suffix),
            "unsupported sidecar suffix {suffix:?}"
        );
        ensure!(
            seen.insert(suffix.clone()),
            "duplicate sidecar suffix {suffix:?}"
        );
        let data_len = cur.read_u32("sidecar data length")? as usize;
        ensure!(
            data_len <= MAX_SIDECAR_SIZE,
            "sidecar {suffix:?} size {data_len} exceeds MAX_SIDECAR_SIZE ({MAX_SIDECAR_SIZE})"
        );
        let data = cur.read_bytes(data_len, "sidecar data")?.to_vec();
        sidecars.push(Sidecar { suffix, data });
    }
    Ok(RefPayload {
        erofs_digest,
        erofs,
        sidecars,
    })
}

pub fn encode_ok(objects_transferred: u64, bytes_transferred: u64) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&objects_transferred.to_le_bytes());
    out[8..16].copy_from_slice(&bytes_transferred.to_le_bytes());
    out
}

pub fn decode_ok(payload: &[u8]) -> Result<(u64, u64)> {
    ensure!(payload.len() == 16, "invalid RESP_OK payload length");
    let objs = u64::from_le_bytes(payload[..8].try_into().unwrap());
    let bytes = u64::from_le_bytes(payload[8..16].try_into().unwrap());
    Ok((objs, bytes))
}

pub fn encode_obj_start(digest: &[u8; 32], size: u64, encoding: u8) -> [u8; 41] {
    let mut out = [0u8; 41];
    out[..32].copy_from_slice(digest);
    out[32..40].copy_from_slice(&size.to_le_bytes());
    out[40] = encoding;
    out
}

pub fn decode_obj_start(payload: &[u8]) -> Result<([u8; 32], u64, u8)> {
    ensure!(payload.len() == 41, "invalid MSG_OBJ_START payload length");
    let digest: [u8; 32] = payload[..32].try_into().unwrap();
    let size = u64::from_le_bytes(payload[32..40].try_into().unwrap());
    let encoding = payload[40];
    ensure!(encoding == ENC_RAW, "unsupported object encoding {encoding}");
    Ok((digest, size, encoding))
}

pub fn decode_obj_missing(payload: &[u8]) -> Result<[u8; 32]> {
    ensure!(
        payload.len() == 32,
        "invalid MSG_OBJ_MISSING payload length"
    );
    Ok(payload.try_into().unwrap())
}

struct ChunkFrameWriter<'a, W: Write> {
    inner: &'a mut W,
    buf: Vec<u8>,
    wire_bytes: u64,
}

impl<'a, W: Write> ChunkFrameWriter<'a, W> {
    fn new(inner: &'a mut W) -> Self {
        Self {
            inner,
            buf: Vec::with_capacity(IO_CHUNK_SIZE),
            wire_bytes: 0,
        }
    }

    fn emit_chunk(&mut self, bytes: &[u8]) -> io::Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        write_frame(self.inner, MSG_OBJ_CHUNK, bytes)?;
        self.wire_bytes += bytes.len() as u64;
        Ok(())
    }

    fn flush_buf(&mut self) -> io::Result<()> {
        if !self.buf.is_empty() {
            let chunk = std::mem::take(&mut self.buf);
            let res = self.emit_chunk(&chunk);
            self.buf = chunk;
            self.buf.clear();
            res?;
        }
        Ok(())
    }

    fn finish_chunks(mut self) -> io::Result<u64> {
        self.flush_buf()?;
        Ok(self.wire_bytes)
    }
}

impl<W: Write> Write for ChunkFrameWriter<'_, W> {
    fn write(&mut self, mut bytes: &[u8]) -> io::Result<usize> {
        let total = bytes.len();
        while !bytes.is_empty() {
            if self.buf.is_empty() && bytes.len() >= IO_CHUNK_SIZE {
                let take = IO_CHUNK_SIZE;
                self.emit_chunk(&bytes[..take])?;
                bytes = &bytes[take..];
                continue;
            }
            let space = IO_CHUNK_SIZE - self.buf.len();
            let take = bytes.len().min(space);
            self.buf.extend_from_slice(&bytes[..take]);
            bytes = &bytes[take..];
            if self.buf.len() == IO_CHUNK_SIZE {
                self.flush_buf()?;
            }
        }
        Ok(total)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_buf()?;
        self.inner.flush()
    }
}

/// Stream one object's `MSG_OBJ_START` + `MSG_OBJ_CHUNK*` + `MSG_OBJ_END` sequence.
///
/// Returns the number of payload bytes sent on the wire.
pub fn send_object_stream(
    w: &mut impl Write,
    digest: &[u8; 32],
    source: &mut impl Read,
    size: u64,
) -> Result<u64> {
    write_frame(w, MSG_OBJ_START, &encode_obj_start(digest, size, ENC_RAW))?;
    let mut cw = ChunkFrameWriter::new(w);
    let copied = io::copy(&mut source.take(size), &mut cw)?;
    ensure!(
        copied == size,
        "object truncated while sending: expected {size} bytes, got {copied}"
    );
    let wire_bytes = cw.finish_chunks()?;
    write_frame(w, MSG_OBJ_END, &[])?;
    Ok(wire_bytes)
}

struct ChunkFrameReader<'a, R: Read> {
    inner: &'a mut R,
    buf: Vec<u8>,
    pos: usize,
    finished: bool,
}

impl<'a, R: Read> ChunkFrameReader<'a, R> {
    fn new(inner: &'a mut R) -> Self {
        Self {
            inner,
            buf: Vec::new(),
            pos: 0,
            finished: false,
        }
    }

    fn is_finished(&self) -> bool {
        self.finished
    }
}

impl<R: Read> Read for ChunkFrameReader<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        while self.pos == self.buf.len() {
            if self.finished {
                return Ok(0);
            }
            match read_frame_into(self.inner, MAX_CHUNK_LEN, &mut self.buf)
                .map_err(io::Error::other)?
            {
                None => {
                    return Err(io::Error::new(
                        ErrorKind::UnexpectedEof,
                        "unexpected EOF waiting for MSG_OBJ_END",
                    ));
                }
                Some(MSG_OBJ_END) => {
                    if !self.buf.is_empty() {
                        return Err(io::Error::new(
                            ErrorKind::InvalidData,
                            "non-empty MSG_OBJ_END frame",
                        ));
                    }
                    self.finished = true;
                    return Ok(0);
                }
                Some(MSG_OBJ_CHUNK) => {
                    if self.buf.is_empty() {
                        return Err(io::Error::new(
                            ErrorKind::InvalidData,
                            "empty MSG_OBJ_CHUNK frame",
                        ));
                    }
                    self.pos = 0;
                }
                Some(RESP_ERROR) => {
                    let msg = decode_error(&self.buf)
                        .map(|(_, m)| m)
                        .unwrap_or_else(|_| "malformed RESP_ERROR".to_owned());
                    return Err(io::Error::other(format!("remote error: {msg}")));
                }
                Some(other) => {
                    return Err(io::Error::new(
                        ErrorKind::InvalidData,
                        format!("unexpected frame 0x{other:02x} inside object stream"),
                    ));
                }
            }
        }
        let n = out.len().min(self.buf.len() - self.pos);
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// Receive one object's chunk stream (`MSG_OBJ_CHUNK*` + `MSG_OBJ_END`),
/// streaming decoded bytes into `sink` while strictly enforcing `expected_size`.
pub fn recv_object_payload(
    r: &mut impl Read,
    encoding: u8,
    expected_size: u64,
    sink: &mut impl Write,
) -> Result<()> {
    ensure!(encoding == ENC_RAW, "unsupported object encoding {encoding}");
    let mut cr = ChunkFrameReader::new(r);
    copy_exact_bounded(&mut cr, expected_size, sink)?;
    ensure!(cr.is_finished(), "object stream did not reach MSG_OBJ_END");
    Ok(())
}

fn copy_exact_bounded(
    reader: &mut impl Read,
    expected_size: u64,
    sink: &mut impl Write,
) -> Result<()> {
    let mut buf = [0u8; IO_CHUNK_SIZE];
    let mut total = 0u64;
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        total = total
            .checked_add(n as u64)
            .filter(|&sum| sum <= expected_size)
            .ok_or_else(|| {
                anyhow::anyhow!("object payload exceeds declared size {expected_size}")
            })?;
        sink.write_all(&buf[..n])?;
    }
    ensure!(
        total == expected_size,
        "object payload size mismatch: expected {expected_size}, got {total}"
    );
    Ok(())
}

struct Cursor<'a> {
    bytes: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    fn read_bytes(&mut self, len: usize, what: &str) -> Result<&'a [u8]> {
        ensure!(
            self.bytes.len() >= len,
            "truncated {what}: need {len} bytes, have {}",
            self.bytes.len()
        );
        let (head, rest) = self.bytes.split_at(len);
        self.bytes = rest;
        Ok(head)
    }

    fn read_u8(&mut self, what: &str) -> Result<u8> {
        Ok(self.read_bytes(1, what)?[0])
    }

    fn read_u16(&mut self, what: &str) -> Result<u16> {
        Ok(u16::from_le_bytes(
            self.read_bytes(2, what)?.try_into().unwrap(),
        ))
    }

    fn read_u32(&mut self, what: &str) -> Result<u32> {
        Ok(u32::from_le_bytes(
            self.read_bytes(4, what)?.try_into().unwrap(),
        ))
    }

    fn read_u64(&mut self, what: &str) -> Result<u64> {
        Ok(u64::from_le_bytes(
            self.read_bytes(8, what)?.try_into().unwrap(),
        ))
    }

    fn read_digest(&mut self) -> Result<[u8; 32]> {
        Ok(self.read_bytes(32, "digest")?.try_into().unwrap())
    }

    fn read_utf8(&mut self, len: usize, what: &str) -> Result<String> {
        let raw = self.read_bytes(len, what)?;
        std::str::from_utf8(raw)
            .map(str::to_owned)
            .with_context(|| format!("invalid UTF-8 in {what}"))
    }

    fn read_str_u16(&mut self, what: &str) -> Result<String> {
        let len = self.read_u16(what)? as usize;
        self.read_utf8(len, what)
    }

    fn ensure_end(&self) -> Result<()> {
        ensure!(
            self.bytes.is_empty(),
            "unexpected trailing {} bytes in frame",
            self.bytes.len()
        );
        Ok(())
    }
}
