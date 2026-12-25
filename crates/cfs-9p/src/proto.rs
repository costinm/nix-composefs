//! Minimal pure-Rust `9P2000.L` wire codec (7-byte header: `size[4] type[1] tag[2]`).

#![forbid(unsafe_code)]

use anyhow::{Context, Result, bail, ensure};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::pool::{BufPool, PooledBuf};

pub const HEADER_SIZE: usize = 7;
pub const IOHDRSZ: u32 = 24;
pub const DEFAULT_MSIZE: u32 = 256 * 1024 + IOHDRSZ;
pub const MAX_MSIZE: u32 = 16 * 1024 * 1024;
pub const P9_VERSION: &str = "9P2000.L";

pub const NOTAG: u16 = 0xffff;
pub const NOFID: u32 = 0xffff_ffff;
pub const NONUNAME: u32 = 0xffff_ffff;

pub const QTDIR: u8 = 0x80;
pub const QTFILE: u8 = 0x00;

pub const DT_DIR: u8 = 4;
pub const DT_REG: u8 = 8;

pub const DIR_MODE_DEFAULT: u32 = 0o040555;
pub const FILE_MODE_DEFAULT: u32 = 0o100444;

pub const GETATTR_BASIC: u64 = 0x0000_07ff;

// Linux errno values used in Rlerror.
pub const ENOENT: u32 = 2;
pub const EIO: u32 = 5;
pub const EBADF: u32 = 9;
pub const EACCES: u32 = 13;
pub const ENOTDIR: u32 = 20;
pub const EISDIR: u32 = 21;
pub const EINVAL: u32 = 22;
pub const EOPNOTSUPP: u32 = 95;

// 9P2000.L message types (exact wire opcodes).
pub const RLERROR: u8 = 7;
pub const TLOPEN: u8 = 12;
pub const RLOPEN: u8 = 13;
pub const TGETATTR: u8 = 24;
pub const RGETATTR: u8 = 25;
pub const TREADDIR: u8 = 40;
pub const RREADDIR: u8 = 41;
pub const TVERSION: u8 = 100;
pub const RVERSION: u8 = 101;
pub const TATTACH: u8 = 104;
pub const RATTACH: u8 = 105;
pub const TWALK: u8 = 110;
pub const RWALK: u8 = 111;
pub const TREAD: u8 = 116;
pub const RREAD: u8 = 117;
pub const TCLUNK: u8 = 120;
pub const RCLUNK: u8 = 121;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Qid {
    pub typ: u8,
    pub version: u32,
    pub path: u64,
}

impl Qid {
    pub const fn dir(path: u64) -> Self {
        Self {
            typ: QTDIR,
            version: 0,
            path,
        }
    }

    pub const fn file(path: u64) -> Self {
        Self {
            typ: QTFILE,
            version: 0,
            path,
        }
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        out.push(self.typ);
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&self.path.to_le_bytes());
    }

    pub fn encode_pooled(&self, out: &mut PooledBuf) {
        out.push_byte(self.typ);
        out.append_slice(&self.version.to_le_bytes());
        out.append_slice(&self.path.to_le_bytes());
    }

    pub fn decode(dec: &mut Dec<'_>) -> Result<Self> {
        let typ = dec.u8()?;
        let version = dec.u32()?;
        let path = dec.u64()?;
        Ok(Self { typ, version, path })
    }
}

#[derive(Debug, Clone)]
pub struct DirEntry {
    pub qid: Qid,
    pub offset: u64,
    pub typ: u8,
    pub name: String,
}

pub struct PoolEnc {
    buf: PooledBuf,
}

impl PoolEnc {
    pub fn new(pool: &BufPool, msg_type: u8, tag: u16, cap: usize) -> Self {
        let mut buf = pool.acquire_cap(HEADER_SIZE + cap);
        buf.append_slice(&[0u8; 4]);
        buf.push_byte(msg_type);
        buf.append_slice(&tag.to_le_bytes());
        Self { buf }
    }

    #[inline]
    pub fn u8(&mut self, v: u8) {
        self.buf.push_byte(v);
    }

    #[inline]
    pub fn u16(&mut self, v: u16) {
        self.buf.append_slice(&v.to_le_bytes());
    }

    #[inline]
    pub fn u32(&mut self, v: u32) {
        self.buf.append_slice(&v.to_le_bytes());
    }

    #[inline]
    pub fn u64(&mut self, v: u64) {
        self.buf.append_slice(&v.to_le_bytes());
    }

    #[inline]
    pub fn qid(&mut self, q: &Qid) {
        q.encode_pooled(&mut self.buf);
    }

    pub fn str(&mut self, s: &str) -> Result<()> {
        let len = u16::try_from(s.len()).context("9P string exceeds u16::MAX")?;
        self.u16(len);
        self.buf.append_slice(s.as_bytes());
        Ok(())
    }

    #[inline]
    pub fn bytes(&mut self, data: &[u8]) {
        self.buf.append_slice(data);
    }

    #[inline]
    pub fn finish(mut self) -> PooledBuf {
        let size = self.buf.len() as u32;
        self.buf.as_mut_slice()[0..4].copy_from_slice(&size.to_le_bytes());
        self.buf
    }
}

pub struct Dec<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Dec<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        ensure!(
            self.pos + n <= self.buf.len(),
            "truncated 9P payload (need {n}, have {})",
            self.buf.len().saturating_sub(self.pos)
        );
        let slice = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    #[inline]
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    #[inline]
    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    #[inline]
    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    #[inline]
    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    pub fn str_ref(&mut self) -> Result<&'a str> {
        let len = self.u16()? as usize;
        let bytes = self.take(len)?;
        std::str::from_utf8(bytes).context("9P string is not valid UTF-8")
    }

    pub fn str(&mut self) -> Result<String> {
        Ok(self.str_ref()?.to_owned())
    }

    pub fn data(&mut self) -> Result<&'a [u8]> {
        let len = self.u32()? as usize;
        self.take(len)
    }

    pub fn qid(&mut self) -> Result<Qid> {
        Qid::decode(self)
    }
}

/// Read one complete 9P2000.L frame `(msg_type, tag, body)` into a pooled buffer.
/// Returns `Ok(None)` on clean EOF.
pub async fn read_frame_pooled<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_size: u32,
    pool: &BufPool,
) -> Result<Option<(u8, u16, PooledBuf)>> {
    let mut hdr = [0u8; HEADER_SIZE];
    let mut filled = 0;
    while filled < HEADER_SIZE {
        let n = reader.read(&mut hdr[filled..]).await.context("reading 9P header")?;
        if n == 0 {
            if filled == 0 {
                return Ok(None);
            }
            bail!("unexpected EOF inside 9P header");
        }
        filled += n;
    }
    let size = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
    let msg_type = hdr[4];
    let tag = u16::from_le_bytes(hdr[5..7].try_into().unwrap());
    ensure!(
        size >= HEADER_SIZE as u32 && size <= max_size,
        "invalid 9P message size {size} (max {max_size})"
    );
    let body_len = (size as usize) - HEADER_SIZE;
    let mut body = pool.acquire(body_len);
    if body_len > 0 {
        reader
            .read_exact(body.as_mut_slice())
            .await
            .context("reading 9P body")?;
    }
    Ok(Some((msg_type, tag, body)))
}

// ---------------------------------------------------------------------------
// Pooled frame builders
// ---------------------------------------------------------------------------

pub fn enc_rlerror_p(pool: &BufPool, tag: u16, ecode: u32) -> PooledBuf {
    let mut e = PoolEnc::new(pool, RLERROR, tag, 4);
    e.u32(ecode);
    e.finish()
}

pub fn enc_tversion_p(pool: &BufPool, msize: u32, version: &str) -> Result<PooledBuf> {
    let mut e = PoolEnc::new(pool, TVERSION, NOTAG, 6 + version.len());
    e.u32(msize);
    e.str(version)?;
    Ok(e.finish())
}

pub fn enc_rversion_p(pool: &BufPool, msize: u32, version: &str) -> Result<PooledBuf> {
    let mut e = PoolEnc::new(pool, RVERSION, NOTAG, 6 + version.len());
    e.u32(msize);
    e.str(version)?;
    Ok(e.finish())
}

pub fn enc_tattach_p(pool: &BufPool, tag: u16, fid: u32) -> Result<PooledBuf> {
    let mut e = PoolEnc::new(pool, TATTACH, tag, 20);
    e.u32(fid);
    e.u32(NOFID);
    e.str("")?;
    e.str("")?;
    e.u32(NONUNAME);
    Ok(e.finish())
}

pub fn enc_rattach_p(pool: &BufPool, tag: u16, qid: &Qid) -> PooledBuf {
    let mut e = PoolEnc::new(pool, RATTACH, tag, 13);
    e.qid(qid);
    e.finish()
}

pub fn enc_twalk_p(
    pool: &BufPool,
    tag: u16,
    fid: u32,
    newfid: u32,
    names: &[&str],
) -> Result<PooledBuf> {
    ensure!(names.len() <= 16, "too many walk elements");
    let cap = 10 + names.iter().map(|s| 2 + s.len()).sum::<usize>();
    let mut e = PoolEnc::new(pool, TWALK, tag, cap);
    e.u32(fid);
    e.u32(newfid);
    e.u16(names.len() as u16);
    for n in names {
        e.str(n)?;
    }
    Ok(e.finish())
}

pub fn enc_rwalk_p(pool: &BufPool, tag: u16, qids: &[Qid]) -> PooledBuf {
    let mut e = PoolEnc::new(pool, RWALK, tag, 2 + qids.len() * 13);
    e.u16(qids.len() as u16);
    for q in qids {
        e.qid(q);
    }
    e.finish()
}

pub fn enc_tlopen_p(pool: &BufPool, tag: u16, fid: u32, flags: u32) -> PooledBuf {
    let mut e = PoolEnc::new(pool, TLOPEN, tag, 8);
    e.u32(fid);
    e.u32(flags);
    e.finish()
}

pub fn enc_rlopen_p(pool: &BufPool, tag: u16, qid: &Qid, iounit: u32) -> PooledBuf {
    let mut e = PoolEnc::new(pool, RLOPEN, tag, 17);
    e.qid(qid);
    e.u32(iounit);
    e.finish()
}

pub fn enc_tgetattr_p(pool: &BufPool, tag: u16, fid: u32, mask: u64) -> PooledBuf {
    let mut e = PoolEnc::new(pool, TGETATTR, tag, 12);
    e.u32(fid);
    e.u64(mask);
    e.finish()
}

pub fn enc_rgetattr_p(pool: &BufPool, tag: u16, qid: &Qid, mode: u32, size: u64) -> PooledBuf {
    let mut e = PoolEnc::new(pool, RGETATTR, tag, 160);
    e.u64(GETATTR_BASIC);
    e.qid(qid);
    e.u32(mode);
    e.u32(0); // uid
    e.u32(0); // gid
    e.u64(1); // nlink
    e.u64(0); // rdev
    e.u64(size);
    e.u64(4096); // blksize
    e.u64(size.div_ceil(512)); // blocks
    for _ in 0..10 {
        e.u64(0);
    }
    e.finish()
}

pub fn enc_treaddir_p(pool: &BufPool, tag: u16, fid: u32, offset: u64, count: u32) -> PooledBuf {
    let mut e = PoolEnc::new(pool, TREADDIR, tag, 16);
    e.u32(fid);
    e.u64(offset);
    e.u32(count);
    e.finish()
}

pub fn enc_rreaddir_p(
    pool: &BufPool,
    tag: u16,
    entries: &[DirEntry],
    max_bytes: usize,
) -> Result<PooledBuf> {
    let mut data = Vec::with_capacity(max_bytes.min(4096));
    for ent in entries {
        let entry_len = 13 + 8 + 1 + 2 + ent.name.len();
        if data.len() + entry_len > max_bytes {
            break;
        }
        ent.qid.encode(&mut data);
        data.extend_from_slice(&ent.offset.to_le_bytes());
        data.push(ent.typ);
        let nlen = u16::try_from(ent.name.len()).context("entry name exceeds u16::MAX")?;
        data.extend_from_slice(&nlen.to_le_bytes());
        data.extend_from_slice(ent.name.as_bytes());
    }
    let mut e = PoolEnc::new(pool, RREADDIR, tag, 4 + data.len());
    e.u32(data.len() as u32);
    e.bytes(&data);
    Ok(e.finish())
}

pub fn dec_rreaddir(raw: &[u8]) -> Result<Vec<DirEntry>> {
    let mut dec = Dec::new(raw);
    let data = dec.data()?;
    let mut inner = Dec::new(data);
    let mut out = Vec::new();
    while inner.pos < inner.buf.len() {
        let qid = inner.qid()?;
        let offset = inner.u64()?;
        let typ = inner.u8()?;
        let name = inner.str()?;
        out.push(DirEntry {
            qid,
            offset,
            typ,
            name,
        });
    }
    Ok(out)
}

pub fn enc_tread_p(pool: &BufPool, tag: u16, fid: u32, offset: u64, count: u32) -> PooledBuf {
    let mut e = PoolEnc::new(pool, TREAD, tag, 16);
    e.u32(fid);
    e.u64(offset);
    e.u32(count);
    e.finish()
}

/// Fill an `Rread` frame directly into a pooled buffer without extra copy or zero-fill on reuse.
pub fn enc_rread_with<F>(pool: &BufPool, tag: u16, max_count: usize, fill: F) -> Result<PooledBuf>
where
    F: FnOnce(&mut [u8]) -> std::io::Result<usize>,
{
    let hdr_len = HEADER_SIZE + 4;
    let mut buf = pool.acquire(hdr_len + max_count);
    let slice = buf.as_mut_slice();
    slice[4] = RREAD;
    slice[5..7].copy_from_slice(&tag.to_le_bytes());
    let actual = fill(&mut slice[hdr_len..])?;
    let total = hdr_len + actual;
    slice[0..4].copy_from_slice(&(total as u32).to_le_bytes());
    slice[7..11].copy_from_slice(&(actual as u32).to_le_bytes());
    buf.truncate(total);
    Ok(buf)
}

pub fn enc_rread_pooled(pool: &BufPool, tag: u16, data: &[u8]) -> PooledBuf {
    let mut e = PoolEnc::new(pool, RREAD, tag, 4 + data.len());
    e.u32(data.len() as u32);
    e.bytes(data);
    e.finish()
}

pub fn enc_tclunk_p(pool: &BufPool, tag: u16, fid: u32) -> PooledBuf {
    let mut e = PoolEnc::new(pool, TCLUNK, tag, 4);
    e.u32(fid);
    e.finish()
}

pub fn enc_rclunk_p(pool: &BufPool, tag: u16) -> PooledBuf {
    PoolEnc::new(pool, RCLUNK, tag, 0).finish()
}
