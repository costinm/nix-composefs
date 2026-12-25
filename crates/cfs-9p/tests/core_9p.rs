use std::collections::HashMap;
use std::sync::Arc;

use cfs_9p::proto::{
    DIR_MODE_DEFAULT, DT_DIR, DT_REG, EACCES, EBADF, EINVAL, EISDIR, ENOENT, ENOTDIR, EOPNOTSUPP,
    FILE_MODE_DEFAULT, Qid,
};
use cfs_9p::{Attr9p, BufPool, Client9p, Handler9p, PooledBuf, serve_stream};

struct MemFs {
    files: HashMap<String, Vec<u8>>,
    fids: HashMap<u32, String>,
}

impl MemFs {
    fn new(files: HashMap<String, Vec<u8>>) -> Self {
        Self {
            files,
            fids: HashMap::new(),
        }
    }

    fn qid_for(&self, path: &str) -> Qid {
        if path.is_empty() {
            Qid::dir(1)
        } else {
            let mut h = 2u64;
            for b in path.bytes() {
                h = h.wrapping_mul(131).wrapping_add(u64::from(b));
            }
            Qid::file(h)
        }
    }
}

impl Handler9p for MemFs {
    fn reset(&mut self) {
        self.fids.clear();
    }

    fn attach(&mut self, fid: u32, _uname: &str, _aname: &str) -> Result<Qid, u32> {
        self.fids.insert(fid, String::new());
        Ok(Qid::dir(1))
    }

    fn walk(&mut self, fid: u32, newfid: u32, names: &[&str]) -> Result<Vec<Qid>, u32> {
        let mut cur = self.fids.get(&fid).ok_or(EBADF)?.clone();
        let mut qids = Vec::with_capacity(names.len());
        for n in names {
            if *n == "/" || n.is_empty() || n.contains('/') {
                return Err(EINVAL);
            }
            if !cur.is_empty() {
                return Err(ENOTDIR);
            }
            if !self.files.contains_key(*n) {
                return Err(ENOENT);
            }
            cur = (*n).to_owned();
            qids.push(self.qid_for(&cur));
        }
        self.fids.insert(newfid, cur);
        Ok(qids)
    }

    fn lopen(&mut self, fid: u32, flags: u32) -> Result<(Qid, u32), u32> {
        if (flags & 3) != 0 {
            return Err(EACCES);
        }
        let path = self.fids.get(&fid).ok_or(EBADF)?.clone();
        Ok((self.qid_for(&path), 0))
    }

    fn getattr(&mut self, fid: u32, _req_mask: u64) -> Result<Attr9p, u32> {
        let path = self.fids.get(&fid).ok_or(EBADF)?.clone();
        if path.is_empty() {
            Ok(Attr9p {
                qid: Qid::dir(1),
                mode: DIR_MODE_DEFAULT,
                size: 0,
            })
        } else {
            let len = self.files.get(&path).ok_or(ENOENT)?.len() as u64;
            Ok(Attr9p {
                qid: self.qid_for(&path),
                mode: FILE_MODE_DEFAULT,
                size: len,
            })
        }
    }

    fn readdir(
        &mut self,
        fid: u32,
        offset: u64,
        _max_bytes: usize,
    ) -> Result<Vec<cfs_9p::proto::DirEntry>, u32> {
        let path = self.fids.get(&fid).ok_or(EBADF)?;
        if !path.is_empty() {
            return Err(ENOTDIR);
        }
        let mut keys: Vec<_> = self.files.keys().cloned().collect();
        keys.sort();
        let mut out = Vec::new();
        for (i, k) in keys.into_iter().enumerate() {
            let off = (i + 1) as u64;
            if off > offset {
                out.push(cfs_9p::proto::DirEntry {
                    qid: self.qid_for(&k),
                    offset: off,
                    typ: if k.is_empty() { DT_DIR } else { DT_REG },
                    name: k,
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
        if path.is_empty() {
            return Err(EISDIR);
        }
        let data = self.files.get(path).ok_or(ENOENT)?;
        let start = (offset as usize).min(data.len());
        let end = start.saturating_add(max_read).min(data.len());
        Ok(cfs_9p::proto::enc_rread_pooled(
            pool,
            tag,
            &data[start..end],
        ))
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
        Err(EOPNOTSUPP)
    }
}

#[test]
fn buf_pool_reuses_slots_without_shrinking() {
    let pool = BufPool::new(256 * 1024, 4);
    let mut b1 = pool.acquire(256 * 1024);
    let p1 = b1.slot_ptr();
    b1.truncate(128);
    b1.advance(4);
    assert_eq!(b1.len(), 124);
    drop(b1);
    assert_eq!(pool.cached_large(), 1);

    let b2 = pool.acquire(200 * 1024);
    assert_eq!(b2.slot_ptr(), p1);
    assert_eq!(b2.slot_len(), 256 * 1024);
}

#[tokio::test]
async fn duplex_readdir_stat_pipelined_read_and_pool_reuse() {
    let mut files = HashMap::new();
    let big: Vec<u8> = (0..(1024 * 1024 + 123)).map(|i| (i % 251) as u8).collect();
    files.insert("big.bin".into(), big.clone());
    files.insert("small.txt".into(), b"hello 9p".to_vec());

    let (c_io, s_io) = tokio::io::duplex(256 * 1024);
    let srv = tokio::spawn(serve_stream(s_io, MemFs::new(files)));
    let client = Arc::new(Client9p::connect_stream(c_io).await.unwrap());

    let root = client.walk_open(&[]).await.unwrap();
    let entries = client.readdir_all(root).await.unwrap();
    client.clunk(root).await;
    assert_eq!(
        entries.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
        vec!["big.bin", "small.txt"]
    );

    let (_, sz) = client.stat_path(&["big.bin"]).await.unwrap();
    assert_eq!(sz, big.len() as u64);

    let fid = client.walk_open(&["big.bin"]).await.unwrap();
    let max_io = client.max_io();
    let mut got = Vec::with_capacity(big.len());
    let mut rx_list = Vec::new();
    let mut off = 0u64;
    while off < big.len() as u64 {
        rx_list.push(client.start_read_range(fid, off, max_io).await.unwrap());
        off += u64::from(max_io);
    }
    for rx in rx_list {
        let chunk = Client9p::decode_rread(rx.await.unwrap().unwrap()).unwrap();
        got.extend_from_slice(chunk.as_slice());
    }
    client.clunk(fid).await;
    assert_eq!(got, big);
    assert!(client.pool().cached_large() >= 1);

    drop(client);
    srv.await.unwrap().unwrap();
}

#[tokio::test]
async fn unix_and_tcp_roundtrip() {
    let mut files = HashMap::new();
    files.insert("a".into(), b"abc".to_vec());

    let td = tempfile::tempdir().unwrap();
    let sock = td.path().join("test.sock");
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    let f1 = files.clone();
    let srv_u = tokio::spawn(cfs_9p::serve_unix_listener(listener, move || {
        Ok(MemFs::new(f1.clone()))
    }));
    let cu = cfs_9p::connect_unix(&sock).await.unwrap();
    assert_eq!(cu.read_all(&["a"]).await.unwrap(), b"abc");
    drop(cu);
    srv_u.abort();

    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap().to_string();
    let f2 = files.clone();
    let srv_t = tokio::spawn(cfs_9p::serve_tcp_listener(tcp, move || {
        Ok(MemFs::new(f2.clone()))
    }));
    let ct = cfs_9p::connect_tcp(&addr).await.unwrap();
    assert_eq!(ct.read_all(&["a"]).await.unwrap(), b"abc");
    drop(ct);
    srv_t.abort();
}

struct IounitFs {
    data: Vec<u8>,
    iounit: u32,
    fids: HashMap<u32, bool>,
}

impl Handler9p for IounitFs {
    fn reset(&mut self) {
        self.fids.clear();
    }

    fn attach(&mut self, fid: u32, _uname: &str, _aname: &str) -> Result<Qid, u32> {
        self.fids.insert(fid, true);
        Ok(Qid::dir(1))
    }

    fn walk(&mut self, fid: u32, newfid: u32, names: &[&str]) -> Result<Vec<Qid>, u32> {
        let mut is_dir = *self.fids.get(&fid).ok_or(EBADF)?;
        let mut qids = Vec::with_capacity(names.len());
        for n in names {
            if !is_dir {
                return Err(ENOTDIR);
            }
            if *n == "file.bin" {
                is_dir = false;
                qids.push(Qid::file(2));
            } else {
                return Err(ENOENT);
            }
        }
        self.fids.insert(newfid, is_dir);
        Ok(qids)
    }

    fn lopen(&mut self, fid: u32, flags: u32) -> Result<(Qid, u32), u32> {
        if (flags & 3) != 0 {
            return Err(EACCES);
        }
        let is_dir = *self.fids.get(&fid).ok_or(EBADF)?;
        let qid = if is_dir { Qid::dir(1) } else { Qid::file(2) };
        Ok((qid, self.iounit))
    }

    fn getattr(&mut self, fid: u32, _req_mask: u64) -> Result<Attr9p, u32> {
        let is_dir = *self.fids.get(&fid).ok_or(EBADF)?;
        if is_dir {
            Ok(Attr9p {
                qid: Qid::dir(1),
                mode: DIR_MODE_DEFAULT,
                size: 0,
            })
        } else {
            Ok(Attr9p {
                qid: Qid::file(2),
                mode: FILE_MODE_DEFAULT,
                size: self.data.len() as u64,
            })
        }
    }

    fn readdir(
        &mut self,
        fid: u32,
        offset: u64,
        _max_bytes: usize,
    ) -> Result<Vec<cfs_9p::proto::DirEntry>, u32> {
        if !*self.fids.get(&fid).ok_or(EBADF)? {
            return Err(ENOTDIR);
        }
        let all = [
            (Qid::dir(1), 1u64, DT_DIR, "."),
            (Qid::dir(1), 2u64, DT_DIR, ".."),
            (Qid::file(2), 3u64, 0u8, "file.bin"),
        ];
        Ok(all
            .into_iter()
            .filter(|(_, off, _, _)| *off > offset)
            .map(|(qid, off, typ, name)| cfs_9p::proto::DirEntry {
                qid,
                offset: off,
                typ,
                name: name.into(),
            })
            .collect())
    }

    fn read(
        &mut self,
        fid: u32,
        offset: u64,
        max_read: usize,
        tag: u16,
        pool: &BufPool,
    ) -> Result<PooledBuf, u32> {
        if *self.fids.get(&fid).ok_or(EBADF)? {
            return Err(EISDIR);
        }
        if max_read > self.iounit as usize {
            return Err(EINVAL);
        }
        let start = (offset as usize).min(self.data.len());
        let end = start.saturating_add(max_read).min(self.data.len());
        Ok(cfs_9p::proto::enc_rread_pooled(
            pool,
            tag,
            &self.data[start..end],
        ))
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
        Err(EOPNOTSUPP)
    }
}

#[tokio::test]
async fn walk_open_iounit_clamps_reads_and_skips_nothing() {
    let data: Vec<u8> = (0..5000).map(|i| (i % 251) as u8).collect();
    let (c_io, s_io) = tokio::io::duplex(64 * 1024);
    let srv = tokio::spawn(serve_stream(
        s_io,
        IounitFs {
            data: data.clone(),
            iounit: 1024,
            fids: HashMap::new(),
        },
    ));
    let client = Client9p::connect_stream(c_io).await.unwrap();
    let (fid, eff_io) = client.walk_open_iounit(&["file.bin"]).await.unwrap();
    assert_eq!(eff_io, 1024);
    client.clunk(fid).await;

    let got = client.read_all(&["file.bin"]).await.unwrap();
    assert_eq!(got, data);

    drop(client);
    srv.await.unwrap().unwrap();
}
