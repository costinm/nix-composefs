//! Pure-Rust `fsverity-sha256-12` digest hashing and Linux fs-verity ioctls.

use std::fs::File;
use std::io::{self, Seek, Write};
use std::os::fd::AsFd;
use std::thread;
use std::time::Duration;

use anyhow::{ensure, Context, Result};
use rustix::io::Errno;
use rustix::ioctl::{self, opcode, Direction, IoctlOutput, Opcode, Setter, Updater};
use sha2::{Digest, Sha256};

pub const BLOCK_SIZE: usize = 4096;
pub const LG_BLOCKSIZE: u8 = 12;
pub const FS_VERITY_HASH_ALG_SHA256: u16 = 1;

const ZEROS: [u8; BLOCK_SIZE] = [0u8; BLOCK_SIZE];

const FS_IOC_MEASURE_VERITY: Opcode =
    opcode::from_components(Direction::ReadWrite, b'f', 134, 4);
const FS_IOC_ENABLE_VERITY: Opcode =
    opcode::from_components(Direction::Write, b'f', 133, 128);

#[repr(C)]
struct FsVerityDigest {
    digest_algorithm: u16,
    digest_size: u16,
    digest: [u8; 64],
}

#[repr(C)]
struct FsVerityEnableArg {
    version: u32,
    hash_algorithm: u32,
    block_size: u32,
    salt_size: u32,
    salt_ptr: u64,
    sig_size: u32,
    __reserved1: u32,
    sig_ptr: u64,
    __reserved2: [u64; 11],
}

#[derive(Debug)]
pub enum MeasureError {
    NotEnabled,
    Unsupported,
    Io(Errno),
}

impl std::fmt::Display for MeasureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotEnabled => write!(f, "fs-verity is not enabled on file"),
            Self::Unsupported => write!(f, "filesystem does not support fs-verity"),
            Self::Io(e) => write!(f, "FS_IOC_MEASURE_VERITY failed: {e}"),
        }
    }
}

impl std::error::Error for MeasureError {}

#[derive(Debug)]
pub enum EnableError {
    AlreadyEnabled,
    Unsupported,
    Io(Errno),
}

impl std::fmt::Display for EnableError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AlreadyEnabled => write!(f, "fs-verity is already enabled on file"),
            Self::Unsupported => write!(f, "filesystem does not support fs-verity"),
            Self::Io(e) => write!(f, "FS_IOC_ENABLE_VERITY failed: {e}"),
        }
    }
}

impl std::error::Error for EnableError {}

struct VerityLayer {
    hasher: Sha256,
    remaining: usize,
}

impl VerityLayer {
    fn new() -> Self {
        Self {
            hasher: Sha256::new(),
            remaining: BLOCK_SIZE,
        }
    }

    fn add_data(&mut self, data: &[u8]) {
        self.hasher.update(data);
        self.remaining -= data.len();
    }

    fn complete(&mut self) -> [u8; 32] {
        if self.remaining > 0 {
            self.hasher.update(&ZEROS[..self.remaining]);
        }
        self.remaining = BLOCK_SIZE;
        let finished = std::mem::replace(&mut self.hasher, Sha256::new());
        finished.finalize().into()
    }
}

/// Incremental userspace `fsverity-sha256-12` Merkle tree digest computer.
pub struct FsVerityHasher {
    layers: Vec<VerityLayer>,
    value: Option<[u8; 32]>,
    n_bytes: u64,
    partial: Vec<u8>,
    wrote_final_block: bool,
}

impl FsVerityHasher {
    pub fn new() -> Self {
        Self {
            layers: Vec::new(),
            value: None,
            n_bytes: 0,
            partial: Vec::with_capacity(BLOCK_SIZE),
            wrote_final_block: false,
        }
    }

    pub fn hash(data: &[u8]) -> [u8; 32] {
        let mut h = Self::new();
        h.write_all(data).expect("infallible write to hasher");
        h.digest()
    }

    fn add_block(&mut self, data: &[u8]) {
        assert!(
            !self.wrote_final_block,
            "cannot add data after a partial block"
        );
        if data.len() < BLOCK_SIZE {
            self.wrote_final_block = true;
        }

        if let Some(prev) = self.value.take() {
            let mut layer = VerityLayer::new();
            layer.add_data(&prev);
            self.layers.push(layer);
        }

        let mut leaf = VerityLayer::new();
        leaf.add_data(data);
        let mut value = leaf.complete();
        self.n_bytes += data.len() as u64;

        for layer in &mut self.layers {
            layer.add_data(&value);
            if layer.remaining != 0 {
                return;
            }
            value = layer.complete();
        }
        self.value = Some(value);
    }

    fn root_hash(&mut self) -> [u8; 32] {
        if let Some(value) = self.value {
            return value;
        }
        let mut value = [0u8; 32];
        let mut has_value = false;
        for layer in &mut self.layers {
            if has_value {
                layer.add_data(&value);
            }
            if layer.remaining != BLOCK_SIZE {
                value = layer.complete();
                has_value = true;
            } else {
                value = [0u8; 32];
                has_value = false;
            }
        }
        self.value = Some(value);
        value
    }

    pub fn digest(&mut self) -> [u8; 32] {
        if !self.partial.is_empty() {
            let block = std::mem::replace(&mut self.partial, Vec::with_capacity(BLOCK_SIZE));
            self.add_block(&block);
        }

        let root = self.root_hash();
        let mut ctx = Sha256::new();
        ctx.update([1u8]); // version = 1
        ctx.update([FS_VERITY_HASH_ALG_SHA256 as u8]); // hash_algorithm = SHA-256
        ctx.update([LG_BLOCKSIZE]); // log_blocksize = 12 (4096 bytes)
        ctx.update([0u8]); // salt_size = 0
        ctx.update([0u8; 4]); // reserved
        ctx.update(self.n_bytes.to_le_bytes());
        ctx.update(root);
        ctx.update([0u8; 32]); // upper half of 64-byte root_hash field
        ctx.update([0u8; 32]); // salt
        ctx.update([0u8; 144]); // reserved
        ctx.finalize().into()
    }
}

impl Default for FsVerityHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Write for FsVerityHasher {
    fn write(&mut self, mut data: &[u8]) -> io::Result<usize> {
        let len = data.len();
        while !data.is_empty() {
            let space = BLOCK_SIZE - self.partial.len();
            let take = data.len().min(space);
            self.partial.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.partial.len() == BLOCK_SIZE {
                let block =
                    std::mem::replace(&mut self.partial, Vec::with_capacity(BLOCK_SIZE));
                self.add_block(&block);
            }
        }
        Ok(len)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Compute `fsverity-sha256-12` digest of `data` in userspace.
pub fn compute_verity(data: &[u8]) -> [u8; 32] {
    FsVerityHasher::hash(data)
}

/// Format a 32-byte digest as composefs CAS relative path `xx/<62-hex>`.
pub fn digest_to_object_pathname(digest: &[u8; 32]) -> String {
    format!("{:02x}/{}", digest[0], hex::encode(&digest[1..]))
}

/// Parse trailing `xx/<62-lower-hex>` into a 32-byte digest.
pub fn parse_object_pathname(path: &[u8]) -> Option<[u8; 32]> {
    const MIN_LEN: usize = 65; // 2 + 1 + 62
    if path.len() < MIN_LEN {
        return None;
    }
    let tail = &path[path.len() - MIN_LEN..];
    if path.len() > MIN_LEN && path[path.len() - MIN_LEN - 1] != b'/' {
        return None;
    }
    if tail[2] != b'/'
        || !tail[..2]
            .iter()
            .chain(&tail[3..])
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        return None;
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(&tail[..2], &mut out[..1]).ok()?;
    hex::decode_to_slice(&tail[3..], &mut out[1..]).ok()?;
    Some(out)
}

/// Measure the kernel fs-verity digest via `FS_IOC_MEASURE_VERITY`.
pub fn measure_verity_fd(fd: impl AsFd) -> std::result::Result<[u8; 32], MeasureError> {
    let mut arg = FsVerityDigest {
        digest_algorithm: 0,
        digest_size: 64,
        digest: [0u8; 64],
    };
    // SAFETY: `FS_IOC_MEASURE_VERITY` reads `arg.digest_size` and writes up to
    // that many bytes into `arg.digest`.
    let res = unsafe {
        let ioc = Updater::<FS_IOC_MEASURE_VERITY, FsVerityDigest>::new(&mut arg);
        ioctl::ioctl(fd, ioc)
    };
    match res {
        Ok(()) => {}
        Err(Errno::NODATA) => return Err(MeasureError::NotEnabled),
        Err(Errno::OPNOTSUPP | Errno::NOTTY | Errno::INVAL | Errno::NOSYS) => {
            return Err(MeasureError::Unsupported);
        }
        Err(e) => return Err(MeasureError::Io(e)),
    }
    if arg.digest_algorithm != FS_VERITY_HASH_ALG_SHA256 || arg.digest_size != 32 {
        return Err(MeasureError::Io(Errno::INVAL));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&arg.digest[..32]);
    Ok(out)
}

/// Enable kernel fs-verity via `FS_IOC_ENABLE_VERITY`, retrying briefly on `ETXTBSY`.
pub fn enable_verity_fd_with_retry(fd: impl AsFd) -> std::result::Result<(), EnableError> {
    let mut delay = Duration::from_millis(1);
    let mut total = Duration::ZERO;
    let max_wait = Duration::from_millis(200);
    loop {
        let arg = FsVerityEnableArg {
            version: 1,
            hash_algorithm: FS_VERITY_HASH_ALG_SHA256 as u32,
            block_size: BLOCK_SIZE as u32,
            salt_size: 0,
            salt_ptr: 0,
            sig_size: 0,
            __reserved1: 0,
            sig_ptr: 0,
            __reserved2: [0; 11],
        };
        // SAFETY: `FS_IOC_ENABLE_VERITY` reads `FsVerityEnableArg` and writes nothing to userspace.
        let res = unsafe {
            let ioc = Setter::<FS_IOC_ENABLE_VERITY, FsVerityEnableArg>::new(arg);
            ioctl::ioctl(&fd, ioc)
        };
        match res {
            Ok(()) => return Ok(()),
            Err(Errno::EXIST) => return Err(EnableError::AlreadyEnabled),
            Err(Errno::OPNOTSUPP | Errno::NOTTY | Errno::ROFS | Errno::NOSYS) => {
                return Err(EnableError::Unsupported);
            }
            Err(Errno::TXTBSY) if total < max_wait => {
                thread::sleep(delay);
                total += delay;
                delay = (delay * 2).min(Duration::from_millis(20));
            }
            Err(e) => return Err(EnableError::Io(e)),
        }
    }
}

/// Measure fs-verity digest using kernel ioctl, falling back to userspace hashing
/// when fs-verity is unsupported or not yet enabled.
pub fn measure_verity_with_fallback(file: &mut File) -> Result<[u8; 32]> {
    match measure_verity_fd(&*file) {
        Ok(d) => Ok(d),
        Err(MeasureError::NotEnabled | MeasureError::Unsupported) => {
            file.rewind().context("rewinding file for userspace fs-verity")?;
            let mut hasher = FsVerityHasher::new();
            io::copy(file, &mut hasher).context("hashing file for fs-verity")?;
            Ok(hasher.digest())
        }
        Err(e) => Err(anyhow::Error::new(e)),
    }
}

pub fn ensure_sha256_meta_json(meta_bytes: &[u8]) -> Result<()> {
    let val: serde_json::Value =
        serde_json::from_slice(meta_bytes).context("parsing composefs meta.json")?;
    if let Some(version) = val.get("version").and_then(|v| v.as_u64()) {
        ensure!(
            version <= 1,
            "unsupported composefs repository metadata version {version}"
        );
    }
    let alg = val
        .get("algorithm")
        .and_then(|v| v.as_str())
        .context("composefs meta.json missing string field `algorithm`")?;
    ensure!(
        alg == "fsverity-sha256-12",
        "repository algorithm {alg} does not match expected fsverity-sha256-12"
    );
    Ok(())
}

/// Compile-time ABI assertions against Linux `linux/fsverity.h` (and `initos/src/verity.rs`).
const _: () = {
    assert!(std::mem::size_of::<FsVerityDigest>() == 68);
    assert!(std::mem::offset_of!(FsVerityDigest, digest) == 4);
    assert!(std::mem::size_of::<FsVerityEnableArg>() == 128);
    assert!(std::mem::offset_of!(FsVerityEnableArg, hash_algorithm) == 4);
    assert!(std::mem::offset_of!(FsVerityEnableArg, block_size) == 8);
};

// Keep `IoctlOutput` used in case future helper needs it; avoid unused import warnings.
const _: fn(IoctlOutput) = |_| {};
