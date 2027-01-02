//! High-level, transport-agnostic sync operations over a composefs CAS repository.
//!
//! Transport adapters (`composefs-sync`, `cfs-oci`, `cfs-mesh`) handle wire framing
//! and error mapping while delegating verification, locking, missing-object diffing,
//! idempotent object writes, and atomic ref commits to this module.

#![forbid(unsafe_code)]

use std::collections::{BTreeSet, HashSet};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{ensure, Context, Result};

use crate::erofs::collect_objects;
use crate::native;
use crate::store::{validate_ref_name, CasStore, HashingWriter, ObjectWriteMode, RefBundle, RefPayload};
use crate::verify::{self, VerifyConfig};
use crate::{PullOptions, SyncReport};

/// Summary metadata for a served image ref under `<cas>/images/refs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefSummary {
    pub ref_name: String,
    pub leaf_ref: Option<String>,
    pub erofs_digest: [u8; 32],
    pub erofs_size: u64,
    pub sidecars: Vec<String>,
}

/// Validate write/verification policy flag combinations.
pub fn validate_write_policy(
    unverified: bool,
    require_verity: bool,
    skip_hash: bool,
    verify_enabled: bool,
) -> Result<()> {
    ensure!(
        !(unverified && require_verity),
        "--unverified and --require-verity cannot be used together"
    );
    ensure!(
        !(skip_hash && (require_verity || verify_enabled)),
        "skip_hash cannot be combined with require_verity or signature verification"
    );
    Ok(())
}

/// List available EROFS image refs under `cas`, optionally filtered by a validated prefix.
pub fn list_served_refs(cas: &Path, prefix: Option<&str>) -> Result<Vec<RefSummary>> {
    if let Some(p) = prefix {
        ensure!(!p.is_empty(), "ref prefix cannot be empty");
        validate_ref_name(p)?;
    }
    let store = CasStore::open_existing(cas)?;
    let _lock = store.lock_shared()?;
    let refs = store.list_refs(prefix)?;
    Ok(refs
        .into_iter()
        .filter_map(|e| {
            let (erofs_digest, erofs_size) = match (e.erofs_digest, e.erofs_size) {
                (Some(d), Some(s)) => (d, s),
                _ => return None,
            };
            let leaf_ref = (e.leaf_ref != e.ref_name).then_some(e.leaf_ref);
            Some(RefSummary {
                ref_name: e.ref_name,
                leaf_ref,
                erofs_digest,
                erofs_size,
                sidecars: e.sidecars,
            })
        })
        .collect())
}

struct CountingWriter<'a> {
    inner: &'a mut HashingWriter,
    bytes: u64,
}

impl Write for CountingWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.bytes = self.bytes.saturating_add(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

enum PullBackend {
    Cas {
        required_count: usize,
    },
    Native {
        native_root: PathBuf,
        native_root_fd: OwnedFd,
        plan: native::NativePlan,
    },
}

/// Format a byte count with binary units (`B`, `KiB`, `MiB`, `GiB`).
pub fn format_bytes_human(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    if bytes as f64 >= GIB {
        format!("{:.2} GiB", bytes as f64 / GIB)
    } else if bytes as f64 >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB)
    } else if bytes as f64 >= KIB {
        format!("{:.1} KiB", bytes as f64 / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Format a leading-space throughput suffix (` (12.3 MiB/s)`), or empty when zero.
pub fn format_rate_suffix(bytes: u64, elapsed_secs: f64) -> String {
    if bytes == 0 || elapsed_secs <= 0.0 {
        return String::new();
    }
    let rate = bytes as f64 / elapsed_secs;
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    if rate >= MIB {
        format!(" ({:.1} MiB/s)", rate / MIB)
    } else if rate >= KIB {
        format!(" ({:.1} KiB/s)", rate / KIB)
    } else {
        format!(" ({:.0} B/s)", rate)
    }
}

/// Stateful pull lifecycle holding a shared CAS lock across diff, object streaming, and commit.
pub struct PullSession {
    store: CasStore,
    _cas_lock: File,
    bundle: RefBundle,
    dest_ref: String,
    write_mode: ObjectWriteMode,
    unverified: bool,
    missing: Vec<[u8; 32]>,
    backend: PullBackend,
    objects_transferred: usize,
    bytes_transferred: u64,
    started: Instant,
    last_progress: Instant,
}

impl PullSession {
    /// Verify `bundle`, lock `opts.cas`, and compute missing objects using `opts.dest_image` or `opts.image`.
    pub fn begin(
        opts: &PullOptions,
        bundle: RefBundle,
        expected_digest: Option<[u8; 32]>,
    ) -> Result<Self> {
        let dest_ref = opts.dest_image.as_deref().unwrap_or(&opts.image);
        Self::begin_with_dest(opts, dest_ref, bundle, expected_digest)
    }

    /// Verify `bundle`, lock `opts.cas`, and compute missing objects for an explicit `dest_ref`.
    pub fn begin_with_dest(
        opts: &PullOptions,
        dest_ref: &str,
        bundle: RefBundle,
        expected_digest: Option<[u8; 32]>,
    ) -> Result<Self> {
        validate_write_policy(
            opts.unverified,
            opts.require_verity,
            opts.skip_hash,
            opts.verify.is_enabled(),
        )?;
        validate_ref_name(dest_ref)?;

        if let Some(expected) = expected_digest {
            ensure!(
                bundle.digest == expected,
                "EROFS digest mismatch across builders: expected {}, got {}",
                hex::encode(expected),
                hex::encode(bundle.digest)
            );
        }
        if opts.verify.is_enabled() {
            verify::verify_bundle(&opts.verify, &bundle)?;
        }

        let write_mode = opts.write_mode();
        let store = CasStore::open_or_create(&opts.cas)?;
        let cas_lock = store.lock_shared()?;

        let (missing, backend) = if let Some(raw_native_dir) = &opts.native_dir {
            let native_root = native::validate_basedir_path(raw_native_dir)?;
            let native_root_fd = rustix::fs::open(
                &native_root,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::DIRECTORY
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .with_context(|| format!("opening native directory {:?}", native_root))?;
            let plan = native::NativePlan::from_erofs(&bundle.erofs)?;
            let missing = native::prepare_native_objects(
                &store,
                &native_root,
                &native_root_fd,
                &plan,
                opts.require_verity,
                opts.verify_existing,
                opts.unverified,
            )?;
            (
                missing,
                PullBackend::Native {
                    native_root,
                    native_root_fd,
                    plan,
                },
            )
        } else {
            let required = collect_objects(&bundle.erofs)?;
            let required_count = required.len();
            let missing = store.find_missing_objects(
                &required,
                opts.require_verity,
                opts.verify_existing,
                opts.unverified,
            )?;
            (missing, PullBackend::Cas { required_count })
        };

        let now = Instant::now();
        Ok(Self {
            store,
            _cas_lock: cas_lock,
            bundle,
            dest_ref: dest_ref.to_owned(),
            write_mode,
            unverified: opts.unverified,
            missing,
            backend,
            objects_transferred: 0,
            bytes_transferred: 0,
            started: now,
            last_progress: now,
        })
    }

    /// Object digests missing from the local store / native directory.
    pub fn missing(&self) -> &[[u8; 32]] {
        &self.missing
    }

    /// Total unique external objects required by the EROFS image.
    pub fn required_count(&self) -> usize {
        match &self.backend {
            PullBackend::Cas { required_count } => *required_count,
            PullBackend::Native { plan, .. } => plan.required.len(),
        }
    }

    /// Borrow the verified ref bundle.
    pub fn bundle(&self) -> &RefBundle {
        &self.bundle
    }

    /// Write and verify one object populated by `write_fn`, returning bytes written.
    pub fn write_object_with<F>(&mut self, digest: &[u8; 32], write_fn: F) -> Result<u64>
    where
        F: FnOnce(&mut dyn Write) -> Result<()>,
    {
        let mut written = 0u64;
        match &self.backend {
            PullBackend::Cas { .. } => {
                self.store
                    .write_verified_object_with(digest, self.write_mode, |writer| {
                        let mut cw = CountingWriter {
                            inner: writer,
                            bytes: 0,
                        };
                        write_fn(&mut cw)?;
                        written = cw.bytes;
                        Ok(())
                    })?;
            }
            PullBackend::Native {
                native_root_fd,
                plan,
                ..
            } => {
                let target = plan
                    .targets_by_digest
                    .get(digest)
                    .context("object digest absent from native plan")?;
                native::write_verified_native_object_with(
                    native_root_fd,
                    target,
                    digest,
                    self.write_mode,
                    |writer| {
                        let mut cw = CountingWriter {
                            inner: writer,
                            bytes: 0,
                        };
                        write_fn(&mut cw)?;
                        written = cw.bytes;
                        Ok(())
                    },
                )?;
            }
        }
        self.objects_transferred += 1;
        self.bytes_transferred += written;
        if self.objects_transferred < self.missing.len()
            && self.last_progress.elapsed() >= Duration::from_secs(2)
        {
            let now = Instant::now();
            let elapsed = now.duration_since(self.started).as_secs_f64();
            eprintln!(
                "pull {}: {}/{} objects ({}{}, {:.1}s)",
                self.dest_ref,
                self.objects_transferred,
                self.missing.len(),
                format_bytes_human(self.bytes_transferred),
                format_rate_suffix(self.bytes_transferred, elapsed),
                elapsed,
            );
            self.last_progress = now;
        }
        Ok(written)
    }

    /// Stream and verify one object from `reader`, returning bytes written.
    pub fn write_object_from_reader(
        &mut self,
        digest: &[u8; 32],
        reader: &mut (impl Read + ?Sized),
    ) -> Result<u64> {
        self.write_object_with(digest, |writer| {
            io::copy(reader, writer)?;
            Ok(())
        })
    }

    /// Atomically commit the ref and detached signatures, returning the transfer summary.
    pub fn commit(self) -> Result<SyncReport> {
        let objects_required = self.required_count();
        match &self.backend {
            PullBackend::Cas { .. } => {
                self.store
                    .commit_ref_and_sidecars(&self.dest_ref, &self.bundle, self.write_mode)?;
            }
            PullBackend::Native {
                native_root,
                native_root_fd,
                plan,
            } => {
                native::finalize_native_pull(
                    &self.store,
                    native_root,
                    native_root_fd,
                    plan,
                    self.unverified,
                )?;
                self.store
                    .commit_ref_native(&self.dest_ref, &self.bundle, self.write_mode)?;
            }
        }
        Ok(SyncReport {
            ref_name: self.dest_ref,
            erofs_digest: hex::encode(self.bundle.digest),
            objects_required,
            objects_transferred: self.objects_transferred,
            bytes_transferred: self.bytes_transferred,
            sidecars_transferred: self.bundle.sidecars.len(),
        })
    }
}

/// Server-side verification and CAS write policy for staged pushes.
#[derive(Debug, Clone)]
pub struct PushPolicy {
    pub cas: PathBuf,
    pub require_verity: bool,
    pub verify_existing: bool,
    pub unverified: bool,
    pub skip_hash: bool,
    pub verify: VerifyConfig,
}

impl PushPolicy {
    /// Resolve the object write/verification mode for this policy.
    pub fn write_mode(&self) -> ObjectWriteMode {
        if self.skip_hash {
            ObjectWriteMode::Unchecked
        } else if self.unverified {
            ObjectWriteMode::VerifyDigestOnly
        } else {
            ObjectWriteMode::SealVerity {
                require_verity: self.require_verity,
            }
        }
    }
}

/// Categorized error from [`PushStage`] so transports can map validation vs verification failures.
#[derive(Debug)]
pub enum PushStageError {
    Invalid(anyhow::Error),
    VerifyFailed(anyhow::Error),
}

impl PushStageError {
    pub fn into_anyhow(self) -> anyhow::Error {
        match self {
            Self::Invalid(e) | Self::VerifyFailed(e) => e,
        }
    }
}

impl std::fmt::Display for PushStageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(e) | Self::VerifyFailed(e) => write!(f, "{e:#}"),
        }
    }
}

impl std::error::Error for PushStageError {}

/// Stateful server-side push lifecycle holding a shared CAS lock across stage, upload, and commit.
pub struct PushStage {
    store: CasStore,
    _cas_lock: File,
    ref_name: String,
    bundle: RefBundle,
    required: BTreeSet<[u8; 32]>,
    missing: Vec<[u8; 32]>,
    missing_set: HashSet<[u8; 32]>,
    received: HashSet<[u8; 32]>,
    write_mode: ObjectWriteMode,
    require_verity: bool,
    unverified: bool,
    objs_count: u64,
    bytes_count: u64,
}

impl PushStage {
    /// Validate `ref_name`, verify digest and detached signatures **before** parsing EROFS,
    /// acquire a shared CAS lock, and compute missing object digests.
    pub fn begin(
        policy: &PushPolicy,
        ref_name: String,
        payload: RefPayload,
    ) -> std::result::Result<Self, PushStageError> {
        validate_write_policy(
            policy.unverified,
            policy.require_verity,
            policy.skip_hash,
            policy.verify.is_enabled(),
        )
        .map_err(PushStageError::Invalid)?;
        validate_ref_name(&ref_name).map_err(PushStageError::Invalid)?;

        let write_mode = policy.write_mode();
        let bundle = RefBundle::from_payload_with_verify(payload, write_mode.verify_digest())
            .map_err(PushStageError::VerifyFailed)?;

        if policy.verify.is_enabled() {
            verify::verify_bundle(&policy.verify, &bundle)
                .map_err(PushStageError::VerifyFailed)?;
        }

        let required = collect_objects(&bundle.erofs).map_err(PushStageError::Invalid)?;
        let store = CasStore::open_or_create(&policy.cas).map_err(PushStageError::VerifyFailed)?;
        let cas_lock = store.lock_shared().map_err(PushStageError::VerifyFailed)?;
        let missing = store
            .find_missing_objects(
                &required,
                policy.require_verity,
                policy.verify_existing,
                policy.unverified,
            )
            .map_err(PushStageError::VerifyFailed)?;
        let missing_set: HashSet<[u8; 32]> = missing.iter().copied().collect();
        let received = HashSet::with_capacity(missing_set.len());

        Ok(Self {
            store,
            _cas_lock: cas_lock,
            ref_name,
            bundle,
            required,
            missing,
            missing_set,
            received,
            write_mode,
            require_verity: policy.require_verity,
            unverified: policy.unverified,
            objs_count: 0,
            bytes_count: 0,
        })
    }

    /// Object digests missing from the target CAS.
    pub fn missing(&self) -> &[[u8; 32]] {
        &self.missing
    }

    /// Accept, verify, and store one missing object populated by `write_fn`.
    /// Failed writes do not mark the digest as received so callers may retry.
    pub fn accept_object_with<F>(
        &mut self,
        digest: &[u8; 32],
        write_fn: F,
    ) -> std::result::Result<u64, PushStageError>
    where
        F: FnOnce(&mut dyn Write) -> Result<()>,
    {
        if !self.missing_set.contains(digest) || self.received.contains(digest) {
            return Err(PushStageError::Invalid(anyhow::anyhow!(
                "unexpected or duplicate object {}",
                hex::encode(digest)
            )));
        }
        let mut written = 0u64;
        self.store
            .write_verified_object_with(digest, self.write_mode, |writer| {
                let mut cw = CountingWriter {
                    inner: writer,
                    bytes: 0,
                };
                write_fn(&mut cw)?;
                written = cw.bytes;
                Ok(())
            })
            .map_err(PushStageError::VerifyFailed)?;
        self.received.insert(*digest);
        self.objs_count += 1;
        self.bytes_count += written;
        Ok(written)
    }

    /// Accept, verify, and store one missing object read from `reader`.
    pub fn accept_object_from_reader(
        &mut self,
        digest: &[u8; 32],
        reader: &mut (impl Read + ?Sized),
    ) -> std::result::Result<u64, PushStageError> {
        self.accept_object_with(digest, |writer| {
            io::copy(reader, writer)?;
            Ok(())
        })
    }

    /// Recheck completeness, atomically commit the ref and detached signatures, and release the lock.
    /// Returns `(objects_accepted, bytes_accepted)`.
    pub fn commit(self) -> std::result::Result<(u64, u64), PushStageError> {
        let still_missing = self
            .store
            .find_missing_objects(
                &self.required,
                self.require_verity,
                false,
                self.unverified,
            )
            .map_err(PushStageError::VerifyFailed)?;
        if !still_missing.is_empty() {
            return Err(PushStageError::Invalid(anyhow::anyhow!(
                "{} required objects still missing after upload",
                still_missing.len()
            )));
        }
        self.store
            .commit_ref_and_sidecars(&self.ref_name, &self.bundle, self.write_mode)
            .map_err(PushStageError::VerifyFailed)?;
        Ok((self.objs_count, self.bytes_count))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use composefs::erofs::writer::{
        mkfs_erofs_with_options, ErofsOptions, RedirectMode, ValidatedFileSystem,
    };
    use composefs::tree::{FileSystem, Inode, LeafContent, RegularFile, Stat};
    use fs_verity::{compute_verity_sha256, Sha256HashValue};
    use std::ffi::OsStr;
    use std::io::Cursor;

    fn test_stat(mode: u32) -> Stat {
        let mut s = Stat::uninitialized();
        s.st_mode = mode;
        s
    }

    fn make_test_image(files: &[(&str, &[u8])]) -> (RefBundle, Vec<([u8; 32], Vec<u8>)>) {
        let mut fs = FileSystem::<Sha256HashValue>::new(test_stat(0o755));
        let mut objects = Vec::new();
        for (name, data) in files {
            let digest: [u8; 32] = compute_verity_sha256(data);
            objects.push((digest, data.to_vec()));
            let fid = fs.push_leaf(
                test_stat(0o644),
                LeafContent::Regular(RegularFile::External(digest.into(), data.len() as u64)),
            );
            fs.root.insert(OsStr::new(name), Inode::leaf(fid));
        }
        let validated = ValidatedFileSystem::new(fs).unwrap();
        let erofs = mkfs_erofs_with_options(&validated, &ErofsOptions::composefs(RedirectMode::Cas))
            .into_vec();
        let digest: [u8; 32] = compute_verity_sha256(&erofs);
        let bundle = RefBundle {
            digest,
            erofs,
            sidecars: Vec::new(),
        };
        (bundle, objects)
    }

    #[test]
    fn list_pull_and_push_roundtrip() {
        let src_dir = tempfile::tempdir().unwrap();
        let dst_dir = tempfile::tempdir().unwrap();
        let big = vec![b'x'; 256];
        let (bundle, objects) = make_test_image(&[("payload.bin", &big)]);
        let (digest, data) = &objects[0];

        // Pull happy path + list_served_refs.
        let opts = PullOptions {
            cas: src_dir.path().to_path_buf(),
            image: "app.cfs".to_owned(),
            dest_image: None,
            native_dir: None,
            require_verity: false,
            verify_existing: false,
            unverified: true,
            skip_hash: false,
            verify: VerifyConfig::default(),
        };
        let mut pull = PullSession::begin(&opts, bundle.clone(), Some(bundle.digest)).unwrap();
        assert_eq!(pull.missing(), &[*digest]);
        let n = pull
            .write_object_from_reader(digest, &mut Cursor::new(data))
            .unwrap();
        assert_eq!(n, data.len() as u64);
        let report = pull.commit().unwrap();
        assert_eq!(report.objects_required, 1);
        assert_eq!(report.objects_transferred, 1);
        assert_eq!(report.bytes_transferred, data.len() as u64);

        let listed = list_served_refs(src_dir.path(), None).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].ref_name, "app.cfs");
        assert_eq!(listed[0].erofs_digest, bundle.digest);
        assert!(list_served_refs(src_dir.path(), Some("")).is_err());

        // Pull rejects expected digest mismatch.
        let bad_expected = [0xAA; 32];
        assert!(PullSession::begin(&opts, bundle.clone(), Some(bad_expected)).is_err());

        // Pull rejects missing signature when verification is enabled.
        let mut vopts = opts.clone();
        vopts.verify = VerifyConfig::for_dir(src_dir.path().join("trust"));
        vopts.unverified = false;
        assert!(PullSession::begin(&vopts, bundle.clone(), None).is_err());

        // Push verify-before-parse rejects corrupt EROFS with VerifyFailed.
        let policy = PushPolicy {
            cas: dst_dir.path().to_path_buf(),
            require_verity: false,
            verify_existing: false,
            unverified: true,
            skip_hash: false,
            verify: VerifyConfig::default(),
        };
        let err = PushStage::begin(
            &policy,
            "app.cfs".to_owned(),
            RefPayload {
                erofs_digest: [0x11; 32],
                erofs: b"not-an-erofs".to_vec(),
                sidecars: Vec::new(),
            },
        )
        .err()
        .expect("must reject bad digest before parse");
        assert!(matches!(err, PushStageError::VerifyFailed(_)));

        // Push stage -> reject bad/unexpected -> retry after failed write -> reject incomplete -> commit.
        let mut stage =
            PushStage::begin(&policy, "app.cfs".to_owned(), bundle.clone().into_payload())
                .unwrap();
        assert_eq!(stage.missing(), &[*digest]);

        // Unexpected digest.
        assert!(matches!(
            stage.accept_object_from_reader(&[0x99; 32], &mut Cursor::new(b"bad")),
            Err(PushStageError::Invalid(_))
        ));

        // Corrupt payload fails VerifyFailed and leaves digest retryable.
        assert!(matches!(
            stage.accept_object_from_reader(digest, &mut Cursor::new(b"corrupt")),
            Err(PushStageError::VerifyFailed(_))
        ));

        // Valid retry succeeds; duplicate is rejected.
        let written = stage
            .accept_object_from_reader(digest, &mut Cursor::new(data))
            .unwrap();
        assert_eq!(written, data.len() as u64);
        assert!(matches!(
            stage.accept_object_from_reader(digest, &mut Cursor::new(data)),
            Err(PushStageError::Invalid(_))
        ));
        let (objs, bytes) = stage.commit().unwrap();
        assert_eq!((objs, bytes), (1, data.len() as u64));

        // Incomplete commit rejected when an object is never uploaded.
        let (bundle2, _) = make_test_image(&[("other.bin", &vec![b'z'; 256])]);
        let stage2 =
            PushStage::begin(&policy, "app2.cfs".to_owned(), bundle2.into_payload()).unwrap();
        assert!(matches!(stage2.commit(), Err(PushStageError::Invalid(_))));
    }

    #[test]
    fn format_bytes_and_rate_cover_units_and_zero() {
        assert_eq!(format_bytes_human(0), "0 B");
        assert_eq!(format_bytes_human(512), "512 B");
        assert_eq!(format_bytes_human(2048), "2.0 KiB");
        assert_eq!(format_bytes_human(5 * 1024 * 1024), "5.0 MiB");
        assert_eq!(format_bytes_human(2 * 1024 * 1024 * 1024), "2.00 GiB");

        assert_eq!(format_rate_suffix(0, 1.5), "");
        assert_eq!(format_rate_suffix(1024, 0.0), "");
        assert_eq!(format_rate_suffix(500, 2.0), " (250 B/s)");
        assert_eq!(format_rate_suffix(4096, 2.0), " (2.0 KiB/s)");
        assert_eq!(format_rate_suffix(10 * 1024 * 1024, 2.0), " (5.0 MiB/s)");
    }
}
