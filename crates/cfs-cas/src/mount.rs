//! Verified read-only composefs mount and unmount helpers (`cfs-sync mount` / `umount`).
//!
//! Reads and cryptographically verifies the target EROFS image once via an open
//! file descriptor, then mounts directly using the Linux kernel new mount API
//! (`fsopen`/`fsconfig`/`fsmount`/`move_mount`), with automatic fallback for
//! pre-6.15 detached-mount kernels and `< 6.12` kernels (`exec mount.composefs`).

use std::fs;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use anyhow::{ensure, Context, Result};
use rustix::fs::{open, Mode, OFlags, CWD};
use rustix::io::Errno;
use rustix::mount::{
    fsconfig_create, fsconfig_set_fd, fsconfig_set_flag, fsconfig_set_string, fsmount, fsopen,
    move_mount, unmount, FsMountFlags, FsOpenFlags, MountAttrFlags, MoveMountFlags, UnmountFlags,
};

use crate::store::{CasStore, RefBundle};
use crate::verify::{verify_bundle, VerifyConfig};

/// Options controlling `mount_image` / `prepare_verified_mount`.
#[derive(Debug, Clone)]
pub struct MountOptions {
    pub cas: PathBuf,
    pub name: String,
    pub mountpoint: Option<PathBuf>,
    pub restricted: bool,
    pub require_verity: bool,
    pub verify: VerifyConfig,
}

/// Summary returned after attaching a composefs mount.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountReport {
    pub ref_name: String,
    pub erofs_digest: String,
    pub basedir: PathBuf,
    pub mountpoint: PathBuf,
}

/// Verified handles and paths ready to pass to the kernel mount API.
#[derive(Debug)]
pub struct VerifiedMountPlan {
    pub stem: String,
    pub resolved_ref: String,
    pub image_path: PathBuf,
    pub image_fd: OwnedFd,
    pub basedir: PathBuf,
    pub basedir_fd: OwnedFd,
    pub mountpoint: PathBuf,
    pub require_verity: bool,
    pub erofs_digest: String,
}

/// Validate a composefs image name (`app`, `app.cfs`, `app.composefs`) for mount/umount.
/// Returns the short stem (without `.cfs` / `.composefs`).
pub fn validate_mount_name(raw: &str) -> Result<String> {
    let stem = raw
        .strip_suffix(".cfs")
        .or_else(|| raw.strip_suffix(".composefs"))
        .unwrap_or(raw);
    ensure!(!stem.is_empty(), "invalid image name: {:?}", raw);
    ensure!(!stem.contains(".."), "invalid image name: {:?}", raw);
    let mut bytes = stem.bytes();
    ensure!(
        bytes.next().is_some_and(|b| b.is_ascii_alphanumeric()),
        "invalid image name: {:?}",
        raw
    );
    ensure!(
        bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')),
        "invalid image name: {:?}",
        raw
    );
    Ok(stem.to_owned())
}

/// Validate an explicit mountpoint or `.basedir` directory path.
pub fn validate_mountpoint(path: &Path) -> Result<PathBuf> {
    ensure!(
        path.is_absolute(),
        "mountpoint must be an absolute path: {:?}",
        path
    );
    let s = path
        .to_str()
        .with_context(|| format!("path is not valid UTF-8: {:?}", path))?;
    ensure!(!s.is_empty(), "mountpoint path cannot be empty");
    ensure!(
        !path
            .components()
            .any(|c| matches!(c, Component::ParentDir)),
        "invalid mountpoint (contains '..'): {:?}",
        path
    );
    ensure!(
        !s.chars()
            .any(|c| c == ',' || c == '\0' || c.is_whitespace() || c.is_control()),
        "invalid mountpoint (contains forbidden character): {:?}",
        path
    );
    Ok(path.to_path_buf())
}

/// Resolve the data `basedir` for a bundle from its optional `.basedir` sidecar,
/// defaulting to `<cas>/objects`.
pub fn resolve_basedir(cas_root: &Path, bundle: &RefBundle) -> Result<PathBuf> {
    if let Some(sc) = bundle.sidecars.iter().find(|s| s.suffix == ".basedir") {
        let raw = std::str::from_utf8(&sc.data)
            .context(".basedir sidecar is not valid UTF-8")?;
        let trimmed = raw.strip_suffix('\n').unwrap_or(raw);
        let trimmed = trimmed.strip_suffix('\r').unwrap_or(trimmed);
        ensure!(!trimmed.is_empty(), ".basedir sidecar is empty");
        ensure!(
            !trimmed
                .chars()
                .any(|c| c == ',' || c == '\0' || c.is_whitespace() || c.is_control()),
            "unsafe .basedir path: {:?}",
            trimmed
        );
        let p = Path::new(trimmed);
        ensure!(p.is_absolute(), "invalid non-absolute .basedir path: {:?}", trimmed);
        ensure!(
            !p.components().any(|c| matches!(c, Component::ParentDir)),
            "unsafe .basedir path (contains '..'): {:?}",
            trimmed
        );
        ensure!(p.is_dir(), ".basedir directory missing: {:?}", p);
        return Ok(p.to_path_buf());
    }
    let objects = cas_root.join("objects");
    ensure!(objects.is_dir(), "CAS objects directory missing: {:?}", objects);
    Ok(objects)
}

/// Open, validate, and verify signatures on a composefs ref without creating
/// the target mountpoint or issuing mount syscalls.
pub fn prepare_verified_mount(opts: &MountOptions) -> Result<VerifiedMountPlan> {
    let stem = validate_mount_name(&opts.name)?;
    if opts.restricted {
        ensure!(
            opts.mountpoint.is_none(),
            "custom mountpoint is disallowed with --restricted"
        );
        ensure!(
            opts.require_verity,
            "fs-verity cannot be disabled with --restricted"
        );
        ensure!(
            opts.verify.is_enabled(),
            "signature verification cannot be disabled with --restricted"
        );
    }

    let mountpoint = match &opts.mountpoint {
        Some(mp) => validate_mountpoint(mp)?,
        None => PathBuf::from("/mnt").join(&stem),
    };

    let store = CasStore::open_existing(&opts.cas)?;
    let (resolved_ref, image_path, image_file, bundle) = store
        .open_ref_bundle(&opts.name)?
        .with_context(|| {
            format!(
                "composefs ref {:?} not found under {:?}/images/refs",
                opts.name,
                store.root()
            )
        })?;

    if opts.verify.is_enabled() {
        verify_bundle(&opts.verify, &resolved_ref, &bundle, Some(store.root()))?;
    }

    let basedir = resolve_basedir(store.root(), &bundle)?;
    let basedir_fd = open(
        &basedir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening basedir {:?}", basedir))?;

    Ok(VerifiedMountPlan {
        stem,
        resolved_ref,
        image_path,
        image_fd: OwnedFd::from(image_file),
        basedir,
        basedir_fd,
        mountpoint,
        require_verity: opts.require_verity,
        erofs_digest: hex::encode(bundle.digest),
    })
}

/// Resolve and validate an `umount` target (short ref name -> `/mnt/<name>`,
/// or absolute path when not `--restricted`).
pub fn resolve_umount_target(target: &str, restricted: bool) -> Result<PathBuf> {
    if restricted || !target.starts_with('/') {
        let stem = validate_mount_name(target)?;
        Ok(PathBuf::from("/mnt").join(stem))
    } else {
        validate_mountpoint(Path::new(target))
    }
}

struct FsHandle {
    fd: OwnedFd,
}

impl FsHandle {
    fn open(fstype: &str) -> std::result::Result<Self, Errno> {
        let fd = fsopen(fstype, FsOpenFlags::FSOPEN_CLOEXEC)?;
        Ok(Self { fd })
    }

    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    fn read_diagnostics(&self) -> String {
        let mut out = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            match rustix::io::read(&self.fd, &mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let msg = String::from_utf8_lossy(&buf[..n]);
                    let trimmed = msg.trim();
                    if !trimmed.is_empty() {
                        out.push(trimmed.to_owned());
                    }
                }
            }
        }
        out.join("; ")
    }

    fn error(&self, ctx: &str, err: Errno) -> anyhow::Error {
        let diag = self.read_diagnostics();
        if diag.is_empty() {
            anyhow::Error::new(err).context(ctx.to_owned())
        } else {
            anyhow::Error::new(err).context(format!("{ctx}: {diag}"))
        }
    }

    fn set_flag(&self, key: &str) -> Result<()> {
        fsconfig_set_flag(self.as_fd(), key)
            .map_err(|e| self.error(&format!("setting mount flag {key:?}"), e))
    }

    fn set_string(&self, key: &str, val: &str) -> Result<()> {
        fsconfig_set_string(self.as_fd(), key, val)
            .map_err(|e| self.error(&format!("setting mount option {key:?}={val:?}"), e))
    }
}

struct TmpMount {
    dir: tempfile::TempDir,
    fd: OwnedFd,
}

impl TmpMount {
    fn mount(mnt_fd: OwnedFd) -> Result<Self> {
        let dir = tempfile::TempDir::new().context("creating temporary erofs mount directory")?;
        move_mount(
            mnt_fd.as_fd(),
            "",
            CWD,
            dir.path(),
            MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH,
        )
        .context("attaching temporary erofs mount for pre-6.15 overlayfs")?;
        let fd = open(
            dir.path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .context("opening temporary erofs mount directory")?;
        Ok(Self { dir, fd })
    }
}

impl Drop for TmpMount {
    fn drop(&mut self) {
        let _ = unmount(self.dir.path(), UnmountFlags::DETACH);
    }
}

fn configure_overlay_common(ovl: &FsHandle, stem: &str, require_verity: bool) -> Result<()> {
    ovl.set_string("source", &format!("composefs:{stem}"))?;
    ovl.set_string("metacopy", "on")?;
    ovl.set_string("redirect_dir", "on")?;
    if require_verity {
        ovl.set_string("verity", "require")?;
    }
    Ok(())
}

fn mount_overlay(
    erofs_mnt: OwnedFd,
    basedir_fd: BorrowedFd<'_>,
    stem: &str,
    require_verity: bool,
) -> Result<OwnedFd> {
    let ovl = FsHandle::open("overlay").map_err(|e| anyhow::Error::new(e).context("fsopen(overlay)"))?;
    configure_overlay_common(&ovl, stem, require_verity)?;

    let attach_detached = fsconfig_set_fd(ovl.as_fd(), "lowerdir+", erofs_mnt.as_fd())
        .and_then(|()| fsconfig_set_fd(ovl.as_fd(), "datadir+", basedir_fd));

    match attach_detached {
        Ok(()) => {
            fsconfig_create(ovl.as_fd()).map_err(|e| ovl.error("creating overlay mount", e))?;
            let mnt = fsmount(
                ovl.as_fd(),
                FsMountFlags::FSMOUNT_CLOEXEC,
                MountAttrFlags::MOUNT_ATTR_RDONLY,
            )
            .map_err(|e| ovl.error("fsmount(overlay)", e))?;
            Ok(mnt)
        }
        Err(Errno::INVAL | Errno::NOSYS | Errno::OPNOTSUPP | Errno::XDEV) => {
            drop(ovl);
            let tmp_erofs = TmpMount::mount(erofs_mnt)?;
            let ovl = FsHandle::open("overlay")
                .map_err(|e| anyhow::Error::new(e).context("fsopen(overlay)"))?;
            configure_overlay_common(&ovl, stem, require_verity)?;
            let lowerdir = format!(
                "/proc/self/fd/{}::/proc/self/fd/{}",
                tmp_erofs.fd.as_raw_fd(),
                basedir_fd.as_raw_fd()
            );
            ovl.set_string("lowerdir", &lowerdir)?;
            fsconfig_create(ovl.as_fd()).map_err(|e| ovl.error("creating overlay mount", e))?;
            let mnt = fsmount(
                ovl.as_fd(),
                FsMountFlags::FSMOUNT_CLOEXEC,
                MountAttrFlags::MOUNT_ATTR_RDONLY,
            )
            .map_err(|e| ovl.error("fsmount(overlay)", e))?;
            drop(tmp_erofs);
            Ok(mnt)
        }
        Err(e) => Err(ovl.error("attaching overlay lowerdir+/datadir+", e)),
    }
}

fn ensure_and_move_mount(mnt_fd: OwnedFd, mountpoint: &Path) -> Result<PathBuf> {
    fs::create_dir_all(mountpoint)
        .with_context(|| format!("creating mountpoint {:?}", mountpoint))?;
    let canon = mountpoint
        .canonicalize()
        .with_context(|| format!("canonicalizing mountpoint {:?}", mountpoint))?;
    move_mount(
        mnt_fd.as_fd(),
        "",
        CWD,
        &canon,
        MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH,
    )
    .with_context(|| format!("attaching composefs mount at {:?}", canon))?;
    Ok(canon)
}

fn exec_mount_composefs(plan: &VerifiedMountPlan) -> Result<MountReport> {
    let basedir_str = plan
        .basedir
        .to_str()
        .with_context(|| format!("basedir is not valid UTF-8: {:?}", plan.basedir))?;
    ensure!(
        !basedir_str.contains([',', '\n', '\r', '\0']),
        "basedir contains unsafe mount option character: {:?}",
        plan.basedir
    );
    fs::create_dir_all(&plan.mountpoint)
        .with_context(|| format!("creating mountpoint {:?}", plan.mountpoint))?;
    let opts_str = if plan.require_verity {
        format!("basedir={basedir_str},verity=require")
    } else {
        format!("basedir={basedir_str}")
    };
    let err = Command::new("mount.composefs")
        .arg("-o")
        .arg(&opts_str)
        .arg(&plan.image_path)
        .arg(&plan.mountpoint)
        .exec();
    Err(anyhow::Error::new(err).context(format!(
        "kernel lacked direct file-backed erofs mount and executing `mount.composefs -o {opts_str}` failed"
    )))
}

/// Verify and mount a composefs image read-only.
pub fn mount_image(opts: &MountOptions) -> Result<MountReport> {
    let plan = prepare_verified_mount(opts)?;

    let erofs = match FsHandle::open("erofs") {
        Ok(h) => h,
        Err(Errno::NOSYS) => return exec_mount_composefs(&plan),
        Err(e) => return Err(anyhow::Error::new(e).context("fsopen(erofs)")),
    };
    erofs.set_flag("ro")?;
    let proc_img = format!("/proc/self/fd/{}", plan.image_fd.as_raw_fd());
    erofs.set_string("source", &proc_img)?;

    match fsconfig_create(erofs.as_fd()) {
        Ok(()) => {}
        Err(Errno::NOTBLK | Errno::INVAL) => {
            drop(erofs);
            return exec_mount_composefs(&plan);
        }
        Err(e) => return Err(erofs.error("creating erofs mount", e)),
    }

    let erofs_mnt = fsmount(
        erofs.as_fd(),
        FsMountFlags::FSMOUNT_CLOEXEC,
        MountAttrFlags::empty(),
    )
    .map_err(|e| erofs.error("fsmount(erofs)", e))?;
    drop(erofs);

    let ovl_mnt = mount_overlay(
        erofs_mnt,
        plan.basedir_fd.as_fd(),
        &plan.stem,
        plan.require_verity,
    )?;
    let canon_mp = ensure_and_move_mount(ovl_mnt, &plan.mountpoint)?;

    Ok(MountReport {
        ref_name: plan.resolved_ref,
        erofs_digest: plan.erofs_digest,
        basedir: plan.basedir,
        mountpoint: canon_mp,
    })
}

/// Unmount a composefs mountpoint by ref name (`/mnt/<name>`) or validated path.
pub fn umount_image(target: &str, restricted: bool, lazy: bool) -> Result<PathBuf> {
    let mp = resolve_umount_target(target, restricted)?;
    let flags = if lazy {
        UnmountFlags::DETACH
    } else {
        UnmountFlags::empty()
    };
    unmount(&mp, flags).with_context(|| format!("unmounting {:?}", mp))?;
    Ok(mp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Sidecar;
    use crate::sign::{sign_ref_in_cas, SignOptions};
    use crate::verity::compute_verity;
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;

    #[test]
    fn validate_mount_name_accepts_and_rejects() {
        assert_eq!(validate_mount_name("app").unwrap(), "app");
        assert_eq!(validate_mount_name("app.cfs").unwrap(), "app");
        assert_eq!(validate_mount_name("app.composefs").unwrap(), "app");
        assert_eq!(validate_mount_name("my_app-1.2").unwrap(), "my_app-1.2");

        for bad in [
            "",
            ".cfs",
            ".composefs",
            "../app",
            "a/b",
            "-app",
            ".hidden",
            "a..b",
            "app name",
            "app,opt",
        ] {
            assert!(
                validate_mount_name(bad).is_err(),
                "expected validate_mount_name({bad:?}) to fail"
            );
        }
    }

    #[test]
    fn validate_mountpoint_checks_path_safety() {
        assert_eq!(
            validate_mountpoint(Path::new("/mnt/app")).unwrap(),
            PathBuf::from("/mnt/app")
        );
        assert_eq!(
            validate_mountpoint(Path::new("/opt/my-app")).unwrap(),
            PathBuf::from("/opt/my-app")
        );

        for bad in ["mnt/app", "/mnt/../etc", "/mnt/a,b", "/mnt/a b", "/mnt/a\nb"] {
            assert!(
                validate_mountpoint(Path::new(bad)).is_err(),
                "expected validate_mountpoint({bad:?}) to fail"
            );
        }
    }

    #[test]
    fn resolve_basedir_default_and_sidecar() {
        let tmp = tempfile::tempdir().unwrap();
        let cas = tmp.path();
        let objects = cas.join("objects");
        fs::create_dir_all(&objects).unwrap();

        let custom_dir = tmp.path().join("native-root");
        fs::create_dir_all(&custom_dir).unwrap();

        let empty_bundle = RefBundle {
            digest: [0u8; 32],
            erofs: Vec::new(),
            sidecars: Vec::new(),
        };
        assert_eq!(resolve_basedir(cas, &empty_bundle).unwrap(), objects);

        let crlf_bundle = RefBundle {
            digest: [0u8; 32],
            erofs: Vec::new(),
            sidecars: vec![Sidecar {
                suffix: ".basedir".to_owned(),
                data: format!("{}\r\n", custom_dir.display()).into_bytes(),
            }],
        };
        assert_eq!(resolve_basedir(cas, &crlf_bundle).unwrap(), custom_dir);

        let missing_dir = tmp.path().join("does-not-exist");
        let missing_bundle = RefBundle {
            digest: [0u8; 32],
            erofs: Vec::new(),
            sidecars: vec![Sidecar {
                suffix: ".basedir".to_owned(),
                data: format!("{}\n", missing_dir.display()).into_bytes(),
            }],
        };
        assert!(resolve_basedir(cas, &missing_bundle).is_err());

        for bad in [
            b"relative/dir\n".as_slice(),
            b"/tmp/../etc\n".as_slice(),
            b"/tmp/a,b\n".as_slice(),
            b"/tmp/a b\n".as_slice(),
            b"/tmp/a\n/tmp/b\n".as_slice(),
        ] {
            let b = RefBundle {
                digest: [0u8; 32],
                erofs: Vec::new(),
                sidecars: vec![Sidecar {
                    suffix: ".basedir".to_owned(),
                    data: bad.to_vec(),
                }],
            };
            assert!(
                resolve_basedir(cas, &b).is_err(),
                "expected resolve_basedir to reject {:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn resolve_umount_target_checks_restricted_and_unrestricted() {
        assert_eq!(
            resolve_umount_target("app", true).unwrap(),
            PathBuf::from("/mnt/app")
        );
        assert_eq!(
            resolve_umount_target("app.cfs", true).unwrap(),
            PathBuf::from("/mnt/app")
        );
        assert!(resolve_umount_target("/opt/app", true).is_err());
        assert!(resolve_umount_target("../bad", true).is_err());

        assert_eq!(
            resolve_umount_target("app", false).unwrap(),
            PathBuf::from("/mnt/app")
        );
        assert_eq!(
            resolve_umount_target("/opt/app", false).unwrap(),
            PathBuf::from("/opt/app")
        );
        assert!(resolve_umount_target("rel/path", false).is_err());
        assert!(resolve_umount_target("/opt/../etc", false).is_err());
    }

    #[test]
    fn prepare_verified_mount_verifies_and_enforces_restricted() {
        let tmp = tempfile::tempdir().unwrap();
        let cas = tmp.path().join("cas");
        let objects = cas.join("objects");
        let images = cas.join("images");
        let refs = images.join("refs");
        fs::create_dir_all(&objects).unwrap();
        fs::create_dir_all(&refs).unwrap();

        let fake_erofs = b"fake-erofs-payload-for-prepare-test".to_vec();
        let digest = compute_verity(&fake_erofs);
        let hex_digest = hex::encode(digest);
        fs::write(images.join(&hex_digest), &fake_erofs).unwrap();
        std::os::unix::fs::symlink(format!("../{hex_digest}"), refs.join("app.cfs")).unwrap();

        let custom_basedir = tmp.path().join("native-basedir");
        fs::create_dir_all(&custom_basedir).unwrap();
        fs::write(
            refs.join("app.cfs.basedir"),
            format!("{}\n", custom_basedir.display()),
        )
        .unwrap();

        let signing = SigningKey::generate(&mut OsRng);
        let key_path = tmp.path().join("builder.key");
        let pub_path = tmp.path().join("builder.pub");
        fs::write(&key_path, signing.to_bytes()).unwrap();
        let pub_b64 = base64::engine::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            signing.verifying_key().to_bytes(),
        );
        fs::write(&pub_path, &pub_b64).unwrap();

        sign_ref_in_cas(
            &cas,
            "app.cfs",
            &SignOptions {
                ed25519_key: Some(key_path),
                ..Default::default()
            },
        )
        .unwrap();

        let verify_ok = VerifyConfig {
            pub_key_b64: Some(pub_path.to_string_lossy().into_owned()),
            ..Default::default()
        };

        let plan = prepare_verified_mount(&MountOptions {
            cas: cas.clone(),
            name: "app".to_owned(),
            mountpoint: Some(tmp.path().join("mnt-ok")),
            restricted: false,
            require_verity: true,
            verify: verify_ok.clone(),
        })
        .unwrap();
        assert_eq!(plan.stem, "app");
        assert_eq!(plan.resolved_ref, "app.cfs");
        assert_eq!(plan.basedir, custom_basedir);
        assert_eq!(plan.erofs_digest, hex_digest);
        assert!(
            !plan.mountpoint.exists(),
            "prepare_verified_mount should not eagerly create mountpoint"
        );

        let wrong_signing = SigningKey::generate(&mut OsRng);
        let wrong_pub_b64 = base64::engine::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            wrong_signing.verifying_key().to_bytes(),
        );
        let uncreated_mnt = tmp.path().join("mnt-bad");
        assert!(prepare_verified_mount(&MountOptions {
            cas: cas.clone(),
            name: "app".to_owned(),
            mountpoint: Some(uncreated_mnt.clone()),
            restricted: false,
            require_verity: true,
            verify: VerifyConfig {
                pub_key_b64: Some(wrong_pub_b64),
                ..Default::default()
            },
        })
        .is_err());
        assert!(!uncreated_mnt.exists());

        // --restricted checks
        assert!(prepare_verified_mount(&MountOptions {
            cas: cas.clone(),
            name: "app".to_owned(),
            mountpoint: Some(tmp.path().join("custom")),
            restricted: true,
            require_verity: true,
            verify: verify_ok.clone(),
        })
        .is_err());
        assert!(prepare_verified_mount(&MountOptions {
            cas: cas.clone(),
            name: "app".to_owned(),
            mountpoint: None,
            restricted: true,
            require_verity: false,
            verify: verify_ok,
        })
        .is_err());
        assert!(prepare_verified_mount(&MountOptions {
            cas,
            name: "app".to_owned(),
            mountpoint: None,
            restricted: true,
            require_verity: true,
            verify: VerifyConfig::default(),
        })
        .is_err());
    }
}
