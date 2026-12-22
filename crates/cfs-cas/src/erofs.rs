//! EROFS metadata inspection adapters backed by [`composefs::erofs::reader`].

use std::collections::BTreeSet;
use std::ffi::OsStr;

use anyhow::{bail, ensure, Result};
use composefs::fsverity::Sha256HashValue;
use composefs::generic_tree::{Inode, LeafContent};

pub use composefs::erofs::reader::ErofsExternalFile;

/// Target within a mounted composefs image exposed as a host `/opt/<name>` symlink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OptLinkTarget {
    /// Image root itself (declared via `opt/<name> -> ..`, `.`, or `../`).
    MountRoot,
    /// Subdirectory `opt/<name>` inside the mounted image.
    OptSubdir(String),
}

/// Host `/opt/<name>` application link detected from top-level `opt/` in an image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptLinkSpec {
    pub name: String,
    pub target: OptLinkTarget,
}

/// Validate a single safe `/opt/<name>` entry name.
pub fn validate_opt_entry_name(name: &str) -> Result<()> {
    ensure!(!name.is_empty(), "opt entry name cannot be empty");
    ensure!(
        !name.starts_with('.') && name != "." && name != ".." && !name.contains('/'),
        "invalid opt entry name {:?}",
        name
    );
    let mut bytes = name.bytes();
    ensure!(
        bytes.next().is_some_and(|b| b.is_ascii_alphanumeric()),
        "opt entry name {:?} must start with an alphanumeric character",
        name
    );
    ensure!(
        bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')),
        "invalid character in opt entry name {:?}",
        name
    );
    Ok(())
}

/// Inspect a composefs EROFS image and return host `/opt/<name>` links declared under top-level `opt/`.
///
/// Full container/OS rootfs images (top-level `nix/store` and `proc`) are skipped so they stay
/// exclusively under `/mnt`. Only `opt/<name>` subdirectories or relative symlinks to the image
/// root (`..`, `../`, `.`) are returned; absolute container symlinks are ignored.
pub fn detect_opt_links(image: &[u8]) -> Result<Vec<OptLinkSpec>> {
    let fs = composefs::erofs::reader::erofs_to_filesystem::<Sha256HashValue>(image)?;

    let has_nix_store = fs
        .root
        .entries()
        .find(|(n, _)| *n == OsStr::new("nix"))
        .is_some_and(|(_, inode)| match inode {
            Inode::Directory(nix_dir) => nix_dir
                .entries()
                .any(|(n, child)| n == OsStr::new("store") && matches!(child, Inode::Directory(_))),
            _ => false,
        });
    let has_proc = fs
        .root
        .entries()
        .any(|(n, inode)| n == OsStr::new("proc") && matches!(inode, Inode::Directory(_)));
    if has_nix_store && has_proc {
        return Ok(Vec::new());
    }

    let Some((_, Inode::Directory(opt_dir))) = fs
        .root
        .entries()
        .find(|(n, _)| *n == OsStr::new("opt"))
    else {
        return Ok(Vec::new());
    };

    let mut specs = Vec::new();
    for (name_os, inode) in opt_dir.entries() {
        let Some(name) = name_os.to_str() else {
            bail!("non-UTF-8 entry under top-level opt/");
        };
        if name.starts_with('.') {
            continue;
        }
        validate_opt_entry_name(name)?;
        match inode {
            Inode::Directory(_) => specs.push(OptLinkSpec {
                name: name.to_owned(),
                target: OptLinkTarget::OptSubdir(name.to_owned()),
            }),
            Inode::Leaf(id, _) => {
                if let LeafContent::Symlink(raw_target) = &fs.leaf(*id).content {
                    let t = raw_target.to_string_lossy();
                    if matches!(t.as_ref(), ".." | "../" | ".") {
                        specs.push(OptLinkSpec {
                            name: name.to_owned(),
                            target: OptLinkTarget::MountRoot,
                        });
                    }
                }
            }
        }
    }

    Ok(specs)
}

/// Collect all 32-byte `fsverity-sha256-12` CAS object digests referenced by a
/// composefs EROFS image.
pub fn collect_objects(image: &[u8]) -> Result<BTreeSet<[u8; 32]>> {
    let set = composefs::erofs::reader::collect_objects::<Sha256HashValue>(image)?;
    Ok(set.into_iter().map(Into::into).collect())
}

/// Walk the directory tree of a composefs EROFS image and return every external
/// regular-file entry with its path, redirect xattr, digest, size, and mode bits.
pub fn collect_external_files(image: &[u8]) -> Result<Vec<ErofsExternalFile>> {
    Ok(composefs::erofs::reader::collect_external_files(image)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use composefs::erofs::writer::{mkfs_erofs_with_options, ErofsOptions, RedirectMode, ValidatedFileSystem};
    use composefs::generic_tree::{Directory, Leaf, LeafId, Stat};
    use composefs::tree::FileSystem;

    fn st(mode: u32) -> Stat {
        Stat {
            st_mode: mode,
            st_uid: 0,
            st_gid: 0,
            st_mtim_sec: 0,
            st_mtim_nsec: 0,
            xattrs: Default::default(),
        }
    }

    fn build_img(fs: FileSystem<Sha256HashValue>) -> Vec<u8> {
        let validated = ValidatedFileSystem::new(fs).unwrap();
        mkfs_erofs_with_options(&validated, &ErofsOptions::composefs(RedirectMode::Cas)).to_vec()
    }

    #[test]
    fn detects_mount_root_subdir_skips_rootfs_and_ignores_plain() {
        // 1. Flat bundle declaring `opt/cfs -> ..`
        let mut root = Directory::new(st(0o755));
        let mut opt = Directory::new(st(0o755));
        opt.insert(OsStr::new("cfs"), Inode::leaf(LeafId(0)));
        root.insert(OsStr::new("opt"), Inode::Directory(Box::new(opt)));
        let img = build_img(FileSystem {
            root,
            leaves: vec![Leaf {
                stat: st(0o777),
                content: LeafContent::Symlink(OsStr::new("..").into()),
            }],
        });
        assert_eq!(
            detect_opt_links(&img).unwrap(),
            vec![OptLinkSpec {
                name: "cfs".to_owned(),
                target: OptLinkTarget::MountRoot,
            }]
        );

        // 2. Subdir bundle `opt/dmesh/...`
        let mut root = Directory::new(st(0o755));
        let mut opt = Directory::new(st(0o755));
        opt.insert(OsStr::new("dmesh"), Inode::Directory(Box::new(Directory::new(st(0o755)))));
        root.insert(OsStr::new("opt"), Inode::Directory(Box::new(opt)));
        let img = build_img(FileSystem {
            root,
            leaves: Vec::new(),
        });
        assert_eq!(
            detect_opt_links(&img).unwrap(),
            vec![OptLinkSpec {
                name: "dmesh".to_owned(),
                target: OptLinkTarget::OptSubdir("dmesh".to_owned()),
            }]
        );

        // 3. Nix container rootfs (`nix/store` + `proc` + `opt/app -> /nix/store/...`) -> empty
        let mut root = Directory::new(st(0o755));
        let mut nix = Directory::new(st(0o755));
        nix.insert(OsStr::new("store"), Inode::Directory(Box::new(Directory::new(st(0o755)))));
        root.insert(OsStr::new("nix"), Inode::Directory(Box::new(nix)));
        root.insert(OsStr::new("proc"), Inode::Directory(Box::new(Directory::new(st(0o755)))));
        let mut opt = Directory::new(st(0o755));
        opt.insert(OsStr::new("app"), Inode::leaf(LeafId(0)));
        root.insert(OsStr::new("opt"), Inode::Directory(Box::new(opt)));
        let img = build_img(FileSystem {
            root,
            leaves: vec![Leaf {
                stat: st(0o777),
                content: LeafContent::Symlink(OsStr::new("/nix/store/aaaa-app").into()),
            }],
        });
        assert!(detect_opt_links(&img).unwrap().is_empty());

        // 4. Plain image without `opt/` -> empty
        let mut root = Directory::new(st(0o755));
        root.insert(OsStr::new("bin"), Inode::Directory(Box::new(Directory::new(st(0o755)))));
        let img = build_img(FileSystem {
            root,
            leaves: Vec::new(),
        });
        assert!(detect_opt_links(&img).unwrap().is_empty());
    }
}
