//! Tests for hardlink-checkout- and EROFS-anchor-aware garbage collection.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use composefs::erofs::reader::collect_objects;
use composefs::fsverity::{FsVerityHashValue, Sha256HashValue};
use nix_composefs::build::{build, build_source_dir, BuildMode, BuildOptions};
use nix_composefs::gc::{gc, GcOptions};
use nix_composefs::store::StorePath;

fn write(path: &Path, content: &[u8]) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

fn list_object_files(cas: &Path) -> HashSet<PathBuf> {
    let mut out = HashSet::new();
    let objects_dir = cas.join("objects");
    if !objects_dir.is_dir() {
        return out;
    }
    for subdir in std::fs::read_dir(&objects_dir).unwrap() {
        let subdir = subdir.unwrap();
        if !subdir.file_type().unwrap().is_dir() {
            continue;
        }
        for entry in std::fs::read_dir(subdir.path()).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_file() {
                out.insert(entry.path());
            }
        }
    }
    out
}

fn image_backing_objects(image_path: &Path) -> HashSet<Sha256HashValue> {
    let bytes = std::fs::read(image_path).unwrap();
    collect_objects::<Sha256HashValue>(&bytes).unwrap()
}

fn image_object_id(cas: &Path, image_ref: &str) -> Sha256HashValue {
    let link = std::fs::read_link(cas.join("images/refs").join(image_ref)).unwrap();
    let hex = link.file_name().unwrap().to_str().unwrap();
    Sha256HashValue::from_hex(hex).unwrap()
}

fn object_path(cas: &Path, id: &Sha256HashValue) -> PathBuf {
    cas.join("objects").join(id.to_object_pathname())
}

#[test]
fn gc_keeps_referenced_and_removes_unreferenced_single_link_objects() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let store = root.join("store");
    let cas = root.join("cas");

    let entry_a = "g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-alpha";
    let entry_b = "h2w7hy3qh2w7hy3qh2w7hy3qh2w7hy3q-beta";
    write(&store.join(entry_a).join("bin/a"), &[0x11; 4096]);
    write(&store.join(entry_b).join("bin/b"), &[0x22; 4096]);

    build(
        &[StorePath::parse(entry_a).unwrap()],
        &BuildOptions {
            store: store.clone(),
            cas: cas.clone(),
            image: "image-a".into(),
            threads: 1,
            mode: BuildMode::Copy,
            native_redirects: false,
            verify_existing: false,
            ..Default::default()
        },
    )
    .unwrap();

    build(
        &[StorePath::parse(entry_b).unwrap()],
        &BuildOptions {
            store,
            cas: cas.clone(),
            image: "image-b".into(),
            threads: 1,
            mode: BuildMode::Copy,
            native_redirects: false,
            verify_existing: false,
            ..Default::default()
        },
    )
    .unwrap();

    assert!(!cas.join("meta.json").exists());

    let id_a = image_object_id(&cas, "image-a");
    let id_b = image_object_id(&cas, "image-b");
    let objs_a = image_backing_objects(&cas.join("images/refs/image-a"));
    let objs_b = image_backing_objects(&cas.join("images/refs/image-b"));
    assert_eq!(objs_a.len(), 1);
    assert_eq!(objs_b.len(), 1);
    let file_a = objs_a.into_iter().next().unwrap();
    let file_b = objs_b.into_iter().next().unwrap();

    // Unanchor image-b.
    std::fs::remove_file(cas.join("images/refs/image-b")).unwrap();

    let dry = gc(&GcOptions {
        cas: cas.clone(),
        dry_run: true,
    })
    .unwrap();
    assert_eq!(dry.objects_reachable, 2);
    assert_eq!(dry.objects_removed, 2);
    assert_eq!(dry.images_pruned, 1);
    assert!(object_path(&cas, &id_b).exists());
    assert!(object_path(&cas, &file_b).exists());
    assert!(cas.join("images").join(id_b.to_hex()).is_symlink());

    let real = gc(&GcOptions {
        cas: cas.clone(),
        dry_run: false,
    })
    .unwrap();
    assert_eq!(real, dry);
    assert!(object_path(&cas, &id_a).exists());
    assert!(object_path(&cas, &file_a).exists());
    assert!(!object_path(&cas, &id_b).exists());
    assert!(!object_path(&cas, &file_b).exists());
    assert!(!cas.join("images").join(id_b.to_hex()).exists());
}

#[test]
fn gc_preserves_hardlinked_checked_out_files_until_unlinked() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let store = root.join("store");
    let cas = root.join("cas");

    let entry = "g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-bundle";
    write(&store.join(entry).join("bin/keep"), &[0x33; 4096]);
    write(&store.join(entry).join("bin/drop"), &[0x44; 4096]);

    build(
        &[StorePath::parse(entry).unwrap()],
        &BuildOptions {
            store,
            cas: cas.clone(),
            image: "system.composefs".into(),
            threads: 1,
            mode: BuildMode::Copy,
            native_redirects: false,
            verify_existing: false,
            ..Default::default()
        },
    )
    .unwrap();

    let image_id = image_object_id(&cas, "system.composefs");
    let mut backing: Vec<PathBuf> = image_backing_objects(&cas.join("images/refs/system.composefs"))
        .into_iter()
        .map(|id| object_path(&cas, &id))
        .collect();
    backing.sort();
    assert_eq!(backing.len(), 2);

    // Unanchor the EROFS image ref, and check out one backing object via hardlink.
    std::fs::remove_file(cas.join("images/refs/system.composefs")).unwrap();
    let extracted_dir = root.join("checkout");
    std::fs::create_dir_all(&extracted_dir).unwrap();
    let extracted_file = extracted_dir.join("app");
    std::fs::hard_link(&backing[0], &extracted_file).unwrap();

    let first = gc(&GcOptions {
        cas: cas.clone(),
        dry_run: false,
    })
    .unwrap();
    assert_eq!(first.objects_hardlinked_kept, 1);
    assert_eq!(first.hardlinked_bytes, 4096);
    assert_eq!(first.objects_removed, 2);
    assert_eq!(first.images_pruned, 1);
    assert!(backing[0].exists(), "checked-out hardlinked object must survive GC");
    assert!(!backing[1].exists(), "unlinked object must be removed");
    assert!(!object_path(&cas, &image_id).exists());
    assert!(!cas.join("images").join(image_id.to_hex()).exists());

    // Dropping the external hardlink lets GC collect the object.
    std::fs::remove_file(&extracted_file).unwrap();
    let second = gc(&GcOptions {
        cas: cas.clone(),
        dry_run: false,
    })
    .unwrap();
    assert_eq!(second.objects_hardlinked_kept, 0);
    assert_eq!(second.objects_removed, 1);
    assert!(list_object_files(&cas).is_empty());
}

#[test]
fn gc_tolerates_sig_sidecars_and_optional_meta_json() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let store = root.join("store");
    let cas = root.join("cas");

    let entry_a = "g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-fw";
    let entry_b = "h2w7hy3qh2w7hy3qh2w7hy3qh2w7hy3q-old";
    write(&store.join(entry_a).join("lib/fw.bin"), &[0x77; 4096]);
    write(&store.join(entry_b).join("lib/old.bin"), &[0x88; 4096]);

    build(
        &[StorePath::parse(entry_a).unwrap()],
        &BuildOptions {
            store: store.clone(),
            cas: cas.clone(),
            image: "fw.cfs".into(),
            threads: 1,
            mode: BuildMode::Copy,
            native_redirects: false,
            verify_existing: false,
            ..Default::default()
        },
    )
    .unwrap();

    build(
        &[StorePath::parse(entry_b).unwrap()],
        &BuildOptions {
            store,
            cas: cas.clone(),
            image: "old.cfs".into(),
            threads: 1,
            mode: BuildMode::Copy,
            native_redirects: false,
            verify_existing: false,
            ..Default::default()
        },
    )
    .unwrap();

    let sig_file = cas.join("images/refs/fw.cfs.sig");
    let keyed_sig_file = cas.join("images/refs/fw.cfs.0123456789abcdef.sig");
    std::fs::write(&sig_file, b"sig").unwrap();
    std::fs::write(&keyed_sig_file, b"keyedsig").unwrap();

    // Keeps anchored fw.cfs + detached signature files while pruning unanchored old.cfs.
    std::fs::remove_file(cas.join("images/refs/old.cfs")).unwrap();
    let first = gc(&GcOptions {
        cas: cas.clone(),
        dry_run: false,
    })
    .unwrap();
    assert_eq!(first.objects_reachable, 2);
    assert_eq!(first.objects_removed, 2);
    assert_eq!(first.images_pruned, 1);
    assert!(sig_file.exists());
    assert!(keyed_sig_file.exists());
}

#[test]
fn gc_prunes_unanchored_direct_native_images() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let cas = root.join("cas");
    let src_a = root.join("src-a");
    let src_b = root.join("src-b");

    write(&src_a.join("bin/a"), &[0x11; 4096]);
    write(&src_b.join("bin/b"), &[0x22; 4096]);

    build_source_dir(
        &src_a,
        &BuildOptions {
            store: "/nix/store".into(),
            cas: cas.clone(),
            image: "native-a.cfs".into(),
            threads: 1,
            mode: BuildMode::Direct,
            native_redirects: true,
            verify_existing: false,
            ..Default::default()
        },
    )
    .unwrap();
    build_source_dir(
        &src_b,
        &BuildOptions {
            store: "/nix/store".into(),
            cas: cas.clone(),
            image: "native-b.cfs".into(),
            threads: 1,
            mode: BuildMode::Direct,
            native_redirects: true,
            verify_existing: false,
            ..Default::default()
        },
    )
    .unwrap();

    assert!(list_object_files(&cas).is_empty());
    let id_a = image_object_id(&cas, "native-a.cfs");
    let id_b = image_object_id(&cas, "native-b.cfs");
    let img_a = cas.join("images").join(id_a.to_hex());
    let img_b = cas.join("images").join(id_b.to_hex());
    assert!(img_a.is_file() && !std::fs::symlink_metadata(&img_a).unwrap().file_type().is_symlink());
    assert!(img_b.is_file() && !std::fs::symlink_metadata(&img_b).unwrap().file_type().is_symlink());

    std::fs::remove_file(cas.join("images/refs/native-b.cfs")).unwrap();
    let dry = gc(&GcOptions {
        cas: cas.clone(),
        dry_run: true,
    })
    .unwrap();
    assert_eq!(dry.images_pruned, 1);
    assert_eq!(dry.objects_removed, 0);
    assert!(img_a.exists());
    assert!(img_b.exists());

    let real = gc(&GcOptions {
        cas: cas.clone(),
        dry_run: false,
    })
    .unwrap();
    assert_eq!(real, dry);
    assert!(img_a.exists());
    assert!(!img_b.exists());
    assert!(list_object_files(&cas).is_empty());
}

#[test]
fn gc_refuses_non_empty_streams_refs() {
    let td = tempfile::tempdir().unwrap();
    let cas = td.path().join("cas");
    let unreferenced_obj = cas.join("objects/ab").join("cd".repeat(31));
    std::fs::create_dir_all(unreferenced_obj.parent().unwrap()).unwrap();
    std::fs::write(&unreferenced_obj, b"keep-me").unwrap();

    let streams_refs = cas.join("streams/refs");
    std::fs::create_dir_all(&streams_refs).unwrap();
    std::fs::write(streams_refs.join("foo"), b"foreign-stream-ref").unwrap();

    let err = gc(&GcOptions {
        cas,
        dry_run: false,
    })
    .unwrap_err();
    assert!(
        err.to_string().contains("streams/refs"),
        "unexpected error: {err:#}"
    );
    assert!(unreferenced_obj.exists());
}

#[test]
fn gc_preserves_slotted_versions_and_prunes_after_promote() {
    use cfs_cas::slots::{
        parse_app_ref, promote_active, stage_next_slot, switch_to_next, SlotActionOptions,
        SlotPromoteOptions,
    };
    use cfs_cas::verify::VerifyConfig;

    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let store = root.join("store");
    let cas = root.join("cas");

    let entry_v1 = "a1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-ssh-mesh-v1";
    let entry_v2 = "b2w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-ssh-mesh-v2";
    write(&store.join(entry_v1).join("bin/mesh"), &[0x31; 8192]);
    write(&store.join(entry_v2).join("bin/mesh"), &[0x32; 8192]);

    build(
        &[StorePath::parse(entry_v1).unwrap()],
        &BuildOptions {
            store: store.clone(),
            cas: cas.clone(),
            image: "costinm/ssh-mesh/ssh-mesh-1.cfs".into(),
            threads: 1,
            mode: BuildMode::Copy,
            native_redirects: false,
            verify_existing: false,
            ..Default::default()
        },
    )
    .unwrap();
    build(
        &[StorePath::parse(entry_v2).unwrap()],
        &BuildOptions {
            store,
            cas: cas.clone(),
            image: "costinm/ssh-mesh/ssh-mesh-2.cfs".into(),
            threads: 1,
            mode: BuildMode::Copy,
            native_redirects: false,
            verify_existing: false,
            ..Default::default()
        },
    )
    .unwrap();

    let app = parse_app_ref("costinm/ssh-mesh/ssh-mesh").unwrap();
    stage_next_slot(&cas, "costinm/ssh-mesh/ssh-mesh-1.cfs").unwrap();
    switch_to_next(&SlotActionOptions {
        cas: cas.clone(),
        app: app.clone(),
        verify: VerifyConfig::default(),
        mount: false,
        link_mnt: false,
        link_opt: false,
        restricted: false,
        require_verity: false,
    })
    .unwrap();
    stage_next_slot(&cas, "costinm/ssh-mesh/ssh-mesh-2.cfs").unwrap();
    switch_to_next(&SlotActionOptions {
        cas: cas.clone(),
        app: app.clone(),
        verify: VerifyConfig::default(),
        mount: false,
        link_mnt: false,
        link_opt: false,
        restricted: false,
        require_verity: false,
    })
    .unwrap();

    // v1 (stable) and v2 (active/next) must both survive GC while slot symlinks anchor them.
    let before = gc(&GcOptions {
        cas: cas.clone(),
        dry_run: false,
    })
    .unwrap();
    assert_eq!(before.objects_removed, 0);
    assert_eq!(before.images_pruned, 0);
    assert_eq!(before.objects_reachable, 4);

    // Promoting v2 prunes ssh-mesh-1.cfs; GC reclaims v1's EROFS + unshared payload (2 objects).
    let prom = promote_active(&SlotPromoteOptions {
        cas: cas.clone(),
        app,
        verify: VerifyConfig::default(),
        mount: false,
        link_mnt: false,
        link_opt: false,
        keep_old: false,
        restricted: false,
        require_verity: false,
    })
    .unwrap();
    assert_eq!(prom.pruned_refs, vec!["costinm/ssh-mesh/ssh-mesh-1.cfs"]);

    let after = gc(&GcOptions {
        cas,
        dry_run: false,
    })
    .unwrap();
    assert_eq!(after.objects_reachable, 2);
    assert_eq!(after.objects_removed, 2);
}
