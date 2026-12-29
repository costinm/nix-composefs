use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::sync::Arc;

use cfs_9p::BufPool;
use cfs_fuse::{
    FuseStats, InodeContent, LocalByteSource, PagedErofs, PreAdSource, ReadOnlyMmap,
};
use composefs::erofs::reader::erofs_to_filesystem;
use composefs::erofs::writer::{
    mkfs_erofs_with_options, ErofsOptions, RedirectMode, ValidatedFileSystem,
};
use composefs::generic_tree::{Directory, Inode, Leaf, LeafContent, LeafId, Stat};
use composefs::tree::{FileSystem, RegularFile};
use fs_verity::{compute_verity, Sha256HashValue};
use soft_verity::{
    build_vec, DigestBytes, HashAlgorithm, MerkleBlockCache, SubSliceSource, VerifiedReader,
    DEFAULT_LG_BLOCKSIZE,
};

fn make_stat(mode: u32, uid: u32, gid: u32, mtime: i64, xattrs: &[(&[u8], &[u8])]) -> Stat {
    let mut map = BTreeMap::new();
    for (k, v) in xattrs {
        map.insert(Box::from(OsStr::from_bytes(k)), Box::from(*v));
    }
    Stat {
        st_mode: mode,
        st_uid: uid,
        st_gid: gid,
        st_mtim_sec: mtime,
        st_mtim_nsec: 123,
        xattrs: map,
    }
}

fn build_rich_image(mode: RedirectMode) -> (Vec<u8>, [u8; 32], Vec<u8>) {
    let inline_bytes = b"tiny inline file\n".to_vec();
    let multi_data: Vec<u8> = (0..(130 * 4096 + 77)).map(|i| (i * 17 & 0xff) as u8).collect();
    let multi_digest = compute_verity::<Sha256HashValue>(&multi_data);

    let mut root = Directory::new(make_stat(0o755, 0, 0, 1000, &[]));
    let mut sub = Directory::new(make_stat(0o755, 1000, 1000, 1001, &[]));

    let mut leaves = Vec::new();
    // Leaf 0: inline regular file
    let id_inline = LeafId(leaves.len());
    leaves.push(Leaf {
        stat: make_stat(
            0o644,
            0,
            0,
            1002,
            &[
                (b"user.cfs_test", b"hello-xattr"),
                (b"trusted.overlay.custom", b"escaped-val"),
            ],
        ),
        content: LeafContent::Regular(RegularFile::Inline(inline_bytes.clone().into())),
    });
    // Leaf 1: external regular file (hardlinked twice)
    let id_ext = LeafId(leaves.len());
    leaves.push(Leaf {
        stat: make_stat(0o644, 0, 0, 1003, &[]),
        content: LeafContent::Regular(RegularFile::External(multi_digest.clone(), multi_data.len() as u64)),
    });
    // Leaf 2: symlink
    let id_link = LeafId(leaves.len());
    leaves.push(Leaf {
        stat: make_stat(0o777, 0, 0, 1004, &[]),
        content: LeafContent::Symlink(Box::from(OsStr::new("sub/inline.txt"))),
    });
    // Leaf 3: sparse file
    let id_sparse = LeafId(leaves.len());
    leaves.push(Leaf {
        stat: make_stat(0o644, 0, 0, 1005, &[]),
        content: LeafContent::Regular(RegularFile::Sparse(10_000)),
    });
    // Leaf 4: V1 whiteout stub at root with 2-hex name "ab" (must be skipped by composefs readers)
    let id_whiteout = LeafId(leaves.len());
    leaves.push(Leaf {
        stat: make_stat(0o600, 0, 0, 1006, &[]),
        content: LeafContent::CharacterDevice(0),
    });

    sub.insert(OsStr::new("inline.txt"), Inode::leaf(id_inline));
    sub.insert(OsStr::new("ext_a.bin"), Inode::leaf(id_ext));
    root.insert(OsStr::new("sub"), Inode::Directory(Box::new(sub)));
    root.insert(OsStr::new("ext_b.bin"), Inode::leaf(id_ext));
    root.insert(OsStr::new("link"), Inode::leaf(id_link));
    root.insert(OsStr::new("sparse.bin"), Inode::leaf(id_sparse));
    root.insert(OsStr::new("ab"), Inode::leaf(id_whiteout));

    let fs = FileSystem { root, leaves };
    let validated = ValidatedFileSystem::new(fs).unwrap();
    let img = mkfs_erofs_with_options(&validated, &ErofsOptions::composefs(mode)).to_vec();
    (img, multi_digest.into(), multi_data)
}

async fn verify_against_reference(img_bytes: Vec<u8>, mode_label: &str, use_mmap: bool) {
    let reference = erofs_to_filesystem::<Sha256HashValue>(&img_bytes).unwrap();
    let (built, tree) = build_vec(HashAlgorithm::Sha256, DEFAULT_LG_BLOCKSIZE, &img_bytes).unwrap();

    let tmp = tempfile::tempdir().unwrap();
    let img_path = tmp.path().join("image.cfs");
    std::fs::write(&img_path, &img_bytes).unwrap();
    let f = std::fs::File::open(&img_path).unwrap();
    let data_src = if use_mmap {
        LocalByteSource::Mmap(Arc::new(
            ReadOnlyMmap::from_file(f.as_fd(), img_bytes.len(), true).unwrap(),
        ))
    } else {
        LocalByteSource::PreAd(PreAdSource::new(f.into(), img_bytes.len() as u64))
    };

    let tree_src = LocalByteSource::Mmap({
        let tp = tmp.path().join("tree.bin");
        std::fs::write(&tp, &tree).unwrap();
        let tf = std::fs::File::open(&tp).unwrap();
        Arc::new(ReadOnlyMmap::from_file(tf.as_fd(), tree.len(), true).unwrap())
    });
    let merkle_src = SubSliceSource::new(tree_src, 0, tree.len() as u64).unwrap();

    let pool = Arc::new(BufPool::new(256 * 1024, 16));
    let cache = Arc::new(MerkleBlockCache::new(64 * 1024));
    let vr = VerifiedReader::open(
        data_src,
        merkle_src,
        Arc::clone(&pool),
        HashAlgorithm::Sha256,
        DEFAULT_LG_BLOCKSIZE,
        built.digest,
        Some(img_bytes.len() as u64),
        Some(cache),
    )
    .await
    .unwrap();
    let stats = Arc::new(FuseStats::new());
    let erofs = PagedErofs::open(vr, pool, stats, None).await.unwrap();

    // Verify bijection root_nid <-> 1.
    assert_eq!(erofs.fuse_ino_from_nid(erofs.root_nid()), 1);
    assert_eq!(erofs.nid_from_fuse_ino(1), Some(erofs.root_nid()));

    // Root entries must hide V1 whiteout stub "ab".
    let root_entries = erofs.read_dir_entries(erofs.root_nid()).await.unwrap();
    let root_names: Vec<&[u8]> = root_entries
        .iter()
        .map(|e| e.name.as_slice())
        .filter(|&n| n != b"." && n != b"..")
        .collect();
    assert!(!root_names.contains(&b"ab".as_slice()), "{mode_label}: whiteout 'ab' leaked");
    let ref_names: Vec<&[u8]> = reference
        .root
        .sorted_entries()
        .map(|(n, _)| n.as_bytes())
        .collect();
    let mut got_sorted = root_names.clone();
    got_sorted.sort();
    assert_eq!(got_sorted, ref_names, "{mode_label}: root names mismatch");
    assert!(
        erofs.lookup_child(erofs.root_nid(), b"ab").await.unwrap().is_none(),
        "{mode_label}: lookup of whiteout 'ab' must return None"
    );

    // Check symlink.
    let (_, link_ino) = erofs
        .lookup_child(erofs.root_nid(), b"link")
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        link_ino.content,
        InodeContent::Symlink { ref target } if target == b"sub/inline.txt"
    ));

    // Check sparse file.
    let (_, sp_ino) = erofs
        .lookup_child(erofs.root_nid(), b"sparse.bin")
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        sp_ino.content,
        InodeContent::Sparse { size: 10_000 }
    ));

    // Check inline file + xattr unescaping + embedded read range.
    let (sub_nid, _) = erofs
        .lookup_child(erofs.root_nid(), b"sub")
        .await
        .unwrap()
        .unwrap();
    let (_, inl_ino) = erofs.lookup_child(sub_nid, b"inline.txt").await.unwrap().unwrap();
    assert_eq!(
        inl_ino.xattrs.get(b"user.cfs_test".as_slice()).map(Vec::as_slice),
        Some(b"hello-xattr".as_slice())
    );
    assert_eq!(
        inl_ino.xattrs.get(b"trusted.overlay.custom".as_slice()).map(Vec::as_slice),
        Some(b"escaped-val".as_slice()),
        "{mode_label}: escaped trusted.overlay.* must unescape"
    );
    let inl_data = erofs.read_embedded_range(&inl_ino, 0, 100).await.unwrap();
    assert_eq!(inl_data.as_slice(), b"tiny inline file\n");
    let inl_slice = erofs.read_embedded_range(&inl_ino, 5, 6).await.unwrap();
    assert_eq!(inl_slice.as_slice(), b"inline");

    // Check hardlinked external file shares nid & nlink == 2.
    let (ext_a_nid, ext_a) = erofs.lookup_child(sub_nid, b"ext_a.bin").await.unwrap().unwrap();
    let (ext_b_nid, ext_b) = erofs
        .lookup_child(erofs.root_nid(), b"ext_b.bin")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ext_a_nid, ext_b_nid);
    assert_eq!(ext_a.nlink, 2);
    assert_eq!(ext_b.nlink, 2);
    assert!(!ext_a.xattrs.contains_key(b"trusted.overlay.metacopy".as_slice()));
    assert!(!ext_a.xattrs.contains_key(b"trusted.overlay.redirect".as_slice()));
    assert!(matches!(ext_a.content, InodeContent::External { .. }));

    // Ensure DigestBytes matches.
    assert_eq!(
        built.digest,
        DigestBytes::from(compute_verity::<Sha256HashValue>(&img_bytes))
    );
}

#[tokio::test]
async fn differential_cas_and_native_mmap_and_pread() {
    let (cas_img, _, _) = build_rich_image(RedirectMode::Cas);
    verify_against_reference(cas_img.clone(), "cas-mmap", true).await;
    verify_against_reference(cas_img, "cas-pread", false).await;

    let (native_img, _, _) = build_rich_image(RedirectMode::Native);
    verify_against_reference(native_img.clone(), "native-mmap", true).await;
    verify_against_reference(native_img, "native-pread", false).await;
}
