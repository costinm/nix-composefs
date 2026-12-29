use std::io::Cursor;
use std::sync::Arc;

use fs_verity::{compute_verity, Sha256HashValue, Sha512HashValue};
use soft_verity::{
    build_pack_sorted, build_vec, AllocPool, AsyncByteSource, AsyncPackReader, DigestBytes,
    HashAlgorithm, MerkleBlockCache, MerkleBuilder, MerkleGeometry, PackInput, PackView,
    SubSliceSource, VerifiedReader, VerifyError, VerifyStats, DEFAULT_LG_BLOCKSIZE,
};

fn pattern_bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| ((i.wrapping_mul(31).wrapping_add(i >> 8).wrapping_add(seed as usize)) & 0xff) as u8)
        .collect()
}

#[test]
fn matches_fs_verity_sha256_and_sha512_boundaries() {
    let sha256_sizes = [
        0usize,
        1,
        64,
        4095,
        4096,
        4097,
        8192,
        127 * 4096,
        128 * 4096 - 1,
        128 * 4096,
        128 * 4096 + 1,
        129 * 4096,
        256 * 4096,
        256 * 4096 + 17,
    ];
    for size in sha256_sizes {
        let data = pattern_bytes(size, 0x37);
        let expected = compute_verity::<Sha256HashValue>(&data);
        let (built, tree) = build_vec(HashAlgorithm::Sha256, DEFAULT_LG_BLOCKSIZE, &data).unwrap();
        let geom = MerkleGeometry::new(size as u64, HashAlgorithm::Sha256, DEFAULT_LG_BLOCKSIZE)
            .unwrap();
        assert_eq!(built.data_size, size as u64, "sha256 size={size}");
        assert_eq!(built.tree_len, tree.len() as u64, "sha256 size={size}");
        assert_eq!(geom.total_bytes(), tree.len() as u64, "sha256 size={size}");
        assert_eq!(
            built.digest,
            DigestBytes::from(expected),
            "sha256 digest mismatch at size={size}"
        );
        if size <= 4096 {
            assert_eq!(tree.len(), 0, "single-block file should store 0 merkle bytes");
        }
    }

    let sha512_sizes = [
        0usize,
        1,
        4096,
        4097,
        63 * 4096,
        64 * 4096 - 1,
        64 * 4096,
        64 * 4096 + 1,
        128 * 4096 + 5,
    ];
    for size in sha512_sizes {
        let data = pattern_bytes(size, 0xa5);
        let expected = compute_verity::<Sha512HashValue>(&data);
        let (built, tree) = build_vec(HashAlgorithm::Sha512, DEFAULT_LG_BLOCKSIZE, &data).unwrap();
        let geom = MerkleGeometry::new(size as u64, HashAlgorithm::Sha512, DEFAULT_LG_BLOCKSIZE)
            .unwrap();
        assert_eq!(built.tree_len, tree.len() as u64, "sha512 size={size}");
        assert_eq!(geom.total_bytes(), tree.len() as u64, "sha512 size={size}");
        assert_eq!(
            built.digest,
            DigestBytes::from(expected),
            "sha512 digest mismatch at size={size}"
        );
    }
}

#[test]
fn streaming_three_level_sha256_matches_fs_verity() {
    // 128 * 128 * 4096 + 1 = 67,108,865 bytes -> 3 Merkle levels (L0, L1, L2).
    // Stream a repeating 4 KiB block so memory stays tiny and test completes quickly.
    let block = vec![0x5au8; 4096];
    let total_blocks = 128 * 128usize;

    let mut ref_hasher = fs_verity::FsVerityHasher::<Sha256HashValue, 12>::new();
    let mut builder = MerkleBuilder::new(HashAlgorithm::Sha256, DEFAULT_LG_BLOCKSIZE).unwrap();
    let mut tree_bytes = Vec::new();
    for _ in 0..total_blocks {
        ref_hasher.add_block(&block);
        builder
            .update::<core::convert::Infallible>(&block, &mut |c| {
                tree_bytes.extend_from_slice(c);
                Ok(())
            })
            .unwrap();
    }
    let tail = [0x99u8; 13];
    ref_hasher.add_block(&tail);
    builder
        .update::<core::convert::Infallible>(&tail, &mut |c| {
            tree_bytes.extend_from_slice(c);
            Ok(())
        })
        .unwrap();

    let expected = ref_hasher.digest();
    let built = builder
        .finish::<core::convert::Infallible>(&mut |c| {
            tree_bytes.extend_from_slice(c);
            Ok(())
        })
        .unwrap();
    let size = (total_blocks as u64) * 4096 + tail.len() as u64;
    let geom = MerkleGeometry::new(size, HashAlgorithm::Sha256, DEFAULT_LG_BLOCKSIZE).unwrap();
    assert_eq!(geom.num_levels(), 3);
    assert_eq!(built.tree_len, geom.total_bytes());
    assert_eq!(tree_bytes.len() as u64, geom.total_bytes());
    assert_eq!(built.digest, DigestBytes::from(expected));
}

#[test]
fn streaming_exact_level_boundary_256_blocks() {
    let data = pattern_bytes(256 * 4096, 0x11);
    let expected = compute_verity::<Sha256HashValue>(&data);
    let mut builder = MerkleBuilder::new(HashAlgorithm::Sha256, DEFAULT_LG_BLOCKSIZE).unwrap();
    let mut tree = Vec::new();
    for chunk in data.chunks(777) {
        builder
            .update::<core::convert::Infallible>(chunk, &mut |c| {
                tree.extend_from_slice(c);
                Ok(())
            })
            .unwrap();
    }
    let built = builder
        .finish::<core::convert::Infallible>(&mut |c| {
            tree.extend_from_slice(c);
            Ok(())
        })
        .unwrap();
    let geom = MerkleGeometry::new(data.len() as u64, HashAlgorithm::Sha256, DEFAULT_LG_BLOCKSIZE)
        .unwrap();
    assert_eq!(geom.num_levels(), 2);
    assert_eq!(built.tree_len, geom.total_bytes());
    assert_eq!(built.digest, DigestBytes::from(expected));
}

#[tokio::test]
async fn verified_reader_unaligned_reads_and_cfs_9p_pool_reuse() {
    let data = pattern_bytes(130 * 4096 + 333, 0x42);
    let (built, tree) = build_vec(HashAlgorithm::Sha256, DEFAULT_LG_BLOCKSIZE, &data).unwrap();
    let data_src: Arc<[u8]> = Arc::from(data.clone().into_boxed_slice());
    let merkle_src: Arc<[u8]> = Arc::from(tree.into_boxed_slice());
    let pool = Arc::new(cfs_9p::BufPool::new(256 * 1024, 4));
    let cache = Arc::new(MerkleBlockCache::new(64 * 1024));
    let stats = VerifyStats::new();

    let reader = VerifiedReader::open(
        data_src,
        merkle_src,
        Arc::clone(&pool),
        HashAlgorithm::Sha256,
        DEFAULT_LG_BLOCKSIZE,
        built.digest,
        Some(data.len() as u64),
        Some(cache),
    )
    .await
    .unwrap();

    // First read acquires a large slot; after drop, second read reuses the exact same slot allocation.
    let buf1 = reader.read_at(100, 128 * 1024, Some(&stats)).await.unwrap();
    assert_eq!(buf1.as_slice(), &data[100..100 + 128 * 1024]);
    let ptr1 = buf1.slot_ptr();
    drop(buf1);

    let buf2 = reader.read_at(4095, 128 * 1024, Some(&stats)).await.unwrap();
    assert_eq!(buf2.as_slice(), &data[4095..4095 + 128 * 1024]);
    assert_eq!(buf2.slot_ptr(), ptr1, "cfs-9p BufPool slot must be reused");
    drop(buf2);

    // Cross-L0-block boundary read and EOF clamping.
    let off = 127 * 4096 + 50;
    let buf3 = reader.read_at(off, 32 * 1024, Some(&stats)).await.unwrap();
    assert_eq!(buf3.as_slice(), &data[off as usize..]);

    // Past EOF returns empty.
    let buf_eof = reader
        .read_at(data.len() as u64 + 10, 4096, Some(&stats))
        .await
        .unwrap();
    assert!(buf_eof.is_empty());

    // verify_aligned_blocks accepts aligned chunks and rejects flipped bytes (simulating 9P fetch).
    let aligned_off = 128 * 4096;
    reader
        .verify_aligned_blocks(128, &data[aligned_off..], Some(&stats))
        .await
        .unwrap();
    let mut bad_chunk = data[aligned_off..].to_vec();
    bad_chunk[10] ^= 0x01;
    let err = reader
        .verify_aligned_blocks(128, &bad_chunk, Some(&stats))
        .await
        .unwrap_err();
    assert!(matches!(err, VerifyError::DataBlockMismatch { block_index: 128 }));
}

#[tokio::test]
async fn verified_reader_detects_all_corruptions() {
    // 1. Single-block file (0 Merkle bytes).
    let small = pattern_bytes(1000, 0x77);
    let (small_built, small_tree) =
        build_vec(HashAlgorithm::Sha256, DEFAULT_LG_BLOCKSIZE, &small).unwrap();
    assert!(small_tree.is_empty());
    let mut bad_small = small.clone();
    bad_small[500] ^= 0x80;
    let reader = VerifiedReader::open(
        bad_small,
        Vec::<u8>::new(),
        AllocPool,
        HashAlgorithm::Sha256,
        DEFAULT_LG_BLOCKSIZE,
        small_built.digest,
        Some(small.len() as u64),
        None,
    )
    .await
    .unwrap();
    assert!(matches!(
        reader.read_at(0, small.len(), None).await.unwrap_err(),
        VerifyError::DataBlockMismatch { block_index: 0 }
    ));

    // 2. Multi-level file: data flip, L0 flip, L1/top flip, truncation.
    let data = pattern_bytes(130 * 4096 + 17, 0x91);
    let (built, tree) = build_vec(HashAlgorithm::Sha256, DEFAULT_LG_BLOCKSIZE, &data).unwrap();
    let geom =
        MerkleGeometry::new(data.len() as u64, HashAlgorithm::Sha256, DEFAULT_LG_BLOCKSIZE)
            .unwrap();
    assert_eq!(geom.num_levels(), 2);

    // Data flip in block 5.
    let mut bad_data = data.clone();
    bad_data[5 * 4096 + 9] ^= 0x04;
    let r = VerifiedReader::open(
        bad_data,
        tree.clone(),
        AllocPool,
        HashAlgorithm::Sha256,
        DEFAULT_LG_BLOCKSIZE,
        built.digest,
        Some(data.len() as u64),
        None,
    )
    .await
    .unwrap();
    assert!(matches!(
        r.read_at(5 * 4096, 4096, None).await.unwrap_err(),
        VerifyError::DataBlockMismatch { block_index: 5 }
    ));
    // Untampered block 0 still reads cleanly.
    let ok0 = r.read_at(0, 4096, None).await.unwrap();
    assert_eq!(ok0.as_ref(), &data[..4096]);

    // L0 Merkle block flip.
    let mut bad_l0 = tree.clone();
    bad_l0[17] ^= 0x20;
    let r_l0 = VerifiedReader::open(
        data.clone(),
        bad_l0,
        AllocPool,
        HashAlgorithm::Sha256,
        DEFAULT_LG_BLOCKSIZE,
        built.digest,
        Some(data.len() as u64),
        None,
    )
    .await
    .unwrap();
    assert!(matches!(
        r_l0.read_at(0, 4096, None).await.unwrap_err(),
        VerifyError::MerkleBlockMismatch {
            level: 0,
            block_index: 0
        }
    ));

    // Top (L1) Merkle block flip caught on open().
    let (top_off, _) = geom.top_block_range().unwrap();
    let mut bad_top = tree.clone();
    bad_top[top_off as usize] ^= 0x01;
    let err = VerifiedReader::open(
        data.clone(),
        bad_top,
        AllocPool,
        HashAlgorithm::Sha256,
        DEFAULT_LG_BLOCKSIZE,
        built.digest,
        Some(data.len() as u64),
        None,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, VerifyError::DigestMismatch { .. }));

    // Truncated data file caught on open().
    let err = VerifiedReader::open(
        data[..data.len() - 1].to_vec(),
        tree,
        AllocPool,
        HashAlgorithm::Sha256,
        DEFAULT_LG_BLOCKSIZE,
        built.digest,
        Some(data.len() as u64),
        None,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, VerifyError::SizeMismatch { .. }));
}

#[tokio::test]
async fn pack_is_deterministic_and_round_trips_sync_and_async() {
    let f1 = pattern_bytes(5000, 0x01);
    let f2 = pattern_bytes(130 * 4096 + 7, 0x02);
    let f3 = pattern_bytes(1024, 0x03); // <= 4K: omitted from pack blobs
    let (b1, _) = build_vec(HashAlgorithm::Sha256, DEFAULT_LG_BLOCKSIZE, &f1).unwrap();
    let (b2, _) = build_vec(HashAlgorithm::Sha256, DEFAULT_LG_BLOCKSIZE, &f2).unwrap();
    let (b3, _) = build_vec(HashAlgorithm::Sha256, DEFAULT_LG_BLOCKSIZE, &f3).unwrap();
    let d1 = *b1.digest.as_sha256().unwrap();
    let d2 = *b2.digest.as_sha256().unwrap();
    let d3 = *b3.digest.as_sha256().unwrap();
    let erofs_digest = d1;

    // Build pack in order [f1, f2, f3] and [f3, f2, f1, f1(dup)].
    let mut c1a = Cursor::new(&f1);
    let mut c2a = Cursor::new(&f2);
    let mut c3a = Cursor::new(&f3);
    let mut pack_a = Cursor::new(Vec::new());
    let (cnt_a, len_a) = build_pack_sorted(
        &mut pack_a,
        erofs_digest,
        DEFAULT_LG_BLOCKSIZE,
        vec![
            PackInput {
                digest: d1,
                expected_size: f1.len() as u64,
                reader: &mut c1a,
            },
            PackInput {
                digest: d2,
                expected_size: f2.len() as u64,
                reader: &mut c2a,
            },
            PackInput {
                digest: d3,
                expected_size: f3.len() as u64,
                reader: &mut c3a,
            },
        ],
    )
    .unwrap();

    let mut c1b = Cursor::new(&f1);
    let mut c1c = Cursor::new(&f1);
    let mut c2b = Cursor::new(&f2);
    let mut c3b = Cursor::new(&f3);
    let mut pack_b = Cursor::new(Vec::new());
    let (cnt_b, len_b) = build_pack_sorted(
        &mut pack_b,
        erofs_digest,
        DEFAULT_LG_BLOCKSIZE,
        vec![
            PackInput {
                digest: d3,
                expected_size: f3.len() as u64,
                reader: &mut c3b,
            },
            PackInput {
                digest: d1,
                expected_size: f1.len() as u64,
                reader: &mut c1b,
            },
            PackInput {
                digest: d2,
                expected_size: f2.len() as u64,
                reader: &mut c2b,
            },
            PackInput {
                digest: d1,
                expected_size: f1.len() as u64,
                reader: &mut c1c,
            },
        ],
    )
    .unwrap();

    assert_eq!(cnt_a, 2); // f3 <= 4096 needs 0 Merkle bytes
    assert_eq!(cnt_a, cnt_b);
    assert_eq!(len_a, len_b);
    let bytes = pack_a.into_inner();
    assert_eq!(bytes, pack_b.into_inner());
    assert_eq!(bytes.len() as u64, len_a);

    // Sync PackView lookup.
    let view = PackView::parse(&bytes, Some(&erofs_digest)).unwrap();
    assert_eq!(view.entry_count(), 2);
    let e2 = view.lookup(&d2).unwrap().unwrap();
    assert_eq!(e2.data_size, f2.len() as u64);
    assert!(view.lookup(&d3).unwrap().is_none());

    // AsyncPackReader lookup + VerifiedReader read_at over SubSliceSource.
    let pack_arc: Arc<[u8]> = Arc::from(bytes.clone().into_boxed_slice());
    let apack = AsyncPackReader::open(Arc::clone(&pack_arc), AllocPool, Some(&erofs_digest))
        .await
        .unwrap();
    let (info2, sub2) = apack.lookup(&d2).await.unwrap().unwrap();
    assert_eq!(info2.data_size, f2.len() as u64);
    let vr = VerifiedReader::open(
        f2.clone(),
        sub2,
        AllocPool,
        HashAlgorithm::Sha256,
        DEFAULT_LG_BLOCKSIZE,
        b2.digest,
        Some(f2.len() as u64),
        None,
    )
    .await
    .unwrap();
    let got = vr.read_at(1234, 200_000, None).await.unwrap();
    assert_eq!(got.as_ref(), &f2[1234..201_234]);

    // Corrupt pack magic rejected.
    let mut bad = bytes;
    bad[0] ^= 0xff;
    assert!(matches!(
        PackView::parse(&bad, None).unwrap_err(),
        VerifyError::PackFormat(_)
    ));

    // Also verify SubSliceSource empty helper.
    let empty_sub = SubSliceSource::empty(pack_arc);
    assert_eq!(AsyncByteSource::<AllocPool>::len(&empty_sub), 0);
}

#[test]
fn kernel_fs_verity_crosscheck_if_supported() {
    use fs_verity::{enable_verity_with_retry, measure_verity, EnableVerityError};
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sample");
    let data = pattern_bytes(129 * 4096 + 99, 0x2c);
    {
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(&data).unwrap();
        f.sync_all().unwrap();
    }
    let ro = std::fs::File::open(&path).unwrap();
    match enable_verity_with_retry::<Sha256HashValue>(&ro) {
        Ok(()) => {
            let kernel = measure_verity::<Sha256HashValue>(&ro).unwrap();
            let (built, _) =
                build_vec(HashAlgorithm::Sha256, DEFAULT_LG_BLOCKSIZE, &data).unwrap();
            assert_eq!(built.digest, DigestBytes::from(kernel));
        }
        Err(EnableVerityError::FilesystemNotSupported) => {}
        Err(e) => panic!("unexpected enable_verity error: {e}"),
    }
}
