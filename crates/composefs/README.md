# composefs (Pure-Rust, OpenSSL-free Fork)

This crate is a pure-Rust fork of the `composefs` crate from
[`containers/composefs-rs`](https://github.com/containers/composefs-rs)
(`crates/composefs`), forked from upstream tag **`v0.9.2`**, commit
**`f720d6c79ac6b082fb1e182eed3b291f88e2a7f4`**.

> Re-syncing bug fixes or upstream improvements from `composefs-rs` is manual;
> this fork has intentionally diverged in API, layout, and crate split and does
> not aim to be a drop-in API replacement.

## Why this fork exists & direction

- **Zero OpenSSL & pure Rust:** Uses pure-Rust hashing via workspace sibling
  [`fs-verity`](../fs-verity) (`sha2`), eliminating `openssl`, `openssl-sys`,
  `openssl-src`, `perl`, and `make` from build and static musl linking.
- **No kernel ioctls or mount syscalls in this crate:** Userspace EROFS parsing,
  tree building, and scanning live here; kernel `FS_IOC_*` verity operations live
  in [`fs-verity`](../fs-verity) (`ioctl` feature) and Linux `>= 6.15` new-mount
  syscalls live in [`mnt-rt`](../mnt-rt).
- **Kernel EROFS as an index:** Exposes standard kernel EROFS features (`ErofsOptions`
  for UUID, volume name, build time, superblock CRC32C checksum, compact/extended
  inodes, arbitrary-size inline/flat regular files, and optional native redirects
  without requiring a `ComposefsHeader`).

## Divergences from upstream `v0.9.2` (`f720d6c`)

- **Crate split (`fs-verity`, `mnt-rt`, `cfs-sig`):** Moved `fsverity` hashing and
  digest types out to [`fs-verity`](../fs-verity) (`pub use fs_verity as fsverity;`
  here), and omitted kernel ioctl/mount modules (`filesystem_ops`, `fsverity::ioctl`).
- **Removed OCI / splitstream / CLI-format layers:** Dropped `splitstream` (`zstd`),
  `Repository` write/gc paths (keeping only `read_repo_algorithm` for optional
  `meta.json` inspection), `progress`, `dumpfile` / `dumpfile_parse` / `erofs_format`,
  `varlink` (`zlink-core`), `erofs::debug`, `util`, and the `test` feature / helper module.
- **Dependency cleanup:** Dropped `openssl`, `fn-error-context`, `once_cell`, `log`,
  `rand`, `serde_repr`, and external test crates (`cap-std`, `proptest`, `insta`,
  `similar-asserts`, `test-with`, `tokio-test`).
- **Removed C `mkcomposefs` legacy compat:** Dropped V0/V1/V2 epoch split, 256-entry
  whiteout stub generation, V1 whiteout escaping on write, and OCI container xattr
  transform helpers (`CONTAINER_XATTR_ALLOWLIST`, `transform_for_oci`).
- **Generalized & hardened EROFS reader (`src/erofs/reader.rs`):**
  - `Image::open` + `validate_erofs` reads both composefs images and standard
    uncompressed kernel EROFS images without requiring a `ComposefsHeader`.
  - Added `collect_external_files` for CAS and `--native` redirect extraction.
  - Unconditionally rejects unsafe directory entry names (empty, `> 255` bytes,
    containing `/` or `\0`, duplicate `.`/`..`), hardlinked/cyclic directories
    (`DirectoryHardlinks`), non-`ChunkBased` inodes whose size exceeds the image,
    and malformed or mismatched `trusted.overlay.metacopy` / `trusted.overlay.redirect`
    xattrs across `collect_objects`, `collect_external_files`, and `erofs_to_filesystem`.
- **Hardened `FlatDigestStore` & scanner (`src/fs.rs`):**
  - Syncs (`sync_all`) and sets `0444` via `fchmod` on `O_TMPFILE` objects before
    `linkat`, verifies existing files on `EEXIST` against expected size and fs-verity
    digest, and uses `read_exact` (instead of a single `read`) for small inline files.

## TODO

- `mtree` text inspect / export (paths, POSIX metadata, inode/nlink, kernel
  xattrs, fs-verity digest — without file SHA-256) and supplemental metadata
  overlay for rootless builds.

## License

Dual-licensed under `MIT OR Apache-2.0`, preserving upstream attribution
([LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE)).
