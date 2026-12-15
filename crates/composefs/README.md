# composefs (OpenSSL-free fork)

This crate is a fork of the `composefs` crate from
[`containers/composefs-rs`](https://github.com/containers/composefs-rs)
(`crates/composefs`), forked at tag **`v0.9.2`**, commit
**`f720d6c79ac6b082fb1e182eed3b291f88e2a7f4`**.

## Why this fork exists & direction

- **Zero OpenSSL:** Upstream `composefs` (>= `0.8.0`) replaced `sha2` with `openssl`
  for SHA-256/384/512 digest computation. This fork switches `src/digest.rs` back to
  pure-Rust `sha2`, removing `openssl`, `openssl-sys`, `openssl-src`, `perl`, and
  `make` from both build-time and static-linking dependencies.
- **API compatibility:** We aim to keep the core Rust API compatible so users of
  this crate can easily switch between this fork and upstream `composefs`.
- **Stable format & independent implementations:** The EROFS format is stable,
  and having multiple implementations of the specification is healthy for the
  ecosystem.
- **Focused scope:** Going forward, we may drop OCI-specific code and parts of
  `splitstream` to keep the crate lean and focused on low-level use of EROFS as a
  content-addressed filesystem index.

## Changes from upstream `v0.9.2`

- Replaced `openssl` in `src/digest.rs` with pure-Rust `sha2` (`0.10`).
- Removed `splitstream` (`zstd` / `zstd-sys`), `Repository` (retaining only
  `read_repo_algorithm` for optional `meta.json` reading), `progress`, and
  `filesystem_ops` — making `crates/composefs` 100% pure Rust (zero C
  dependencies, zero OpenSSL).
- Dropped `fn-error-context`, `once_cell`, `log`, and `rand` from
  `crates/composefs` (`std::sync::LazyLock` + explicit `.context(...)` /
  small test PRNGs).
- Dropped the unused `varlink` (`zlink-core`) feature and `src/varlink.rs`.
- Removed heavy external test-only dev-dependencies (`cap-std`, `proptest`,
  `insta`, `similar-asserts`, `test-with`, `tokio-test`) while keeping core unit
  tests running with `std` / `tempfile` / `tokio`.
- Dropped `dumpfile`, `dumpfile_parse`, `erofs_format`, and `serde_repr`.
- Removed C `mkcomposefs` V0/V1/V2 epoch split, 256-entry whiteout stub table,
  and V1 whiteout escaping.
- Exposed Linux kernel EROFS features via `ErofsOptions` (`uuid`, `volume_name`,
  `build_time`, CRC32C `SB_CHKSUM`, compact/extended inodes, arbitrary-size
  `FlatPlain`/`FlatInline` files, optional `ComposefsHeader`) and generalized
  `erofs::reader::Image` to read arbitrary uncompressed kernel EROFS images.

## TODO

- `mtree` text inspect / export (paths, POSIX metadata, inode/nlink, kernel
  xattrs, fs-verity digest — without file SHA-256) and supplemental metadata
  overlay (`uid`/`gid`/`mode`/`security.capability`/`security.selinux`/ACLs)
  for rootless builds.

## License

Dual-licensed under `MIT OR Apache-2.0`, preserving upstream attribution
([LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE)).
