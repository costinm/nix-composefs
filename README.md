# nix-composefs (`nix-cfs` / `cfs-sync` / `cfs-oci`)

Build, sign, sync, verify, mount, and serve composefs V1 EROFS metadata images and CAS digest
stores rooted at `/nix/var/cfs` for Nix closures and directory trees. See
[docs/flow.md](docs/flow.md) for the minimal standard flow and
[docs/advanced.md](docs/advanced.md) for `bwrap`, OCI remotes, systemd/mesh-init
mount services, and all config/env settings.

It is for builder-to-signer-to-worker deployment rather than replacing normal
Nix store or daemon semantics on build machines.

`nix-cfs` uses `composefs-rs` for the tree scanner, V1 EROFS writer/reader, and
`FlatDigestStore` (`<cas>/objects/xx/<62-hex>`). The default repository root
is `/nix/var/cfs`, default image suffix is `.cfs` (`.composefs` remains
supported on read), and `meta.json` is **strictly optional** (`fsverity-sha256-12`
with 4 KiB blocks and EROFS V1 64-byte inline threshold are used automatically).

The shared CAS core lives in `crates/cfs-cas`; `cfs-sync`
(`crates/composefs-sync`) is a standalone OpenSSL-free binary for SSH/`unix://`/`tcp://`
CAS sync, pure-Rust image signing (`cfs-sync sign`), verification (`cfs-sync verify`),
and direct read-only mounting (`cfs-sync mount` / `umount`), with optional `--features oci`
pulling via `crates/cfs-oci-pull`. `cfs-oci` (`crates/cfs-oci`)
handles read-only OCI Distribution serving (`serve`, `prune-cache`) and OCI pulls (`pull`).

## Trust model

The signed composefs image is the sole filesystem manifest. It contains the
authenticated directory tree, per-path metadata, backing-object redirects, and
expected fs-verity digests. SSH, OCI, or untrusted mirrors may deliver images and
objects, but cannot alter the mounted tree without failing signature verification
or fs-verity.

```text
signer/UEFI db signature -> EROFS fs-verity digest -> composefs metadata
                                                    -> backing-object digest
```

`builders` auto-generate lower-trust Ed25519 keys (`keys/builder.key` +
`builder.pub`); `signer` verifies builder signatures (and can cross-check
matching EROFS digests across multiple builders) before re-signing with the
prod UEFI `db` key (`cfs-sync sign`). Prod `workers` verify against UEFI `db` (or
`/nix/var/cfs/config`), seal objects with kernel `fs-verity` + `0444`, and
mount or hardlink-checkout verified files.

## Build & Init

```sh
nix-cfs init                               # optional: creates /nix/var/cfs, config, builder.key
nix build .#nixtarget -o target/app
nix-cfs build target/app                   # creates target/app -> app.cfs + app.cfs.sig
```

`nix-cfs build <TARGET>` follows symlinks, names the ref `<TARGET>.cfs`
(override with `--image`), queries `nix-store -qR` when `<TARGET>` resolves into
`--store`, or packs the directory tree otherwise. `--cas` defaults to
`$CFS_CAS`, `$COMPOSEFS_CAS`, or `/nix/var/cfs` (`--store` defaults to `/nix/store`).
You can also pipe store paths via stdin or `--paths`:

```sh
nix-store -qR /nix/store/xxx-package | nix-cfs build --image system
```

- When `<cas>` and `<store>` share a filesystem: defaults to **in-place** when
  permitted, else `FICLONE` CoW reflink without mutating source files (`--copy`).
- Pass `--no-copy` (`--direct`) on builders/CI to compute userspace fs-verity
  digests and index `/nix/store` paths in `<cas>/sources.tsv` without copying objects.
- Pass `--no-sign` to skip automatic builder signing (`$CFS_NO_SIGN=1`).

To import an arbitrary directory tree into `<cas>/objects` and create `<DIR>.cfs`:

```sh
nix-cfs import /path/to/dir
sudo cfs-sync mount dir                # verifies and mounts at /mnt/dir
```

## Checkout & Nix DB registration

`nix-composefs checkout` materializes a `.composefs` EROFS image (or a subpath
of one) into any destination directory by **hardlinking** external objects
(`> 64` bytes) from `<cas>/objects/xx/<62-hex>`, stripping write bits
(`0444`/`0555`), and verifying/enabling kernel `fs-verity` on each backing
object (`--require-verity` fails if the filesystem does not support `fs-verity`):

```sh
# Check out an arbitrary directory or subpath from the CAS via hardlinks:
nix-cfs checkout app-bundle /srv/app
nix-cfs checkout system --subpath etc/foo /tmp/foo

# Check out Nix store paths into /nix/store via hardlinks AND register them in
# Nix's SQLite DB (`nix-store --load-db`) without duplicating files:
nix-cfs checkout system --import
```

Unlike `nix-store --import` (which extracts raw bytes from a NAR stream and
creates duplicate unlinked copies on disk), `checkout --import` (alias
`--load-db`) computes each store path's canonical NAR SHA-256, `narSize`, and
topologically sorted `/nix/store/<nix32>-<name>` references directly from the
EROFS tree + `<cas>/objects` and pipes those records into `nix-store --load-db`
(`--print-db` emits the registration stream without calling `nix-store`).
Checked-out hardlinks (`st_nlink > 1`) preserve shared `fs-verity` inodes and
are retained automatically by `nix-composefs gc`.

Why use `.composefs` EROFS images as the checkout manifest rather than Nix
manifests (`closureInfo/registration`, `.narinfo`, or `.ls` JSON)?
`registration`/`.narinfo` only record whole-package NAR hashes (no per-file list),
and Nix `.ls`/NAR formats only store a monolithic stream offset (`narOffset`) and
a 1-bit `executable` flag — stripping `uid`/`gid`/`mtime`/full POSIX modes/`xattrs`
and carrying no per-file `fs-verity` digests for CAS hardlinking. The composefs
EROFS image already carries full POSIX metadata, inline data (`<= 64` bytes),
and exact `objects/xx/<62-hex>` digests for arbitrary directories.

## Serve & Pull via OCI (`cfs-oci`)

```sh
nix-cfs import --image firmware.erofs /path/to/firmware
cfs-oci serve
cfs-oci pull http://127.0.0.1:5000/cfs/firmware
```

`cfs-oci serve` exposes HTTP GET/HEAD at `/v2/composefs/<ref>` and `/v2/cfs/<ref>` on
`127.0.0.1:5000` by default (`cfs-oci prune-cache --keep-releases N` prunes stale
tag history). `cfs-oci pull` supports OCI remotes (`http://`, `https://`,
`oci://`, `ocidir://`) natively (and `composefs-sync` can optionally include it
with `--features oci`); see [docs/advanced.md](docs/advanced.md) for tag semantics
(`latest`, `sharded`, `single`, `from-...`, `since-...`).

## Sync, Sign, Verify & Mount (`cfs-sync`)

`cfs-sync` (`crates/composefs-sync`) is a standalone, OpenSSL-free binary for
verified sync, detached signing (`sign`), signature verification (`verify`),
and shell-free verified read-only mounting (`mount` / `umount`):

```sh
cfs-sync pull builder/app          # verifies signature by default (UEFI db or /nix/var/cfs/config)
cfs-sync sign app                  # signs app.cfs in CAS using UEFI db RSA / Ed25519 keys
cfs-sync verify app                # verifies local CAS ref or image file
sudo cfs-sync mount app            # verifies and mounts read-only at /mnt/app
sudo cfs-sync umount app           # unmounts /mnt/app
cfs-sync pull --unsigned builder/app  # explicit unverified dev pull
```

`cfs-sync serve` serves `CFSSYNC1` read-only by default (`--allow-push` opts
into pushes) over `--stdio` (SSH default), `--listen-unix`, `--listen-tcp`, or
socket activation (`LISTEN_FD` / `LISTEN_FDS`), streaming CAS objects from
`objects/xx/<62-hex>` or `<cas>/sources.tsv` (`--no-copy` builder indexes).
Incoming objects are verified in pure Rust (`fsverity-sha256-12`), sealed with
kernel `fs-verity` (`--require-verity`, or skipped with `--unsigned`), and linked as `0444`.

## Receiver import

The receiver does not need `cfsctl` or a composefs daemon to accept a
repository. Copy `objects/` and `images/`, verify each object's fs-verity
digest against its `<xx>/<62-hex>` path name before enabling fs-verity, and
check image completeness before mounting:

```sh
rsync -a builder:/z/composefs/ /z/composefs/

find /z/composefs/objects -type f | while read -r o; do
  want=$(basename "$(dirname "$o")")$(basename "$o")
  fsverity measure "$o" >/dev/null 2>&1 || {
    actual=$(fsverity digest "$o" | awk '{print $1}' | sed 's/^sha256://')
    [ "$actual" = "$want" ] || { echo "BAD $o ($actual != $want)" >&2; exit 1; }
    fsverity enable "$o" && chmod 0444 "$o"
  }
done

composefs-info --basedir=/z/composefs/objects \
  missing-objects /z/composefs/images/refs/system.composefs
```

`fsverity digest` computes the Merkle digest in userspace before `fsverity enable`
turns on kernel verification, so corrupted or tampered objects are rejected
before entering the store. `missing-objects` must produce no paths before the
image is mounted with `verity=require`.

This full-tree `rsync` procedure is useful for bootstrapping or repair; normal
delivery can derive the missing digest set from the signed image and stream
only those objects, checking the digest and enabling fs-verity before atomically
publishing each one under `objects/xx/<62-hex>`.

## Garbage collection & hardlink checkouts

`nix-composefs gc` collects unreferenced objects in `<cas>/objects/xx/<62-hex>`
while remaining compatible with both bare C-style stores (no `meta.json`) and
`composefs-rs` repositories (with `meta.json`):

- **Anchors (`images/refs/**`, `streams/refs/**`, active `flock`):** Every EROFS
  image referenced under `images/refs/**` (plus any stream under `streams/refs/**`
  or any object/image holding an active `flock`, such as a mounted image) keeps
  its metadata blob and all referenced backing objects alive. Unreferenced EROFS
  images in `images/` are **not** anchors (even if hardlinked elsewhere), and
  unanchored `images/<digest>` symlinks are pruned.
- **Hardlink checkouts (`st_nlink > 1`):** Individual files in
  `objects/xx/<62-hex>` with `st_nlink > 1` are preserved even if no EROFS ref
  currently points to them. This mirrors OSTree `bare` hardlink checkouts:
  tools can check out verified files from `objects/xx/<62-hex>` via hardlinks
  into external directories, and `nix-composefs gc` will keep those objects in
  `objects/` until the external hardlinks are removed.
- **Sidecar tolerance:** Regular signature/metadata sidecar files (`*.sig`,
  `*.db.sig`, `*.basedir`) inside `images/` and `images/refs/` (created by
  `sign.sh image`) are ignored and preserved rather than aborting GC.

```sh
# Preview deletions without modifying /nix/var/cfs:
nix-cfs gc --dry-run

# Run GC:
nix-cfs gc
```

## Development

```sh
nix build .#nix-composefs
nix build .#deps

. ./env.sh
ncp-build
ncp-test
```

The bundle includes `nix-cfs`, `cfs-sync`, and `cfs-oci` (with legacy `nix-composefs` /
`composefs-sync` symlinks) plus standard composefs, EROFS, and fs-verity runtime tools.

## Deliberate boundaries

- No JSON filesystem manifest or Nix `.ls`/NAR parser: use the EROFS image as authority.
- Pure-Rust UEFI `db` RSA + Ed25519 signing/verification (`cfs-sync`) without OpenSSL, and direct Linux kernel mounting/unmounting (`cfs-sync mount` / `umount`, with `mount.composefs` fallback on `< 6.12` kernels); unit definitions ship in `lib/systemd/system/` and `etc/mesh-init/`.
- `meta.json` is strictly optional: defaults without `meta.json` are
  `fsverity-sha256-12` and EROFS V1, matching bare C `composefs` stores and
  `composefs-rs` defaults.
