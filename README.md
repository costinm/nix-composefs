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
is `/nix/var/cfs`, default image suffix is `.cfs`, and fixed defaults (`fsverity-sha256-12`
with 4 KiB blocks and EROFS V1 64-byte inline threshold) are used without `meta.json`.

The shared CAS core lives in `crates/cfs-cas`; `cfs-sync`
(`crates/composefs-sync`) is a standalone OpenSSL-free binary for SSH/`unix://`/`tcp://`
CAS sync (`ls`, `pull`, `push`, `serve`), pure-Rust image signing (`cfs-sync sign`),
verification (`cfs-sync verify`), A/B slots (`cfs-sync slot`), and direct read-only
mounting (`cfs-sync mount` / `umount`). `cfs-oci` (`crates/cfs-oci`) handles
read-only OCI Distribution serving (`serve`, `prune-cache`) and all OCI pulls (`pull`).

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

Install into `$HOME/opt/cfs` once (and add `$HOME/opt/cfs/bin` to `PATH` via project `env.sh`):

```sh
nix build .#nix-composefs -o "$HOME/opt/cfs"   # use path:.#nix-composefs for local uncommitted edits
```

Every machine shares a single CAS repository at `/nix/var/cfs`:

```sh
nix-cfs init                               # once per machine: creates /nix/var/cfs, config, builder.key
nix build .#app -o target/app              # use path:.#app for local uncommitted edits
nix-cfs build target/app                   # packs -> /nix/var/cfs/images/refs/app.cfs + builder .sig
```

`nix-cfs build <TARGET>` follows symlinks, names the ref `<TARGET>.cfs`
(override with `--image`), queries `nix-store -qR` when `<TARGET>` resolves into
`--store`, or packs the directory tree otherwise. `--cas` defaults to
`$CFS_CAS` or `/nix/var/cfs` (`--store` defaults to `/nix/store`).
You can also pipe store paths via stdin or `--paths`:

```sh
nix-store -qR /nix/store/xxx-package | nix-cfs build --image system
```

- When `<cas>` and `<store>` share a filesystem: defaults to **in-place** when
  permitted, else `FICLONE` CoW reflink without mutating source files (`--copy`).
- Pass `--no-copy` (`--direct`) on builders/CI to compute userspace fs-verity
  digests and index `/nix/store` paths in `<cas>/sources.redb` without copying objects.
- Pass `--no-sign` to skip automatic builder signing (`$CFS_NO_SIGN=1`).

Optional diagnostic commands (not needed in regular project builds):

```sh
nix-cfs ls
nix-cfs info system
nix-cfs diff app-a app-b
```

To import an arbitrary directory tree into `<cas>/objects` and create `<DIR>.cfs`:

```sh
nix-cfs import /path/to/dir
sudo cfs-sync mount dir                # verifies and mounts at /mnt/dir
```

## Checkout & Nix DB registration

`nix-cfs checkout` materializes a `.cfs` EROFS image (or a subpath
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
are retained automatically by `nix-cfs gc`.

Why use `.cfs` EROFS images as the checkout manifest rather than Nix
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
cfs-oci serve --listen 127.0.0.1:15031
cfs-oci pull http://127.0.0.1:15031/cfs/firmware
```

`cfs-oci serve` serves HTTP/1.1 GET/HEAD on `/v2/composefs/<ref>` and `/v2/cfs/<ref>`
over stdin/stdout by default (`mesh-init` `Accept = true`; pass `--listen` for ad-hoc
local TCP), and `cfs-oci prune-cache --keep-releases N` prunes stale tag history.
`cfs-oci pull` supports OCI remotes (`http://`, `https://`, `oci://`, `ocidir://`)
natively; see [docs/advanced.md](docs/advanced.md) for tag semantics
(`latest`, `sharded`, `single`, `from-...`, `since-...`).

## Sync, Sign, Verify & Mount (`cfs-sync`)

`cfs-sync` (`crates/composefs-sync`) is a standalone, OpenSSL-free binary for
verified sync, detached signing (`sign`), signature verification (`verify`),
and shell-free verified read-only mounting (`mount` / `umount`):

```sh
cfs-sync pull builder/app          # verifies signature by default (UEFI db or /nix/var/cfs/config)
cfs-sync sign app                  # signs app.cfs using ~/.config/initos/signing (or /var/run/secrets/uefi-keys), replacing prior sigs
sudo cfs-sync mount app            # verifies and mounts read-only at /mnt/app
sudo cfs-sync umount app           # unmounts /mnt/app
cfs-sync pull --unsigned builder/app  # explicit unverified dev pull
```

Optional verification check (`pull` and `mount` already verify automatically): `cfs-sync verify app`.

`cfs-sync serve` serves `CFSSYNC1` read-only by default (`--allow-push` opts
into pushes) over stdin/stdout (`--stdio`, SSH, or `mesh-init` `Accept = true`
socket activation), streaming CAS objects from
`objects/xx/<62-hex>` or `<cas>/sources.redb` (`--no-copy` builder indexes).
Incoming objects are verified in pure Rust (`fsverity-sha256-12`), sealed with
kernel `fs-verity` (`--require-verity`, or skipped with `--unsigned`), and linked as `0444`.
Use `cfs-sync ls <remote>` to discover available refs and versions on a `builder` or `signer`.

## Receiver import

Prefer `cfs-sync pull` (which verifies signatures, checks digests, and enables
kernel `fs-verity` automatically) or `cfs-sync verify` after copying a CAS root
to `/nix/var/cfs`:

```sh
cfs-sync pull builder/system.cfs
# Or manual bootstrap via rsync into /nix/var/cfs:
rsync -a builder:/nix/var/cfs/ /nix/var/cfs/

find /nix/var/cfs/objects -type f | while read -r o; do
  want=$(basename "$(dirname "$o")")$(basename "$o")
  fsverity measure "$o" >/dev/null 2>&1 || {
    actual=$(fsverity digest "$o" | awk '{print $1}' | sed 's/^sha256://')
    [ "$actual" = "$want" ] || { echo "BAD $o ($actual != $want)" >&2; exit 1; }
    fsverity enable "$o" && chmod 0444 "$o"
  }
done

composefs-info --basedir=/nix/var/cfs/objects \
  missing-objects /nix/var/cfs/images/refs/system.cfs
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

`nix-cfs gc` collects unreferenced objects in `<cas>/objects/xx/<62-hex>`:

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
  into external directories, and `nix-cfs gc` will keep those objects in
  `objects/` until the external hardlinks are removed.
- **Sidecar tolerance:** Regular signature sidecar files (`*.sig`, `*.db.sig`)
  inside `images/` and `images/refs/` are ignored and preserved rather than aborting GC.

```sh
# Preview deletions without modifying /nix/var/cfs:
nix-cfs gc --dry-run

# Run GC:
nix-cfs gc
```

## Development

```sh
. ./env.sh
ncp-build
ncp-test
ncp-install      # nix build path:.#nix-composefs -o "$HOME/opt/cfs"
```

The bundle includes `nix-cfs`, `cfs-sync`, and `cfs-oci` (with legacy `nix-composefs` /
`composefs-sync` symlinks) plus standard composefs, EROFS, and fs-verity runtime tools.

## Deliberate boundaries

- No JSON filesystem manifest or Nix `.ls`/NAR parser: use the EROFS image as authority.
- Pure-Rust UEFI `db` RSA + Ed25519 signing/verification (`cfs-sync`) without OpenSSL, and direct Linux `>= 6.15` kernel mounting/unmounting (`cfs-sync mount` / `umount`); unit definitions ship in `lib/systemd/system/` and `etc/mesh-init/`.
- Built-in defaults are always `fsverity-sha256-12` and EROFS V1 without requiring `meta.json`.
