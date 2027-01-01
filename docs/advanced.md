# Advanced Usage & Reference

Companion to [flow.md](flow.md) and [protocol.md](protocol.md).

## Trust Roots & Verification

- **Detached signature format:** `<image>.<16-hex-key-id>.sig` for both algorithms.
  - Ed25519: `key_id` is the first 16 lowercase hex chars of `SHA-256(raw-32B-pubkey)`. Trusted file may be raw 32 bytes, base64 32 bytes, or RFC 8410 Ed25519 SPKI PEM (`-----BEGIN PUBLIC KEY-----`).
  - RSA PKCS#1 v1.5 / SHA-256 (X.509): `key_id` is the first 16 lowercase hex chars of `SHA-256(SubjectPublicKeyInfo DER)`. Trusted file may be X.509 DER or PEM (`-----BEGIN CERTIFICATE-----`).
- **Direct O(1) lookup (no directory scan):**
  1. If `/run/trust/cfs` exists, verifiers open **only** `/run/trust/cfs/<key-id>` — **no fallback** to `/nix/var/cfs/trust` (the runtime creator must populate every trusted key there).
  2. Otherwise, verifiers open `/nix/var/cfs/trust/<key-id>` (or `$CFS_CAS/trust/<key-id>` outside `--restricted`). In regular-user mode (`~/.local/share/cfs`), verifiers check `~/.config/cfs/trust/<key-id>` (`$XDG_CONFIG_HOME/cfs/trust/<key-id>`) first and fall back to `<cas>/trust/<key-id>` only when the user config trust directory is absent.
- **Fail closed:** missing key files (`ENOENT`) advance to the next detached signature key ID on the image (supporting key rotation). Once `<dir>/<key-id>` exists, key-ID mismatch (file content hash != filename), parse error, algorithm mismatch, or invalid signature fails immediately with no fallback.
- **Ownership (no `/etc`):** `/run/trust/cfs` must be owned by the identity user or `root`; `/nix/var/cfs` must be owned by `root` or the trusted non-root identity UID. Dev machines where `/nix/var/cfs` is owned by `build` do not isolate against `build`.
- **No arbitrary key flags:** `mount`, `pull`, `verify`, and `slot` do not accept per-invocation key or certificate overrides; rotate keys by replacing files in `/run/trust/cfs/<key-id>` or `/nix/var/cfs/trust/<key-id>`.
- **TODO:** add signer-issued X.509 builder certificates (with a CN identifying builders, compatible with PKI/`ssh-mesh` certs) so signers can verify builder outputs without `--unverified`.

## CLI Reference

### `cfs`

| Command | Action |
| --- | --- |
| `init` | Optional explicit setup: create `<cas>`, `<cas>/trust/`, and default `worker.conf` (auto-runs on first command) |
| `import <DIR>` | Copy/CoW (`FICLONE`) directory into CAS; source stays R/W |
| `pack <IMAGE> --bin/--file/--dir/--symlink` | Assemble a flat normalized non-Nix bundle (always adds `/opt/<NAME> -> ..`) |
| `commit <TARGET>` | Zero-copy in-place hardlink + `fs-verity` into CAS (same FS) |
| `checkout [--pull] <IMAGE> [<DEST>]` | Plain directory extraction: 1-arg defaults to `/opt/<app>` (root/writable `/opt`) or `$HOME/opt/<app>`; 2-arg uses `<DEST>` |
| `export <IMAGE> <DEST>` | Copy/CoW independent writable files out of CAS |
| `ls [REMOTE] [PREFIX]`, `info <REF>`, `diff <A> <B>` | Inspect local or remote refs (minimal name/size/sigs for remote), image metadata, and filesystem deltas |
| `gc [--dry-run]` | Collect unreferenced objects while keeping refs, locks, and `st_nlink > 1` hardlinks |
| `serve [--receive]` | Serve refs and objects read-only on stdin/stdout (`9P2000.L`, SSH or socket-activated; `--receive` accepts one reverse-pull push; see [protocol.md](protocol.md)) |
| `pull [--next] <REMOTE/REF>` | Pull ref + missing objects (from peer host or local CAS dir `<DIR>:<REF>`, `<DIR>/<REF>`, `file://<DIR>`, `--remote <DIR>`), verify `.<key-id>.sig`, seal `fs-verity` |
| `push <REMOTE/REF>` | Push ref + missing objects via reverse-pull `9P2000.L` (`cfs serve --receive` on target) |
| `keygen [DIR]` | Generate Ed25519 signing keypair (`image_key.raw` + `image_key.pub`), export `<cas>/trust/<key-id>`, and print `key_id` |
| `sign <REF>` | Sign image with Ed25519 and/or RSA X.509 keys (`<ref>.<key-id>.sig`); auto-generates keypair + `<cas>/trust/<key-id>` on first sign |
| `verify <REF>` | Verify image detached signature against `/run/trust/cfs` or `<cas>/trust` |
| `mount <NAME> [DIR]` / `umount` | Verify and mount/unmount read-only via Linux `>= 6.15` new-mount API (`--restricted` in service units) |
| `slot status\|switch\|rollback\|promote\|mount-all` | Manage atomic A/B (`-stable`/`-next`) versioned slots |

### `nix-cfs`

| Command | Action |
| --- | --- |
| `build <TARGET>` | Pack a Nix closure into a container-rootfs `.cfs` image (use `cfs import`/`pack` for non-Nix dirs) |
| `commit <TARGET>` | Zero-copy in-place hardlink + `fs-verity` of a Nix closure into CAS |
| `checkout [--pull] <IMAGE>` | 1-arg only: hardlink `/nix/store/*` read-only and register paths via `nix-store --load-db` (unless `--no-import`) |

### `cfs-oci`

| Command | Action |
| --- | --- |
| `serve [--listen ADDR]` | Read-only OCI Distribution HTTP/1.1 server (stdin/stdout default) |
| `pull [--next] <TARGET>` | Pull image from `oci://`, `http(s)://`, or `ocidir://` |
| `prune-cache --keep-releases N` | Prune old cached OCI tag history |

## Rootless & Unverified Workflows

See [rootless.md](rootless.md) for zero-root, zero-mount non-Nix sync/checkout/export and rootless `/nix` builds via `bwrap`.

## Dev, `--no-copy`, and `--native` Modes

- **`--unverified`:** skips signature checks, kernel `fs-verity`, and per-object `fsync` (still verifies wire digests and sets `0444`). For dev or untrusted build fetches by a signer only:
  ```sh
  cfs pull --unverified builder/app
  ```
  Production mounts go through `--restricted` service units; `--unverified` is disallowed with `--restricted`.
- **`--no-copy`:** computes userspace fs-verity digests and indexes source paths in `<cas>/sources.redb` without copying objects into `<cas>/objects`:
  ```sh
  nix-cfs build target/app --no-copy --no-sign
  ```
- **`--native`:** keeps `objects/xx/` virtual by storing canonical tree redirects (`trusted.overlay.redirect`). Workers pull into an allowlisted native directory (`<cas>/native/<stem>` or `/var/lib/cfs/native/<stem>`), then activate the restricted mount unit:
  ```sh
  cfs pack myapp --native --bin ./myapp
  cfs pull --native /nix/var/cfs/native/myapp myapp
  systemctl start cfs-mount@myapp
  ```
  Use per-version directories (e.g. `/nix/var/cfs/native/myapp-2`) for zero-downtime live remounts; overwriting a file backing an active mount returns `EIO` until remounted.
- **Build modes:** `nix-cfs build` defaults to auto (`in-place` when writable on the same FS, else CoW `FICLONE`/copy). Override with `--copy` or `--no-copy` (use `nix-cfs commit` to require in-place hardlinks + `fs-verity`). All builds run identically as regular users with zero UID-based policy.

## Local Trees (`pack`, `commit`/`checkout`, `import`/`export`)

```sh
# Deterministic non-Nix bundle (uid/gid=0, normalized modes/mtime, /opt/myapp -> ..):
cfs pack myapp --bin ./myapp --file app.toml:etc/app.toml --dir assets:share/myapp

# Normalized directory import:
cfs import --normalize --mtime 1700000000 --image myapp ./stage

# Default plain checkout ($HOME/opt/myapp, or /opt/myapp if writable; auto-copies across FS):
cfs checkout myapp

# Zero-copy in-place commit & hardlink checkout (same FS, 0444/0555, fs-verity):
cfs commit ./tree
nix-cfs checkout app                          # /nix/store + nix-store --load-db + /opt/<stem> link
cfs checkout app /srv/app                     # 2-arg: full rootfs

# Cross-FS R/W copy/CoW (FICLONE, st_nlink == 1):
cfs import ./src-tree
cfs export app /srv/app-rw
```

## Inspection (`ls`, `info`, `diff`)

```sh
cfs ls [PREFIX] [--json]
cfs ls <REMOTE> [PREFIX] [--json]
cfs info <REF> [--json]
cfs diff <REF_A> <REF_B> [--json]
```

## OCI Serving & Pulling (`cfs-oci`)

`cfs-oci serve` speaks HTTP/1.1 GET/HEAD on stdin/stdout by default (`Accept=yes` socket activation) at `/v2/cfs/<ref>`, plus secondary read-only REST getters at `/refs`, `/refs/<ref>`, and `/objects/<xx>/<62-hex>` (see [protocol.md](protocol.md)). Pass `--listen 127.0.0.1:15031` only for ad-hoc local testing.

```sh
# /nix/var/cfs/worker.conf:
remote = http://127.0.0.1:15031/cfs
# or: remote = oci://ghcr.io/myorg/cfs  |  ocidir:///srv/oci-layout

# `cfs pull` (and `cfs checkout --pull`) automatically execs `cfs-oci` for HTTP/OCI/`ocidir://` remotes:
cfs pull app
cfs pull ghcr.io/myorg/app:v2
cfs-oci prune-cache --keep-releases 30
```

To publish to an external OCI registry (e.g. GHCR), run `cfs-oci serve --listen 127.0.0.1:15031` and mirror with `crane copy` or `skopeo copy`:

```sh
crane copy 127.0.0.1:15031/cfs/app:latest ghcr.io/myorg/cfs/app:latest
```

## Services & SSH Isolation

Packaged units ship in [lib/systemd/system/](../lib/systemd/system/) (`cfs-mount@.service`, `cfs-mount-all.service`, `cfs-oci.socket`, `cfs-oci@.service`) and an example [etc/mesh-init/cfs-mount.toml](../etc/mesh-init/cfs-mount.toml):

- **Restricted OpenSSH pull user (`~cfs/.ssh/authorized_keys`):** if the pull user does not own `/nix/var/cfs`, set `CFS_CAS=/nix/var/cfs`:
  ```text
  command="CFS_CAS=/nix/var/cfs /usr/bin/cfs serve",restrict ssh-ed25519 AAAA...
  ```
- **Socket-activated OCI (`systemd`):** during root host setup, pre-create `/nix/var/cfs/cache/oci` owned by `cfs:cfs` and run `systemctl enable --now cfs-oci.socket` (`cfs-oci@.service` sets `Environment=CFS_CAS=/nix/var/cfs`).
- **Restricted mount service:** `cfs-mount@.service`, `cfs-mount-all.service`, and `cfs-mount.toml` are the intended mount interface (not interactive `sudo`). They lock CAS to `/nix/var/cfs`, ignore `CFS_*` env vars, disallow `--unverified`, require a matching key in `/run/trust/cfs/<key-id>` (exclusive when present) or `/nix/var/cfs/trust/<key-id>` plus `verity=require`, and cache per-image fs-verity sealing completion under `<cas>/cache/verity/<erofs_digest>`. When `/run/initos/verified` exists, mount also fails closed unless the EROFS image fd itself has kernel `fs-verity` enabled matching the verified digest.

## Signing & Multi-Builder Verification

- `cfs keygen [DIR] [--force]`: generates `image_key.raw` (`0600`) and `image_key.pub` (`0644`) under `$XDG_CONFIG_HOME/cfs/keys` or `$HOME/.config/cfs/keys`, exports `<cas>/trust/<key-id>`, and prints `key_id` plus the trust install command.
- `cfs sign <REF>`: searches keys in order: `--keys <DIR>` -> `sign_keys` in `~/.config/cfs/signer.conf` -> `$XDG_CONFIG_HOME/cfs/keys` -> `$HOME/.config/cfs/keys`. If neither `--keys` nor `sign_keys` is set and the default directory has no keys, it auto-generates an Ed25519 keypair and exports `<cas>/trust/<key-id>`. Supports Ed25519 (`image_key.pem`/`image_key.raw` + `<subdir>/image_key.{pem,raw}` rotation subdirs) and RSA X.509 pairs (`rsa.{key,crt}` + `<subdir>/` rotation subdirs). Always writes `.<16-hex-key-id>.sig`.
- Multi-builder determinism check (verifies each builder's detached signature and asserts identical EROFS digests before fetching objects):
  ```sh
  cfs pull builder1/app builder2/app
  ```

## Configuration Files (Worker vs Builder/Signer)

Configuration is strictly split between workers and builders/signers (flat `key = value` files; unknown keys are rejected):

### Worker (`worker.conf`)

Path: `$CFS_CONFIG` if set, else `$XDG_CONFIG_HOME/cfs/worker.conf` (`~/.config/cfs/worker.conf`) in regular-user mode, else `<cas>/worker.conf`.

| Key | Description |
| --- | --- |
| `remote` | Default pull remote (`signer`, `ssh://cfs@HOST:22`, `mux:///...`, `tcp://...`, `unix://...`, `file:///...`, local CAS dir, `oci://...`, `http(s)://...`, `ocidir://...`). |
| `unverified` | `true`/`false`: override signature verification on `pull`/`serve`/`mount` (defaults to `true` for regular-user `cfs` over `ssh://`/`mux://`/`unix://`, which also skip download/checkout hashing unless `--verify` is passed; defaults to `false` for root/owner `/nix/var/cfs`, `tcp://`, `cfs-oci pull`, and `mount`; ignored by `verify` and `--restricted`). |

### Builder / Signer (`signer.conf`)

Path: `$XDG_CONFIG_HOME/cfs/signer.conf` (`~/.config/cfs/signer.conf`). Never reads `$CFS_CONFIG` or `<cas>/worker.conf`.

| Key | Description |
| --- | --- |
| `sign_keys` | Default directory for `cfs sign` (default: `~/.config/cfs/keys`). |
| `remote` | Default `pull` / `ls` fallback remote. |

## Environment Variables

| Variable | Effect |
| --- | --- |
| `CFS_CAS` | CAS root override. On workers, when unset, uses `/nix/var/cfs` if `root` or matching owner UID of `/nix/var/cfs` (or nearest existing ancestor); otherwise regular-user mode uses `$XDG_DATA_HOME/cfs` or `~/.local/share/cfs`. Builds (`nix-cfs build`, `cfs import`/`pack`) always run identically as regular users with userspace hashing. |
| `CFS_CONFIG` | Override worker config file path (default `<cas>/worker.conf`, or `~/.config/cfs/worker.conf` in regular-user mode). Never affects `signer.conf`. |
| `CFS_REMOTE` | Default `pull`/`ls` remote. |
| `CFS_UNVERIFIED` | `1`/`true` or `0`/`false`: override signature checks, kernel `fs-verity`, and `fsync` (in regular-user mode, authenticated `cfs` transports also skip hashing unless `--verify`, `CFS_UNVERIFIED=0`, or `unverified = false`; ignored by `verify` and `--restricted`). |
| `CFS_OCI_TOKEN` | Bearer token for authenticated OCI HTTPS pulls. |
