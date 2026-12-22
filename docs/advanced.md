# Advanced Usage & Reference

Companion to [flow.md](flow.md).

## CLI Reference

### `nix-cfs`

| Command | Action |
| --- | --- |
| `init` | Create `/nix/var/cfs`, default `config`, and builder Ed25519 keypair |
| `build <TARGET>` | Pack a Nix closure (or dir) into a container-rootfs `.cfs` image |
| `pack <IMAGE> --bin/--file/--dir/--symlink` | Assemble a flat normalized non-Nix bundle (adds `/opt/<NAME> -> ..`) |
| `commit <TARGET>` | Zero-copy in-place hardlink + `fs-verity` into CAS (same FS) |
| `import <DIR>` | Copy/CoW (`FICLONE`) directory into CAS; source stays R/W |
| `checkout <IMAGE> [<DEST>]` | Hardlink read-only CAS objects (`nix/store` + DB import, custom dir, or `--opt`) |
| `export <IMAGE> <DEST>` | Copy/CoW independent writable files out of CAS |
| `ls`, `info <REF>`, `diff <A> <B>` | Inspect local refs, image metadata, and filesystem deltas |
| `gc [--dry-run]` | Collect unreferenced objects while keeping refs, locks, and `st_nlink > 1` hardlinks |

### `cfs-sync`

| Command | Action |
| --- | --- |
| `serve` | Serve `CFSSYNC1` on stdin/stdout (SSH or socket-activated; read-only by default) |
| `ls <REMOTE>` | List remote refs, digests, sizes, and sidecars |
| `pull [--next] <REMOTE/REF>` | Pull ref + missing objects, verify signature, seal `fs-verity` |
| `push <REMOTE/REF>` | Push ref + missing objects to a peer started with `--allow-push` |
| `keygen [DIR]` | Generate Ed25519 signing keypair (`image_key.raw` + `image_key.pub`) |
| `sign [--versioned] <REF>` | Sign image with Ed25519 and/or RSA UEFI `db` keys |
| `verify <REF>` | Verify image signature against config / CLI keys / UEFI `db` |
| `mount <NAME> [DIR]` / `umount` | Verify and mount/unmount read-only via Linux `>= 6.15` new-mount API (use `--restricted` in service units) |
| `slot status\|switch\|rollback\|promote\|mount-all` | Manage atomic A/B (`-stable`/`-next`) versioned slots |

### `cfs-oci`

| Command | Action |
| --- | --- |
| `serve [--listen ADDR]` | Read-only OCI Distribution HTTP/1.1 server (stdin/stdout default) |
| `pull [--next] <TARGET>` | Pull composefs image from `oci://`, `http(s)://`, or `ocidir://` |
| `prune-cache --keep-releases N` | Prune old cached OCI tag history |

## Rootless `/nix` Builds via `bwrap`

```sh
mkdir -p ~/.local/share/nix/var/cfs ~/.local/share/nix/store
bwrap --dev-bind / / --bind ~/.local/share/nix /nix -- sh -c '
  nix-cfs init
  nix build --option sandbox false .#app -o target/app
  nix-cfs build target/app
'
```

## Dev, `--no-copy`, and `--native` Modes

- **`--unsigned`:** skips signature checks, kernel `fs-verity`, and per-object `fsync` (still verifies wire digests and sets `0444`). For dev or trusted transports only:
  ```sh
  cfs-sync pull --unsigned builder/app
  ```
  Production mounts go through `--restricted` service units; invoking `cfs-sync mount --unsigned app` directly as root is strictly for local dev/debugging.
- **`--no-copy` (`--direct`):** computes userspace fs-verity digests and indexes source paths in `<cas>/sources.redb` without copying objects into `<cas>/objects`:
  ```sh
  nix-cfs build target/app --no-copy --no-sign
  ```
- **`--native`:** keeps `objects/xx/` virtual by storing canonical tree redirects (`trusted.overlay.redirect`). Workers pull into an allowlisted native directory (`<cas>/native/<stem>` or `/var/lib/cfs/native/<stem>`), then activate the restricted mount unit:
  ```sh
  nix-cfs pack myapp --native --bin ./myapp
  cfs-sync pull --native /nix/var/cfs/native/myapp myapp
  systemctl start cfs-mount@myapp
  ```
  Use per-version directories (e.g. `/nix/var/cfs/native/myapp-2`) for zero-downtime live remounts; overwriting a file backing an active mount returns `EIO` until remounted.
- **Builder key trust (dev only):** add `pub_key = /path/to/builder.pub` in `<cas>/config` or pass `--pub-key ...` on pull.
- **Build modes:** `nix-cfs build` defaults to auto (`in-place` when writable on the same FS, else CoW `FICLONE`/copy). Override with `--copy`, `--in-place`, or `--no-copy`.

## Local Trees (`pack`, `commit`/`checkout`, `import`/`export`)

```sh
# Deterministic non-Nix bundle (uid/gid=0, normalized modes/mtime, /opt/myapp -> ..):
nix-cfs pack myapp --bin ./myapp --file app.toml:etc/app.toml --dir assets:share/myapp

# Normalized directory import:
nix-cfs import --normalize --mtime 1700000000 --image myapp ./stage

# Unprivileged $HOME/opt A/B hardlink checkout:
nix-cfs checkout --opt --prune myapp          # add --copy across filesystems

# Zero-copy in-place commit & hardlink checkout (same FS, 0444/0555, fs-verity):
nix-cfs commit ./tree
nix-cfs checkout app --require-verity         # 1-arg: /nix/store + nix-store --load-db (requires /nix/store write access)
nix-cfs checkout app /srv/app                 # 2-arg: full rootfs

# Cross-FS R/W copy/CoW (FICLONE, st_nlink == 1):
nix-cfs import ./src-tree
nix-cfs export app /srv/app-rw
```

## Inspection (`ls`, `info`, `diff`)

```sh
nix-cfs ls [PREFIX] [--json]
nix-cfs info <REF> [--json]
nix-cfs diff <REF_A> <REF_B> [--json]
cfs-sync ls <REMOTE> [--prefix ...] [--json]
```

## OCI Serving & Pulling (`cfs-oci`)

`cfs-oci serve` speaks HTTP/1.1 GET/HEAD on stdin/stdout by default (`Accept=yes` socket activation) at `/v2/composefs/<ref>` and `/v2/cfs/<ref>`. Pass `--listen 127.0.0.1:15031` only for ad-hoc local testing.

```sh
# /nix/var/cfs/config:
remote = http://127.0.0.1:15031/composefs
# or: remote = oci://ghcr.io/myorg/cfs  |  ocidir:///srv/oci-layout

cfs-oci pull app
cfs-oci pull ghcr.io/myorg/app:v2
cfs-oci prune-cache --keep-releases 30
```

To publish to an external OCI registry (e.g. GHCR), run `cfs-oci serve --listen 127.0.0.1:15031` and mirror with `crane copy` or `skopeo copy`:

```sh
crane copy 127.0.0.1:15031/cfs/app:latest ghcr.io/myorg/cfs/app:latest
```

## Services & SSH Isolation

Packaged units ship in [lib/systemd/system/](../lib/systemd/system/) (`cfs-mount@.service`, `cfs-mount-all.service`, `cfs-oci.socket`, `cfs-oci@.service`) and an example [etc/mesh-init/cfs-mount.toml](../etc/mesh-init/cfs-mount.toml):

- **Restricted OpenSSH pull user (`~cfs/.ssh/authorized_keys`):**
  ```text
  command="/usr/bin/cfs-sync serve --stdio",restrict ssh-ed25519 AAAA...
  ```
- **Push over SSH (`--allow-push`):** `cfs-sync serve` is read-only by default. Opt in explicitly on trusted targets:
  ```sh
  cfs-sync push host/app \
    --remote-cmd 'cfs-sync serve --allow-push --require-verity'
  ```
- **Socket-activated OCI (`systemd`):** during root host setup, pre-create `/nix/var/cfs/cache/oci` owned by `cfs:cfs` and run `systemctl enable --now cfs-oci.socket`.
- **Restricted mount service:** `cfs-mount@.service`, `cfs-mount-all.service`, and `cfs-mount.toml` are the intended mount interface (not interactive `sudo`). They lock CAS to `/nix/var/cfs`, ignore `CFS_*` env vars, require `<cas>/config` (or UEFI `db`) signatures + `verity=require`, and cache per-image fs-verity sealing completion under `<cas>/cache/verity/<erofs_digest>`. When `/run/initos/verified` exists, mount also fails closed unless the EROFS image fd itself has kernel `fs-verity` enabled matching the verified digest.

## Signing & Multi-Builder Verification

- `cfs-sync keygen [DIR] [--force]`: generates `image_key.raw` (`0600`) and `image_key.pub` (`0644`) under `$XDG_CONFIG_HOME/cfs/keys` or `$HOME/.config/cfs/keys`.
- `cfs-sync sign [--versioned] <REF>`: searches keys in order: `--keys <DIR>` -> `$CFS_SIGN_KEYS` -> `config.sign_keys` -> `$XDG_CONFIG_HOME/cfs/keys` -> `$HOME/.config/cfs/keys` -> `$XDG_CONFIG_HOME/initos/signing` -> `$HOME/.config/initos/signing` -> `/var/run/secrets/uefi-keys`. Supports Ed25519 (`image_key.pem`/`image_key.raw`/`builder.key`) and UEFI `db` RSA (`db.key`/`db.crt` + `<key-id>/db.{key,crt}` rotation subdirs).
- Multi-builder determinism check (verifies each builder's signature and asserts identical EROFS digests before fetching objects):
  ```sh
  cfs-sync pull builder1/app builder2/app
  ```

## `/nix/var/cfs/config` Reference

Flat `key = value` file (`$CFS_CONFIG` or `<cas>/config`):

| Key | Description |
| --- | --- |
| `remote` | Default remote (`signer`, `ssh://cfs@HOST:22`, `mux:///...`, `tcp://...`, `unix://...`, `oci://...`, `http(s)://...`, `ocidir://...`). |
| `verify_db` | `true`/`false`: verify `.<key-id>.db.sig` against UEFI `db` (or exported `/run/initos/db*`). |
| `cert` | Path to X.509 DER/PEM certificate (repeatable). |
| `pub_key` | Base64 Ed25519 key or key file path (repeatable). |
| `efi_path` | Override `/sys/firmware/efi/efivars`. |
| `sign_keys` | Default directory for `cfs-sync sign`. |
| `db_key`, `db_cert` | Explicit single RSA key/cert paths for `cfs-sync sign`. |
| `builder_key`, `builder_pub` | Builder Ed25519 keypair paths (defaults: `keys/builder.key`, `builder.pub`). |
| `ssh_cmd` | Custom SSH / transport client command (same as `--ssh` / `--rsh`). |
| `ssh_opt` | Extra SSH flags (repeatable, e.g. `ssh_opt = -i ~/.ssh/cfs_ed25519`). |
| `unsigned` | `true`/`false`: default `--unsigned` on `pull`/`serve`. |

## Environment Variables

| Variable | Effect |
| --- | --- |
| `CFS_CAS` | CAS root override (default `/nix/var/cfs`). |
| `CFS_CONFIG` | Override config file path (default `<cas>/config`). |
| `CFS_REMOTE` | Default `pull`/`push` remote. |
| `CFS_PUB_KEY` | Comma-separated Ed25519 pubkey(s) or paths. |
| `CFS_SIGN_KEYS` | Signing keys directory override. |
| `CFS_EFI_PATH` | Override UEFI efivars directory (`/sys/firmware/efi/efivars`). |
| `CFS_UNSIGNED` | `1`/`true`: skip signature check, kernel `fs-verity`, and `fsync` on `pull`. |
| `CFS_NO_SIGN` | `1`/`true`: skip automatic builder signing on `nix-cfs build`/`import`/`pack`. |
| `CFS_OCI_TOKEN` | Bearer token for authenticated OCI HTTPS pulls (`GITHUB_TOKEN` fallback for GHCR). |
| `CFS_SYNC_SSH` | Override SSH command for `ssh://` remotes (and fallback for `mux://`). |
| `CFS_SYNC_MESH` | Override client command for `mux://` remotes (overridden by `--ssh`). |
