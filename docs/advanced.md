# CFS Advanced Usage & Reference

Companion to [flow.md](flow.md). Covers rootless `bwrap` builds, `--unsigned` and dev workflows, OCI remotes, packaged `mesh-init`/`systemd` units, multi-builder verification, and config/env tuning.

## Rootless `/nix` via `bwrap`

Avoid root completely by bind-mounting a user-owned store onto `/nix` inside a user/mount namespace. Pass `--option sandbox false` to `nix build` inside the `bwrap` namespace (or let `bwrap` provide the build namespace when nested Nix sandboxing is unavailable):

```sh
mkdir -p ~/.local/share/nix/var/cfs ~/.local/share/nix/store
bwrap --dev-bind / / --bind ~/.local/share/nix /nix -- sh -c '
  nix-cfs init
  nix build --option sandbox false .#nixtarget -o target/app
  nix-cfs build target/app
'
```

## Dev & Unsigned Workflows

- **`--unsigned` (single dev/trusted-transport flag):** skips signature checks as well as kernel `fs-verity` and `fsync` (still verifies wire digests and sets `0444`). Fast and suitable over SSH/HTTPS when trusting the remote, or on filesystems without `fs-verity`. Mount without `verity=require`:
  ```sh
  cfs-sync pull --unsigned builder/app
  ```
- **Skip builder CAS object copies (`--no-copy` / `--direct`):** computes userspace fs-verity digests and indexes `/nix/store` paths in `/nix/var/cfs/sources.fval` (with `sources.log` append delta, stat cache, and legacy `sources.tsv` read fallback) with zero CAS duplication (ideal for CI / GitHub Actions):
  ```sh
  nix-cfs build target/app --no-copy --no-sign
  ```
- **Native-redirect EROFS & virtual `objects/xx/` (`--native`):** opt-in mode on `nix-cfs build` / `nix-cfs import` (`RedirectMode::Native`, canonical DFS-sorted `trusted.overlay.redirect`, image stored at `images/<64-hex>`, implies `--no-copy` unless `--copy`) paired with `cfs-sync pull --native <DIR>` (reuses matching files via `sources.fval`, writes missing payloads directly under `<DIR>` with kernel `fs-verity`, hardlinks duplicates, records `<ref>.basedir`):
  - **Live-mount upgrades:** `renameat` replaces immutable `fs-verity` files atomically under `<DIR>`. If an older EROFS version is still mounted on the same `<DIR>`, newly opened backing files that changed will return `EIO` until remounted on the new EROFS; use per-release or per-slot backing directories (e.g. `/var/lib/cfs-data/myapp-v2`) when zero-downtime live remounts are required.
- **Trust a builder key on dev/test workers:** add `pub_key = /path/to/builder.pub` (or base64 key) to `/nix/var/cfs/config`, or pass `--pub-key ...` on pull. Never trust builder keys or set `--unsigned` on production workers.
- **Explicit copy vs strict in-place build:** `nix-cfs build` defaults to auto (`in-place` when writable on same FS, else CoW `FICLONE`/copy). Override with `--copy`, `--in-place`, or `--no-copy`.

## OCI Remotes & Serving (`cfs-oci`)

`cfs-oci` handles OCI Distribution pulls and serving (`oci://`, `http://`, `https://`, `ocidir://`, or bare `registry.example/prefix`):

```sh
# Set an OCI base in /nix/var/cfs/config (or pass --remote / $CFS_REMOTE):
remote = http://127.0.0.1:5000/composefs
# Or remote = oci://ghcr.io/myorg/cfs  |  ocidir:///srv/oci-layout

cfs-oci pull app                  # verifies EROFS signature first, then fetches missing objects
cfs-oci pull ghcr.io/myorg/app:v2 # explicit OCI image + tag saved locally as app.cfs
```

(Single-binary builds can also enable optional `oci` feature on `composefs-sync` via `cargo build -p composefs-sync --features oci` for `cfs-sync pull <oci-url>`.)

`cfs-oci serve` serves read-only HTTP GET/HEAD on `/v2/composefs/<ref>` and `/v2/cfs/<ref>` (including detached `.sig` / `.<key-id>.db.sig` / `.basedir` sidecars). Deploy it under `mesh-init` via [cfs-oci.toml](../etc/mesh-init/cfs-oci.toml) (`Accept = true`), where each accepted connection spawns `cfs-oci serve` on stdin/stdout; pass `--listen 127.0.0.1:5000` only for ad-hoc local testing:

```sh
cfs-oci prune-cache --keep-releases 30
```

## Packaged Services & SSH Isolation

Service files live under [lib/systemd/system/](../lib/systemd/system/) and [etc/mesh-init/](../etc/mesh-init/) and are installed into `lib/systemd/system/` and `etc/mesh-init/` (matching `/opt/<NAME>/etc/mesh-init/` and `/home/system/etc/mesh-init/`) by [flake.nix](../flake.nix) and [Dockerfile](../Dockerfile), invoking `cfs-sync` and `cfs-oci` directly without shell scripts:

- **Restricted SSH serving (recommended):** add a forced command in `~cfs/.ssh/authorized_keys` (no running daemon needed):
  ```text
  command="cfs-sync serve --stdio",no-port-forwarding,no-X11-forwarding,no-agent-forwarding ssh-ed25519 AAAA...
  ```
- **Socket-activated services (`mesh-init`):**
  - [cfs-oci.toml](../etc/mesh-init/cfs-oci.toml): on-demand read-only `cfs-oci serve` on `127.0.0.1:5000`.
  - [cfs-sync.toml](../etc/mesh-init/cfs-sync.toml): optional on-demand read-only `cfs-sync serve` on `/run/mesh/cfs-sync/sync.sock` (pass `--allow-push` only where pushes are needed).
- **Verified read-only worker mounts (`cfs-sync mount` / `cfs-sync umount`):** validates `<NAME>`, verifies signatures before mounting (using `<ref>.basedir` when present, else `<cas>/objects`), and attaches the read-only composefs overlay with `verity=require` via the Linux `>= 6.15` kernel new-mount API directly. Pass `--restricted` (used by [cfs-mount@.service](../lib/systemd/system/cfs-mount@.service) and [cfs-mount.toml](../etc/mesh-init/cfs-mount.toml) with `CAP_SYS_ADMIN` only) to lock CAS to `/nix/var/cfs`, mountpoint to `/mnt/<NAME>`, and ignore `--cas`/`CFS_*`/`--unsigned`.

## Signing & Multi-Builder Pools

- `cfs-sync sign app`: signs `app.cfs` in `/nix/var/cfs/images/refs/` using `--keys <DIR>` (`db.key` + `db.crt` and any `<key-id>/db.{key,crt}` rotation subdirs, plus optional `image_key.pem`/`builder.key`). Pass `--replace-sigs` to strip old builder `.sig` files when re-signing.
- `cfs-sync verify app`: verifies a CAS ref or direct image path using the same rules as `pull`.
- Multi-builder determinism check: verifies every builder's signature and asserts byte-for-byte equal EROFS fs-verity digests before fetching objects from the first builder:
  ```sh
  cfs-sync pull builder1/app builder2/app
  ```

## `/nix/var/cfs/config` Reference

Flat `key = value` file (`$CFS_CONFIG` or `<cas>/config`):

| Key | Description |
| --- | --- |
| `remote` | Default remote for `pull`/`push` (`signer`, `ssh://...`, `tcp://...`, `unix://...`, `oci://...`, `http://...`, `ocidir://...`). |
| `verify_db` | `true`/`false`: verify `.<key-id>.db.sig` against UEFI `db`. |
| `cert` | Path to X.509 DER/PEM certificate (repeatable). |
| `pub_key` | Base64 Ed25519 key or key file path (repeatable). |
| `efi_path` | Override `/sys/firmware/efi/efivars`. |
| `sign_keys` | Default directory for `cfs-sync sign` (`db.key`/`db.crt`, subdirs). |
| `db_key`, `db_cert` | Explicit single RSA key/cert paths for `cfs-sync sign`. |
| `builder_key`, `builder_pub` | Builder Ed25519 keypair paths (defaults: `keys/builder.key`, `builder.pub`). |
| `ssh_opt` | Extra SSH flags (repeatable, e.g. `ssh_opt = -i ~/.ssh/cfs_ed25519`). |
| `unsigned` | `true`/`false`: default `--unsigned` on `pull`/`serve`. |

## Environment Variables

### Important

| Variable | Effect |
| --- | --- |
| `CFS_CAS` | CAS root override (default `/nix/var/cfs`). |
| `CFS_REMOTE` | Default `pull`/`push` remote (`HOST`, `ssh://`, `oci://`, etc.). |
| `CFS_PUB_KEY` | Comma-separated Ed25519 pubkey(s) or paths. |
| `CFS_SIGN_KEYS` | Signing keys directory (fallback `/var/run/secrets/uefi-keys`). |
| `CFS_UNSIGNED` | `1`/`true`: skip signature check, kernel `fs-verity`, and `fsync` on `pull`. |
| `CFS_OCI_TOKEN` | Bearer token for authenticated OCI HTTPS pulls. |

### Legacy / Less common

Set persistent tuning options in `/nix/var/cfs/config` rather than environment variables where possible:

| Variable | Effect |
| --- | --- |
| `COMPOSEFS_CAS` | Legacy alias for `CFS_CAS`. |
| `SECRETS` | Legacy alias for `CFS_SIGN_KEYS`. |
| `GITHUB_TOKEN` | Fallback bearer token for GHCR OCI pulls when `CFS_OCI_TOKEN` is unset. |
| `CFS_CONFIG` | Override config file path (default `<cas>/config`). |
| `CFS_EFI_PATH` | Override UEFI efivars directory (`/sys/firmware/efi/efivars`). |
| `CFS_NO_SIGN` | `1`/`true`: skip automatic builder signing on `nix-cfs build`/`import`. |
