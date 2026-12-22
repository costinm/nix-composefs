# CFS Advanced Usage & Reference

Companion to [flow.md](flow.md). Covers rootless `bwrap` builds, `--unsigned` and dev workflows, OCI remotes, packaged `mesh-init`/`systemd` units, multi-builder verification, and config/env tuning.

## Rootless `/nix` via `bwrap`

Avoid root completely by bind-mounting a user-owned store onto `/nix` inside a user/mount namespace. Pass `--option sandbox false` to `nix build` inside the `bwrap` namespace (or let `bwrap` provide the build namespace when nested Nix sandboxing is unavailable):

```sh
mkdir -p ~/.local/share/nix/var/cfs ~/.local/share/nix/store
bwrap --dev-bind / / --bind ~/.local/share/nix /nix -- sh -c '
  nix-cfs init
  nix build --option sandbox false .#app -o target/app
  nix-cfs build target/app
'
```

## Dev & Unsigned Workflows

- **`--unsigned` (single dev/trusted-transport flag):** skips signature checks as well as kernel `fs-verity` and `fsync` (still verifies wire digests and sets `0444`). Fast and suitable over SSH/HTTPS when trusting the remote, or on filesystems without `fs-verity`. Mount without `verity=require`:
  ```sh
  cfs-sync pull --unsigned builder/app
  ```
- **Skip builder CAS object copies (`--no-copy` / `--direct`):** computes userspace fs-verity digests and indexes `/nix/store` paths in `/nix/var/cfs/sources.redb` with zero CAS duplication (ideal for CI / GitHub Actions):
  ```sh
  nix-cfs build target/app --no-copy --no-sign
  ```
- **Native-redirect EROFS & virtual `objects/xx/` (`--native`):** opt-in mode on `nix-cfs build` / `nix-cfs import` (`RedirectMode::Native`, canonical DFS-sorted `trusted.overlay.redirect`, image stored at `images/<64-hex>`, implies `--no-copy` unless `--copy`) paired with `cfs-sync pull --native <DIR>` (reuses matching files via `sources.redb`, writes missing payloads directly under `<DIR>` with kernel `fs-verity`, and hardlinks duplicates). For `cfs-sync mount`, native images resolve `basedir` strictly from allowlisted paths (`<cas>/native/<stem>` or `/var/lib/cfs/native/<stem>`):
  - **Live-mount upgrades:** `renameat` replaces immutable `fs-verity` files atomically under `<DIR>`. If an older EROFS version is still mounted on the same `<DIR>`, newly opened backing files that changed will return `EIO` until remounted on the new EROFS; use per-version backing directories (e.g. `/nix/var/cfs/native/myapp-2`) when zero-downtime live remounts are required.
- **Trust a builder key on dev/test workers:** add `pub_key = /path/to/builder.pub` (or base64 key) to `/nix/var/cfs/config`, or pass `--pub-key ...` on pull. Never trust builder keys or set `--unsigned` on production workers.
- **Explicit copy vs strict in-place build:** `nix-cfs build` defaults to auto (`in-place` when writable on same FS, else CoW `FICLONE`/copy). Override with `--copy`, `--in-place`, or `--no-copy`.

## OCI Remotes & Serving (`cfs-oci`)

`cfs-oci` handles OCI Distribution pulls and serving (`oci://`, `http://`, `https://`, `ocidir://`, or bare `registry.example/prefix`):

```sh
# Set an OCI base in /nix/var/cfs/config (or pass --remote / $CFS_REMOTE):
remote = http://127.0.0.1:15031/composefs
# Or remote = oci://ghcr.io/myorg/cfs  |  ocidir:///srv/oci-layout

cfs-oci pull app                  # verifies EROFS signature first, then fetches missing objects
cfs-oci pull ghcr.io/myorg/app:v2 # explicit OCI image + tag saved locally as app.cfs
```

`cfs-oci serve` serves read-only HTTP GET/HEAD on `/v2/composefs/<ref>` and `/v2/cfs/<ref>` (including detached `.sig` / `.<key-id>.db.sig` sidecars). Deploy it under `mesh-init` via [cfs-oci.toml](../etc/mesh-init/cfs-oci.toml) (`Accept = true`), which runs `/opt/cfs/bin/cfs-oci serve` inside a default-deny sandbox (`ProtectSystem = "strict"`, `ProtectHome = "true"`, `PrivateTmp`, `PrivateDevices`, `PrivateNetwork`) with only `ReadWritePaths = ["/nix/var/cfs/cache/oci"]` writable (pre-create `/nix/var/cfs/cache/oci` before activation); pass `--listen 127.0.0.1:15031` only for ad-hoc local testing:

```sh
cfs-oci prune-cache --keep-releases 30
```

## Packaged Services & SSH Isolation

Service files live under [lib/systemd/system/](../lib/systemd/system/) and [etc/mesh-init/](../etc/mesh-init/) and are installed into `lib/systemd/system/` and `etc/mesh-init/` (matching `/opt/<NAME>/etc/mesh-init/` and `/home/system/etc/mesh-init/`) by [flake.nix](../flake.nix) and [Dockerfile](../Dockerfile), invoking `cfs-sync` and `cfs-oci` directly without shell scripts:

- **Mode A (`mesh-init` + `ssh-mesh`, recommended):** serve read-only `cfs-sync` over `ssh-mesh` (port `15022`, no plain TCP port) using `mesh-init` `start_terminal` delegation with default-deny sandboxing (`ProtectSystem = "strict"`, `ProtectHome = "true"`, `PrivateTmp`, `PrivateDevices`, `PrivateNetwork`, `/nix` and `/opt` read-only):
  1. Install [cfs.toml](../etc/mesh-init/cfs.toml) under `/home/system/etc/mesh-init/` (`ExecStart = "/opt/cfs/bin/cfs-sync serve"`, `WorkingDirectory = "/nix/var/cfs"`; use `User = "build"` on dev hosts where `ssh-mesh` runs unprivileged as `build`, or `User = "cfs"` on production hosts).
  2. Authorize public keys (or `*` to accept any valid SSH public key for read-only pulls, plus `authorized_cas` for SSH certs) in `users/cfs/authorized_keys` and lock the `cfs` user to `cfs-sync serve` with `[[triggers]]` in `mesh.toml`:
     ```toml
     [[triggers]]
     name = "cfs-exec-only"
     trigger = "ssh.exec"
     policy = "continue"
     rules = [
       { name = "deny-cfs-shell", when = 'user == "cfs" && is_shell', verdict = "deny", code = 403, reason = "interactive shell disabled for cfs" },
       { name = "allow-cfs-sync-serve", when = 'user == "cfs" && (command == "cfs-sync serve --stdio" || command == "cfs-sync serve")', verdict = "allow" },
       { name = "deny-cfs-other", when = 'user == "cfs"', verdict = "deny", code = 403, reason = "only cfs-sync serve is allowed for cfs" },
     ]

     [[triggers]]
     name = "cfs-no-forwarding"
     trigger = "ssh.channel_open"
     policy = "continue"
     rules = [
       { name = "deny-cfs-forward", when = 'user == "cfs"', verdict = "deny", code = 403, reason = "forwarding disabled for cfs" },
     ]
     ```
  3. Pull/list from clients over `ssh://cfs@HOST:15022`, `--ssh` (`ssh_cmd` / `CFS_SYNC_SSH`), or `mux:///path/to/mux.sock` (`mesh`, overridable via `CFS_SYNC_MESH` or `--ssh`):
     ```sh
     cfs-sync ls ssh://cfs@HOST:15022
     cfs-sync pull --remote ssh://cfs@HOST:15022 app
     cfs-sync pull --remote mux:///home/ssh-mesh/run/ssh-mesh/mux/host.sock app
     ```
- **Mode B (Plain OpenSSH + `systemd`):** add a forced command in `~cfs/.ssh/authorized_keys`:
  ```text
  command="/opt/cfs/bin/cfs-sync serve --stdio",restrict ssh-ed25519 AAAA...
  ```
  And optionally use [cfs-mount@.service](../lib/systemd/system/cfs-mount@.service) (`sudo systemctl start cfs-mount@app`) where `systemd` manages worker mounts.
- **Push over SSH (`--allow-push`):** `cfs-sync serve` rejects writes by default; opt in explicitly on trusted targets or via a dedicated non-`cfs` user / forced SSH command:
  ```sh
  cfs-sync push host6/app \
    --remote-cmd 'cfs-sync serve --allow-push --verify-db --require-verity'
  ```
- **Socket-activated services (`mesh-init`):** `cfs-sync serve` and `cfs-oci serve` do not require kernel `fs-verity` or a composefs mount (they can run from `/opt/cfs/bin` backed by composefs, Nix store, or a plain directory in cloud/k8s containers):
  - [cfs.toml](../etc/mesh-init/cfs.toml): sandboxed exec unit used by `ssh-mesh` -> `mesh-init` `start_terminal` for `cfs`.
  - [cfs-oci.toml](../etc/mesh-init/cfs-oci.toml): on-demand read-only `/opt/cfs/bin/cfs-oci serve` on `[::]:15031` (with `ReadWritePaths = ["/nix/var/cfs/cache/oci"]`).
  - [cfs-sync.toml](../etc/mesh-init/cfs-sync.toml): optional local UDS socket activation on `/run/mesh/cfs-sync/sync.sock`.
- **Verified read-only worker mounts & sudo-free slot control (`cfs-sync ctl` / `mount` / `umount`):** validates `<NAME>`, verifies signatures before mounting (using `/sys/firmware/efi/efivars` UEFI `db`, optional exported `/run/initos/db*` certs when `efivarfs` is unavailable, or `/nix/var/cfs/config`), uses fixed `basedir` rules (`<cas>/objects` default; allowlisted `<cas>/native/<stem>` or `/var/lib/cfs/native/<stem>` for `--native`), and attaches the read-only composefs overlay with `verity=require` via the Linux `>= 6.15` kernel new-mount API directly. When `verity=require`, `cfs-sync mount` also verifies and seals kernel `fs-verity` on the EROFS image and referenced backing objects before first mount (allowing unprivileged/non-verity builders/signers in cloud containers), caching completion in `<cas>/cache/verity/<erofs_digest>` so subsequent mounts skip per-object scans. When `/run/initos/verified` exists, mount also fails closed unless the EROFS image fd itself has kernel `fs-verity` enabled matching the verified digest (`root` can alter `/run/initos/verified`, which is acceptable since `root` already holds `CAP_SYS_ADMIN` and can mount filesystems directly). [cfs-mount.toml](../etc/mesh-init/cfs-mount.toml) (`cfs-sync ctl --restricted --` with `CAP_SYS_ADMIN`, `CAP_DAC_OVERRIDE`, `CAP_FOWNER`) exposes `mount`, `umount`, `switch`, `rollback`, `promote`, and `mount-all` to `mesh local mesh-init start cfs-mount ...` without `sudo`, locking CAS to `/nix/var/cfs`, enforcing signatures + `verity=require`, linking `/mnt/<stem>`, and updating `/opt/<NAME>` when top-level `opt/` is present. Optional minimal [cfs-mount@.service](../lib/systemd/system/cfs-mount@.service) provides the `systemd` equivalent (`sudo systemctl start cfs-mount@app`).

## Operator Inspection (`ls`, `info`, `diff`)

- `nix-cfs ls [PREFIX] [--json]`: list local refs, slot states, digests, sizes, and signature sidecars.
- `nix-cfs info <REF> [--json]`: inspect EROFS metadata, signatures, stem, object count, and missing objects in `<cas>`.
- `nix-cfs diff <REF_A> <REF_B> [--json]`: compare added/removed/changed paths and image/object size deltas.
- `cfs-sync ls <REMOTE> [--prefix ...] [--json]`: list available refs, digests, sizes, and signatures on a remote `cfs-sync serve` peer over `CFSSYNC1`.

## Local Trees: `commit`/`checkout` vs `import`/`export`

Mounted verified EROFS (`/mnt/<NAME>`) is the primary secure path because files extracted outside a read-only overlay can be modified or replaced later. When host-tree materialization or Nix DB registration is needed:

- **`pack` & reproducible static apps (non-Nix Rust/musl, Go, Zig, `uv`):**
  ```sh
  # Bundle binary + config/assets deterministically (`uid/gid=0`, normalized modes/mtime,
  # plus `/opt/myapp -> ..` for `--link-opt`):
  nix-cfs pack myapp --bin target/x86_64-unknown-linux-musl/release/myapp \
    --file app.toml:etc/app.toml --dir assets:share/myapp

  # Normalized arbitrary dir import:
  nix-cfs import --normalize --mtime 1700000000 --image myapp ./stage

  # Python `uv` workspace with standalone python + venv:
  uv sync --locked --no-dev
  nix-cfs pack myuvapp --dir .venv --bin .venv/bin/myuvapp
  ```
- **Unprivileged `$HOME/opt` checkouts (`checkout --opt`):**
  ```sh
  # Hardlink CAS files into $HOME/opt/.cfs/<app>-<digest12> and manage <app> + <app>-stable symlinks:
  nix-cfs checkout --opt mycli                  # sets <app> and saves prior slot in <app>-stable
  nix-cfs checkout --opt --prune --copy mycli   # prune old slots beyond active/-stable; --copy across FS
  ```
- **`commit` / `checkout` (zero-copy hardlinks, same FS, read-only + `fs-verity`):**
  ```sh
  # Dedup + hardlink source or Nix closure into CAS in-place (`0444`/`0555`, fs-verity):
  nix-cfs commit ./tree

  # 1-arg checkout: hardlink `/nix/store/*` + register Nix DB (skips valid paths; `--force` relinks all):
  sudo nix-cfs checkout app --require-verity

  # 2-arg checkout: hardlink full container rootfs read-only into a custom dir:
  nix-cfs checkout app /srv/app
  ```
- **`import` / `export` (CoW `FICLONE` or copy, independent R/W files, works across FS):**
  ```sh
  # Import keeping source tree R/W and unlinked from CAS (`st_nlink == 1`):
  nix-cfs import ./src-tree

  # Export verified CAS objects into independent writable copies (`0644`/`0755`):
  nix-cfs export app /srv/app-rw
  ```

## Signing & Multi-Builder Pools

- `cfs-sync sign app`: signs `app.cfs` in `/nix/var/cfs/images/refs/`, replacing older `.sig` / `.db.sig` sidecars automatically. Signing keys are searched in order: `--keys <DIR>` -> `$CFS_SIGN_KEYS` -> `config.sign_keys` -> `$XDG_CONFIG_HOME/initos/signing` -> `$HOME/.config/initos/signing` -> `/var/run/secrets/uefi-keys` (`db.key` + `db.crt` and any `<key-id>/db.{key,crt}` rotation subdirs, plus optional `image_key.pem`/`builder.key`). Pass `--versioned` to publish numbered `app-<N>.cfs` history.
- `cfs-sync verify app`: diagnostic verification check against UEFI `db` / `/nix/var/cfs/config` (already performed automatically by `pull` and `mount`).
- Multi-builder determinism check: verifies every builder's signature and asserts byte-for-byte equal EROFS fs-verity digests before fetching objects from the first builder:
  ```sh
  cfs-sync pull builder1/app builder2/app
  ```

## `/nix/var/cfs/config` Reference

Flat `key = value` file (`$CFS_CONFIG` or `<cas>/config`):

| Key | Description |
| --- | --- |
| `remote` | Default remote for `pull`/`push` (`signer`, `ssh://cfs@HOST:15022`, `mux:///...`, `tcp://...`, `unix://...`, `oci://...`, `http://...`, `ocidir://...`). |
| `verify_db` | `true`/`false`: verify `.<key-id>.db.sig` against UEFI `db`. |
| `cert` | Path to X.509 DER/PEM certificate (repeatable). |
| `pub_key` | Base64 Ed25519 key or key file path (repeatable). |
| `efi_path` | Override `/sys/firmware/efi/efivars`. |
| `sign_keys` | Default directory for `cfs-sync sign` (`db.key`/`db.crt`, subdirs). |
| `db_key`, `db_cert` | Explicit single RSA key/cert paths for `cfs-sync sign`. |
| `builder_key`, `builder_pub` | Builder Ed25519 keypair paths (defaults: `keys/builder.key`, `builder.pub`). |
| `ssh_cmd` | Custom SSH / `mesh` client command (same as `--ssh` / `--rsh`). |
| `ssh_opt` | Extra SSH flags (repeatable, e.g. `ssh_opt = -i ~/.ssh/cfs_ed25519`). |
| `unsigned` | `true`/`false`: default `--unsigned` on `pull`/`serve`. |

## Environment Variables

### Important

| Variable | Effect |
| --- | --- |
| `CFS_CAS` | CAS root override (default `/nix/var/cfs`). |
| `CFS_REMOTE` | Default `pull`/`push` remote (`HOST`, `ssh://`, `oci://`, etc.). |
| `CFS_PUB_KEY` | Comma-separated Ed25519 pubkey(s) or paths. |
| `CFS_SIGN_KEYS` | Signing keys directory (defaults: `$XDG_CONFIG_HOME/initos/signing`, `$HOME/.config/initos/signing`, `/var/run/secrets/uefi-keys`). |
| `CFS_UNSIGNED` | `1`/`true`: skip signature check, kernel `fs-verity`, and `fsync` on `pull`. |
| `CFS_OCI_TOKEN` | Bearer token for authenticated OCI HTTPS pulls. |

### Legacy / Less common

Set persistent tuning options in `/nix/var/cfs/config` rather than environment variables where possible:

| Variable | Effect |
| --- | --- |
| `GITHUB_TOKEN` | Fallback bearer token for GHCR OCI pulls when `CFS_OCI_TOKEN` is unset. |
| `CFS_CONFIG` | Override config file path (default `<cas>/config`). |
| `CFS_EFI_PATH` | Override UEFI efivars directory (`/sys/firmware/efi/efivars`). |
| `CFS_NO_SIGN` | `1`/`true`: skip automatic builder signing on `nix-cfs build`/`import`. |
| `CFS_SYNC_SSH` | Override SSH command for `ssh://` remotes (and fallback for `mux://`). |
| `CFS_SYNC_MESH` | Override `mesh` command for `mux://` remotes (overridden by `--ssh`). |
