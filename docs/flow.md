# CFS Pull & Update Flow

Minimal workflow across `builders`, `signer`, `workers`, and `control`. See [container-layout.md](container-layout.md) for the default `nix-cfs build` container rootfs layout and `mesh-init` examples, [advanced.md](advanced.md) for `bwrap`, `--unsigned`, OCI remotes, serving modes, and config/env tuning, and [upgrades.md](upgrades.md) for optional automated A/B upgrades.

## Trust & Defaults

- **One CAS per machine (`/nix/var/cfs`):** all projects built, imported, signed, or served on a host share `/nix/var/cfs` (override only via `--cas` / `$CFS_CAS` for isolated tests).
- **Signed by default (recommended):** `workers` verify images against `signer`'s public key (default: InitOS UEFI `db`). Unsigned pulls remain supported (`--unsigned` — faster, no `fs-verity` needed).
- **Split trust:** `builders` run without `root` and auto-generate builder Ed25519 keys (`keys/builder.key`); `signer` verifies builder signatures before re-signing with the prod UEFI `db` key (`cfs-sync sign`); prod `workers` trust only `signer`.
- **Defaults:** `/nix/var/cfs/config` is auto-created on first run or `nix-cfs init`; `.cfs` suffix is omitted in CLI arguments (`app` resolves to `app.cfs`).

## One-time host setup

### Build & install `nix-composefs`

```sh
nix build .#nix-composefs -o "$HOME/opt/cfs"          # use path:.#nix-composefs for uncommitted local changes
```

Source the project `env.sh` (or add `"${DEV_ROOT:-$HOME/opt}/cfs/bin"` to `PATH` in each project's `env.sh`) so `nix-cfs`, `cfs-sync`, and `cfs-oci` are on `PATH`.

### Initialize `/nix/var/cfs` (once per machine)

```sh
sudo mkdir -p /nix/var/cfs && sudo chown "$USER" /nix/var/cfs   # only if /nix is root-owned
nix-cfs init
```

Serving and mounting:

- **Serving (`builders`, `signer`):** uses SSH like `git` (`cfs-sync pull` runs `cfs-sync serve --stdio` over SSH). `/nix/var/cfs` (except `keys/`) and `/nix/store` are world-readable; see [advanced.md](advanced.md) for OCI or socket-activated `mesh-init` units.
- **Mounting (`workers`):** configure `mesh-init` ([cfs-mount.toml](../etc/mesh-init/cfs-mount.toml) or [cfs-mount-all.toml](../etc/mesh-init/cfs-mount-all.toml)) to verify signatures and mount `<NAME>.cfs` read-only at `/mnt/<NAME>`. See [advanced.md](advanced.md) for `systemd` (`cfs-mount@.service`).

## 1. Build machines (`builders`)

No `sudo` and no kernel `fs-verity` needed (digests are computed in userspace; works in CI / GitHub Actions). Can copy/`FICLONE` into `/nix/var/cfs`, or pass `--no-copy` to index `/nix/store` directly:

```sh
nix build .#app -o target/app     # use path:.#app for uncommitted local changes
nix-cfs build target/app          # packs closure -> /nix/var/cfs/images/refs/app.cfs + builder .sig
```

Periodic cleanup (no `sudo`):

```sh
nix store gc && nix-cfs gc
```

## 2. Sign machine (`signer`)

Holds prod signing keys (default: `$XDG_CONFIG_HOME/initos/signing`, `$HOME/.config/initos/signing`, then `/var/run/secrets/uefi-keys`). Replaces builder `.sig` files automatically:

```sh
cfs-sync pull builder/app         # omit if signing on the build host
cfs-sync sign app                 # signs app.cfs in /nix/var/cfs with prod keys
```

## 3. Worker machines (`workers`)

Pull from `signer` (or OCI remote configured in `/nix/var/cfs/config`), verifying signatures and sealing objects with kernel `fs-verity` (`0444`), then mount at `/mnt/<NAME>` and run inside the verified rootfs (`RootDirectory = "/mnt/<NAME>"`; see [container-layout.md](container-layout.md)):

```sh
cfs-sync pull app                  # uses default remote in /nix/var/cfs/config (or signer/app)
mesh local mesh-init start cfs-mount app  # or auto-mounted at startup / pull -> /mnt/app
```

> For optional automated A/B upgrades (`pull --next`, `slot switch/rollback/promote`), see [upgrades.md](upgrades.md). For host hardlink/export commands (`checkout`/`export`), see [advanced.md](advanced.md).

## 4. Control machine (`control`)

Orchestrates builds, signing, and fan-out pulls over `ssh` or `mesh` without `sudo` on `builders` or sharing signing keys:

```sh
ssh builder "cd /ws/app && nix build .#app -o target/app && nix-cfs build target/app"
ssh signer  "cfs-sync pull builder/app && cfs-sync sign app"
for host in node1 node2 node3; do
  mesh "$host" mesh-init start cfs-mount app
done

# Equivalent with mesh (mesh DEST COMPONENT METHOD ARGS):
# mesh builder cfs build /ws/app target/app
# mesh signer  cfs pull builder/app
# mesh signer  cfs sign app
# for host in node1 node2 node3; do
#   mesh "$host" cfs pull app
#   mesh "$host" mesh-init start cfs-mount app
# done
```

## Non-Nix Static Apps & Layout (`/mnt`, `/opt`, `$HOME/opt`)

- **`/mnt/<NAME>`:** verified read-only composefs mounts (OS/container `RootDirectory` images from `nix-cfs build`, and backing mounts for root-managed apps).
- **`/opt/<NAME>` (Option B):** `cfs-sync ctl` / `slot {switch,rollback,promote,mount-all} --link-opt` inspects non-rootfs images for a top-level `opt/` entry (`opt/<NAME> -> ..` -> `/mnt/<app>`, or `opt/<NAME>/` -> `/mnt/<app>/opt/<NAME>`) and updates `/opt/<NAME>` atomically without nested mounts. Non-symlink directories under `/opt` are left untouched.
- **`$HOME/opt/<NAME>`:** unprivileged user checkouts (`nix-cfs checkout --opt`) hardlink CAS files read-only into `$HOME/opt/.cfs/` and maintain `<name>` + `<name>-stable` symlinks.

```sh
# Static Rust (musl) / Go / Zig app bundle -> /opt/myapp (or $HOME/opt/myapp):
nix-cfs pack myapp --bin target/x86_64-unknown-linux-musl/release/myapp
cfs-sync sign myapp

# Worker (sudo-free via mesh-init -> /mnt/myapp + /opt/myapp):
mesh local mesh-init start cfs-mount switch myapp

# Unprivileged user (-> $HOME/opt/myapp + $HOME/opt/myapp-stable):
nix-cfs checkout --opt --prune myapp
```

## Optional Native Mode (`--native`, non-Nix backups)

For static packages without `/nix/store`, `--native` keeps `objects/xx/` virtual on disk using canonical tree redirects (`/bin/app`), while still enforcing EROFS signatures and kernel `fs-verity`:

```sh
nix-cfs pack myapp --native --bin ./myapp
cfs-sync pull --native /nix/var/cfs/native/myapp myapp
mesh local mesh-init start cfs-mount switch myapp
```
