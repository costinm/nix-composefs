# Regular user (not managed) Workflow

Run build, sync, checkout, and export do not require `root`, (or `sudo`), kernel mounts - it is like a `tar` file you pull and extract, but still using the same CAS layout and files, with hard links
and file-level deduplication when possible.

## Defaults

- **Automatic CAS root:** override with `CFS_CAS`. When `CFS_CAS` is unset, tools use `/nix/var/cfs` only if running as `root` or if your UID matches the owner of `/nix/var/cfs` (or its nearest existing ancestor, such as a rootless `bwrap --bind ~/.local/share/nix /nix`); otherwise regular-user mode switches to `$XDG_DATA_HOME/cfs` (or `~/.local/share/cfs`).
- **Default in regular-user mode (like a deduplicated zip/tar):** over authenticated/local transports (`ssh://`, `user@host`, `mux://`, `unix://`) and `cfs-sync serve --allow-push`, regular-user mode skips detached signatures, download/checkout/export SHA hashing, per-object `sync_all`, and kernel `fs-verity`. Objects are still hashed when building/packing to name CAS entries.
- **Download-time verification (`--verify`):** raw `tcp://`, `cfs-oci pull`, `cfs-sync verify`, `mount`, and root/owner `/nix/var/cfs` mode verify detached signatures by default. In regular-user mode, install trusted public keys in `~/.config/cfs/trust/<key-id>` (or `$XDG_CONFIG_HOME/cfs/trust/<key-id>`, falling back to `~/.local/share/cfs/trust/<key-id>` when present) and pass `--verify` to `cfs-sync pull` / `serve` / `cfs-oci pull` to verify the detached signature, EROFS digest, and every newly downloaded object's `fsverity-sha256-12` digest at download time (without kernel `fs-verity`, and without re-hashing already-cached local objects).
- **Override policy:** set `unverified = false` in `~/.config/cfs/worker.conf` (`$XDG_CONFIG_HOME/cfs/worker.conf`, or `$CFS_CONFIG`; `CFS_UNVERIFIED=0` also works) to verify by default in regular-user mode; pass `--unverified` (or `unverified = true` / `CFS_UNVERIFIED=1`) to bypass signatures explicitly (`--verify` overrides both).

## 1. Regular linux - no Nix

Despite the name, there is no dependency on nix - the tool is designed to ALSO work with /nix.

On machine A (pack or import — source stays R/W):

```sh
nix-cfs import ./myapp            # arbitrary directory -> myapp.cfs
# or: nix-cfs pack myapp --bin ./myapp --file app.toml:etc/app.toml
```

On machine B (sync over regular user SSH; `cfs-sync` just needs to be in remote `PATH`):

```sh
cfs-sync pull user@hostA/myapp
# or push from A: cfs-sync push user@hostB/myapp

# Atomic slot install at $HOME/opt/myapp (+ -stable fallback; auto-copies across FS):
nix-cfs checkout --opt --prune myapp

# Or plain directory checkout (same FS, read-only hardlinks) / export (any FS, R/W copy/CoW):
nix-cfs checkout myapp ./myapp-ro
nix-cfs export myapp ./myapp-rw

# Reclaim unused CAS objects (keeps hardlinked checkouts while st_nlink > 1):
nix-cfs gc
```

## 2. With Nix (user mount namespace via `bwrap` for `/nix`)

Build rootless on machine A (binds `~/.local/share/nix` to `/nix`):

```sh
mkdir -p ~/.local/share/nix
ln -sfn nix/var/cfs ~/.local/share/cfs    # optional: matches remote SSH default CAS path
bwrap --dev-bind / / --bind ~/.local/share/nix /nix -- sh -c '
  nix build --option sandbox false .#app -o target/app
  nix-cfs build target/app
'
```

Run on machine B **without Nix installed on machine B**:

```sh
cfs-sync pull user@hostA/app
nix-cfs checkout app ~/apps/app           # or: nix-cfs export app ~/apps/app
bwrap --ro-bind ~/apps/app / --proc /proc --dev /dev --tmpfs /tmp /bin/app
```

Or populate machine B's own rootless `/nix/store` (hardlinks + `nix-store --load-db`; inside `bwrap --bind ~/.local/share/nix /nix` you own `/nix`, so pass `--unverified` unless trusting keys):

```sh
bwrap --dev-bind / / --bind ~/.local/share/nix /nix -- sh -c '
  cfs-sync pull --unverified user@hostA/app
  nix-cfs checkout app
'
```
