# Rootless Workflow

Pack, sync, checkout, and export without `root`, `sudo`, or kernel mounts — like pulling and extracting a tarball, except files are deduplicated and hardlinked locally.

## 1. Regular Linux — no Nix

Despite the name, there is no dependency on Nix — the tool works with plain directories as well.

On machine A (source stays R/W):

```sh
cfs import ./myapp            # arbitrary directory -> myapp.cfs
# or: cfs pack myapp --bin ./myapp --file app.toml:etc/app.toml
```

On machine B (sync over regular user SSH; `cfs` just needs to be in remote `PATH`):

```sh
# Pull and extract into ~/opt/myapp (or /opt/myapp if writable; auto-copies across FS):
cfs checkout --pull user@hostA/myapp

# Optional default remote so you can omit `user@hostA/`:
export CFS_REMOTE=user@hostA
cfs checkout --pull myapp

# Or plain directory checkout (same FS, read-only hardlinks) / export (any FS, R/W copy/CoW):
cfs checkout myapp ./myapp-ro
cfs export myapp ./myapp-rw

# Reclaim unused objects (keeps hardlinked checkouts while in use):
cfs gc
```

## 2. With Nix (via `bwrap`)

Build rootless on machine A (binds `~/.local/share/nix` to `/nix`):

```sh
mkdir -p ~/.local/share/nix
ln -sfn nix/var/cfs ~/.local/share/cfs    # optional: matches remote SSH default store path
bwrap --dev-bind / / --bind ~/.local/share/nix /nix -- sh -c '
  nix build --option sandbox false .#app -o target/app
  nix-cfs build target/app
'
```

Run on machine B **without Nix installed on machine B**:

```sh
cfs pull user@hostA/app
cfs checkout app ~/apps/app               # or: cfs export app ~/apps/app
bwrap --ro-bind ~/apps/app / --proc /proc --dev /dev --tmpfs /tmp /bin/app
```

Or populate machine B's own rootless `/nix/store` (hardlinks + `nix-store --load-db`; inside `bwrap --bind ~/.local/share/nix /nix` you own `/nix`, so pass `--unverified` unless trusting keys):

```sh
bwrap --dev-bind / / --bind ~/.local/share/nix /nix -- sh -c '
  cfs pull --unverified user@hostA/app
  nix-cfs checkout app
'
```

## Defaults & Optional Verification

- **Automatic store path:** override with `CFS_CAS`. When `CFS_CAS` is unset, tools use `/nix/var/cfs` only if running as `root` or if your UID matches the owner of `/nix/var/cfs` (or its nearest existing ancestor, such as a rootless `bwrap --bind ~/.local/share/nix /nix`); otherwise regular-user mode uses `$XDG_DATA_HOME/cfs` (or `~/.local/share/cfs`).
- **Default in regular-user mode:** over authenticated or local transports (`ssh://`, `user@host`, `mux://`, `unix://`) and `cfs serve --allow-push`, regular-user mode skips signatures, download/checkout hashing, and kernel `fs-verity`. Files are still hashed when building or packing to name store entries.
- **Download-time verification (`--verify`):** raw `tcp://`, `cfs-oci pull`, `cfs verify`, `mount`, and system `/nix/var/cfs` verify signatures by default. In regular-user mode, install trusted public keys in `~/.config/cfs/trust/<key-id>` (or `$XDG_CONFIG_HOME/cfs/trust/<key-id>`, falling back to `~/.local/share/cfs/trust/<key-id>` when present) and pass `--verify` to `cfs pull` / `serve` / `cfs-oci pull` to check the signature and content digests of every newly downloaded file (without kernel `fs-verity`, and without re-hashing already-cached files).
- **Override policy:** set `unverified = false` in `~/.config/cfs/worker.conf` (`$XDG_CONFIG_HOME/cfs/worker.conf`, or `$CFS_CONFIG`; `CFS_UNVERIFIED=0` also works) to verify by default in regular-user mode; pass `--unverified` (or `unverified = true` / `CFS_UNVERIFIED=1`) to skip signatures explicitly (`--verify` overrides both).
