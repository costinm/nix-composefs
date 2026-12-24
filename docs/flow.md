# Multi-Host Workflow

Minimal workflow across `builder`, `signer`, `worker`, and `control`. For completely rootless sync and checkout (no mount, no `/nix` for non-Nix), see [rootless.md](rootless.md). See [container-layout.md](container-layout.md) to run images, [upgrades.md](upgrades.md) for optional A/B slots, and [advanced.md](advanced.md) for trust roots, CLI reference, OCI, `--no-copy`, `--native`, and config/env options.

## 1. One-time Host Setup

Install `cfs`, `nix-cfs`, and `cfs-oci` on each host (Nix flake, release tarball, or static musl build):

- **All hosts:** provision `/nix/var/cfs` (owned by the trusted identity/pull user or `root`); store directories and `trust/` auto-initialize on first command (`cfs init` is optional).
- **Builders / signers:** serve read-only over SSH automatically (`cfs serve`). Keep `keys/` private; make `/nix/var/cfs` (excluding `keys/`) and `/nix/store` readable by the pull user.
- **Workers (root provisioning once):** install `lib/systemd/system/cfs-mount@.service` and optionally `cfs-mount-all.service` into `/etc/systemd/system/` (or deploy [etc/mesh-init/cfs-mount.toml](../etc/mesh-init/cfs-mount.toml) under your service manager). Delegate start/restart of those units via your service manager or polkit rather than granting `sudo cfs`.

## 2. Builder

Unprivileged, no kernel `fs-verity` needed (userspace hashing; pass `--no-copy` to index `/nix/store` directly without copying objects):

```sh
nix build .#app -o target/app
nix-cfs build target/app          # -> /nix/var/cfs/images/refs/app.cfs + builder sig

# Or flat non-Nix static bundle:
cfs pack myapp --bin target/x86_64-unknown-linux-musl/release/myapp

# Periodic cleanup:
nix store gc && cfs gc
```

## 3. Signer

The first `cfs sign` auto-generates a signing keypair under `~/.config/cfs/keys` (`image_key.{raw,pub}`) and exports the public key to `<cas>/trust/<key-id>` (override with `--keys`, `sign_keys` in `~/.config/cfs/signer.conf`, or `cfs keygen`):

```sh
cfs pull --unverified builder/app   # TODO: signer-issued builder certs with builder CN
cfs sign app                        # replaces builder sig with signer sig
```

RSA X.509 signing is supported when `rsa.key` + `rsa.crt` live in the signing directory.

## 4. Worker

During host provisioning, copy the signer's public key out-of-band from `<signer-cas>/trust/<key-id>` (or `~/.config/cfs/keys/image_key.pub`) to `/nix/var/cfs/trust/<key-id>` (or have your identity/runtime agent populate `/run/trust/cfs/<key-id>`), and set the default remote in `/nix/var/cfs/worker.conf`:

```sh
install -Dm644 <key-id> /nix/var/cfs/trust/<key-id>
echo 'remote = signer' >> /nix/var/cfs/worker.conf
```

Pull, verify, and seal `fs-verity` unprivileged, then trigger the restricted mount unit:

```sh
cfs pull app
# Activate via service manager (systemd/polkit or mesh-init cfs-mount unit):
systemctl start cfs-mount@app     # mounts read-only at /mnt/app with --restricted
```

For unprivileged installs without mounting, skip the mount unit and run:

```sh
cfs checkout app                  # -> $HOME/opt/app (or /opt/app if writable)
```

For `cfs pull --next` and atomic A/B slot switching, see [upgrades.md](upgrades.md).

## 5. Control Host

```sh
ssh builder "cd /ws/app && nix build .#app -o target/app && nix-cfs build target/app"
ssh signer  "cfs pull --unverified builder/app && cfs sign app"
for host in node1 node2 node3; do
  ssh "$host" "cfs pull app && systemctl start cfs-mount@app"
done
```

## Defaults & Layout

- **Builds vs workers:** all builds (`nix-cfs build`, `cfs import`, `cfs pack`) run identically as regular users with userspace hashing (no UID-based policy). UID/permission checks apply only on workers: `/nix/var/cfs` (when running as `root` or matching the owner UID of `/nix/var/cfs` or its nearest existing ancestor) verifies signatures by default; otherwise regular-user mode uses `$XDG_DATA_HOME/cfs` or `~/.local/share/cfs`, trusts authenticated `cfs` transports (`ssh://`, `mux://`, `unix://`), and skips download/checkout hashing and kernel `fs-verity` unless `--verify` is passed (using `~/.config/cfs/trust/<key-id>`). Override the store path with `CFS_CAS` outside restricted service units.
- **Split configs:** worker config (`remote`, `unverified`) lives at `/nix/var/cfs/worker.conf` on system workers (`~/.config/cfs/worker.conf` in regular-user mode, or `$CFS_CONFIG`). Builder/signer config (`sign_keys`, `remote`) is separate at `~/.config/cfs/signer.conf` (`$XDG_CONFIG_HOME/cfs/signer.conf`). `.cfs` suffix is optional (`app` -> `app.cfs`).
- **Trust lookup (no `/etc`):** if `/run/trust/cfs` exists (owned by the identity user or `root`), only `/run/trust/cfs/<key-id>` is consulted (no fallback to `/nix/var/cfs/trust`). Otherwise `/nix/var/cfs/trust/<key-id>` is used. `/nix/var/cfs` must be owned by `root` or the trusted non-root identity UID (on dev hosts owned by `build`, integrity against `build` is not isolated). See [advanced.md](advanced.md#trust-roots--verification).
- **No `sudo` for mounts:** root is only for one-time host provisioning (creating `/nix/var/cfs` and installing mount service units). Day-to-day builds, pulls, signing, GC, and `$HOME/opt` checkouts run unprivileged; mounts and slot switches run strictly via a locked-down service unit (`cfs-mount@.service`, `cfs-mount-all.service`, or `etc/mesh-init/cfs-mount.toml` calling `cfs ctl --`).
- **`/mnt/<NAME>`:** verified read-only composefs mounts owned by the restricted mount unit.
- **`/opt/<NAME>`:** `cfs slot ... --link-opt` links non-rootfs images containing top-level `opt/` (`opt/<NAME> -> ..` -> `/mnt/<app>`, or `opt/<NAME>/` -> `/mnt/<app>/opt/<NAME>`); real directories under `/opt` are never overwritten. For plain user checkouts without mounts, `cfs checkout <app>` extracts to `/opt/<NAME>` when running as `root` or when `/opt` is writable.
- **`$HOME/opt/<NAME>`:** unprivileged `cfs checkout <app>` extracts a plain directory (hardlinks when on the same FS, copy/CoW otherwise; no versioning).
