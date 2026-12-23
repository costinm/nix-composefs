# Multi-Host Workflow

Minimal workflow across `builder`, `signer`, `worker`, and `control`. For completely rootless / unverified sync and checkout (no mount, no `/nix` for non-Nix), see [rootless.md](rootless.md). See [container-layout.md](container-layout.md) to run images, [upgrades.md](upgrades.md) for optional A/B slots, and [advanced.md](advanced.md) for trust roots, CLI reference, OCI, `--no-copy`, `--native`, and config/env options.

## Defaults & Privilege Boundary

- **Builds vs workers:** all builds (`build`/`import`/`pack`) run identically as regular users with userspace `fs-verity` hashing (no UID-based policy). UID/permission checks apply only on workers: `/nix/var/cfs` (when running as `root` or matching the owner UID of `/nix/var/cfs` or its nearest existing ancestor) verifies detached signatures by default; otherwise regular-user mode uses `$XDG_DATA_HOME/cfs` or `~/.local/share/cfs`, trusts authenticated `cfs-sync` transports (`ssh://`, `mux://`, `unix://`), and skips download/checkout hashing and kernel `fs-verity` unless `--verify` is passed (using `~/.config/cfs/trust/<key-id>`). Override CAS with `CFS_CAS` outside restricted service units.
- **Split configs:** worker config (`remote`, `unverified`) lives at `/nix/var/cfs/worker.conf` on system workers (`~/.config/cfs/worker.conf` in regular-user mode, or `$CFS_CONFIG`); `nix-cfs init` creates it along with `/nix/var/cfs/trust/`. Builder/signer config (`sign_keys`, `remote`) is separate at `~/.config/cfs/signer.conf` (`$XDG_CONFIG_HOME/cfs/signer.conf`). `.cfs` suffix is optional (`app` -> `app.cfs`).
- **Trust lookup (no `/etc`):** if `/run/trust/cfs` exists (owned by the identity user or `root`), only `/run/trust/cfs/<key-id>` is consulted (no fallback to `/nix/var/cfs/trust`). Otherwise `/nix/var/cfs/trust/<key-id>` is used. `/nix/var/cfs` must be owned by `root` or the trusted non-root identity UID (on dev hosts owned by `build`, integrity against `build` is not isolated).
- **No `sudo` for mounts:** root is only for one-time host provisioning (creating `/nix/var/cfs` and installing mount service units). Day-to-day builds, pulls, signing, GC, and `$HOME/opt` checkouts run unprivileged; mounts and slot switches run strictly via a locked-down service unit (`cfs-mount@.service`, `cfs-mount-all.service`, or `etc/mesh-init/cfs-mount.toml` calling `cfs-sync ctl --`).

## 1. One-time Host Setup

Install `nix-cfs`, `cfs-sync`, and `cfs-oci` on each host (Nix flake, release tarball, or static musl build):

- **All hosts:** provision `/nix/var/cfs` (owned by the trusted identity/pull user or `root`), then run `nix-cfs init`.
- **Builders / signers:** serve read-only over SSH automatically (`cfs-sync serve`). Keep `keys/` private; make `/nix/var/cfs` (excluding `keys/`) and `/nix/store` readable by the pull user.
- **Workers (root provisioning once):** install `lib/systemd/system/cfs-mount@.service` and optionally `cfs-mount-all.service` into `/etc/systemd/system/` (or deploy [etc/mesh-init/cfs-mount.toml](../etc/mesh-init/cfs-mount.toml) under your service manager). Delegate start/restart of those units via your service manager or polkit rather than granting `sudo cfs-sync`.

## 2. Builder

Unprivileged, no kernel `fs-verity` needed (userspace hashing; pass `--no-copy` to index `/nix/store` directly without copying objects):

```sh
nix build .#app -o target/app
nix-cfs build target/app          # -> /nix/var/cfs/images/refs/app.cfs + builder .<key-id>.sig

# Or flat non-Nix static bundle:
nix-cfs pack myapp --bin target/x86_64-unknown-linux-musl/release/myapp

# Periodic cleanup:
nix store gc && nix-cfs gc
```

## 3. Signer

Generate an Ed25519 keypair once (stored in `~/.config/cfs/keys`, or override with `--keys` or `sign_keys` in `~/.config/cfs/signer.conf`):

```sh
cfs-sync keygen                          # prints key_id and trust install command
cfs-sync pull --unverified builder/app   # TODO: signer-issued builder certs with builder CN
cfs-sync sign app                        # replaces builder sig with signer .<key-id>.sig
```

RSA X.509 signing is supported when `rsa.key` + `rsa.crt` live in the signing directory. Both algorithms write detached `.<16-hex-key-id>.sig` files.

## 4. Worker

Install the signer's public key file under `/nix/var/cfs/trust/<key-id>` (or have your identity/runtime agent populate `/run/trust/cfs/<key-id>`), and set the default remote in `/nix/var/cfs/worker.conf`:

```sh
install -Dm644 image_key.pub /nix/var/cfs/trust/<key-id>
echo 'remote = signer' >> /nix/var/cfs/worker.conf
```

Pull, verify, and seal `fs-verity` unprivileged, then trigger the restricted mount unit:

```sh
cfs-sync pull app
# Activate via service manager (systemd/polkit or mesh-init cfs-mount unit):
systemctl start cfs-mount@app     # mounts read-only at /mnt/app with --restricted
```

For unprivileged installs without mounting, skip the mount unit and run:

```sh
nix-cfs checkout --opt app        # -> $HOME/opt/app (+ $HOME/opt/app-stable)
```

For `cfs-sync pull --next` and atomic A/B slot switching, see [upgrades.md](upgrades.md).

## 5. Control Host

```sh
ssh builder "cd /ws/app && nix build .#app -o target/app && nix-cfs build target/app"
ssh signer  "cfs-sync pull --unverified builder/app && cfs-sync sign app"
for host in node1 node2 node3; do
  ssh "$host" "cfs-sync pull app && systemctl start cfs-mount@app"
done
```

## Layout (`/mnt`, `/opt`, `$HOME/opt`)

- **`/mnt/<NAME>`:** verified read-only composefs mounts owned by the restricted mount unit.
- **`/opt/<NAME>`:** `cfs-sync slot ... --link-opt` links non-rootfs images containing top-level `opt/` (`opt/<NAME> -> ..` -> `/mnt/<app>`, or `opt/<NAME>/` -> `/mnt/<app>/opt/<NAME>`); real directories under `/opt` are never overwritten.
- **`$HOME/opt/<NAME>`:** unprivileged `nix-cfs checkout --opt [--prune] <app>` hardlinks CAS files into `$HOME/opt/.cfs/` and manages `<app>` + `<app>-stable` symlinks.
