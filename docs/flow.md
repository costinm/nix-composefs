# Multi-Host Workflow

Minimal workflow across `builder`, `signer`, `worker`, and `control`. See [container-layout.md](container-layout.md) to run mounted images, [upgrades.md](upgrades.md) for optional A/B slots, and [advanced.md](advanced.md) for CLI reference, OCI, `--no-copy`, `--native`, and config/env options.

## Defaults & Privilege Boundary

- One CAS per host at `/nix/var/cfs` (override with `--cas` or `$CFS_CAS` outside `--restricted`).
- `/nix/var/cfs/config` is auto-created by `nix-cfs init` or first run; `.cfs` suffix is optional (`app` -> `app.cfs`).
- **No `sudo` for mounts:** root is only for one-time host provisioning (creating `/nix/var/cfs` and installing mount service units). Day-to-day builds, pulls, signing, GC, and `$HOME/opt` checkouts run unprivileged; mounts and slot switches run strictly via a locked-down service unit (`cfs-mount@.service`, `cfs-mount-all.service`, or `etc/mesh-init/cfs-mount.toml`) invoking `--restricted`.

## 1. One-time Host Setup

Install `nix-cfs`, `cfs-sync`, and `cfs-oci` on each host (Nix flake, release tarball, or static musl build):

- **All hosts:** provision `/nix/var/cfs` (owned by the builder/signer/pull user; root creates it once if `/nix` is root-owned), then run `nix-cfs init`.
- **Builders / signers:** serve read-only over SSH automatically (`cfs-sync serve --stdio`). Keep `keys/` private; make `/nix/var/cfs` (excluding `keys/`) and `/nix/store` readable by the pull user.
- **Workers (root provisioning once):** install `lib/systemd/system/cfs-mount@.service` and optionally `cfs-mount-all.service` into `/etc/systemd/system/` (or deploy [etc/mesh-init/cfs-mount.toml](../etc/mesh-init/cfs-mount.toml) under your service manager). Delegate start/restart of those units via your service manager or polkit rather than granting `sudo cfs-sync`.

## 2. Builder

Unprivileged, no kernel `fs-verity` needed (userspace hashing; pass `--no-copy` to index `/nix/store` directly without copying objects):

```sh
nix build .#app -o target/app
nix-cfs build target/app          # -> /nix/var/cfs/images/refs/app.cfs + builder .sig

# Or flat non-Nix static bundle:
nix-cfs pack myapp --bin target/x86_64-unknown-linux-musl/release/myapp

# Periodic cleanup:
nix store gc && nix-cfs gc
```

## 3. Signer

Generate an Ed25519 keypair once (stored in `~/.config/cfs/keys`, or override with `--keys` / `$CFS_SIGN_KEYS` / `config.sign_keys`):

```sh
cfs-sync keygen                   # prints `pub_key = <BASE64>` for workers
cfs-sync pull --pub-key /path/to/builder.pub builder/app
cfs-sync sign app                 # replaces builder .sig with signer signature
```

Optional UEFI Secure Boot `db` RSA signing is supported when `db.key` + `db.crt` live in the signing directory.

## 4. Worker

Add signer trust and default remote to `/nix/var/cfs/config`:

```ini
remote = signer
pub_key = <BASE64>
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
ssh signer  "cfs-sync pull builder/app && cfs-sync sign app"
for host in node1 node2 node3; do
  ssh "$host" "cfs-sync pull app && systemctl start cfs-mount@app"
done
```

## Layout (`/mnt`, `/opt`, `$HOME/opt`)

- **`/mnt/<NAME>`:** verified read-only composefs mounts owned by the restricted mount unit.
- **`/opt/<NAME>`:** `cfs-sync slot ... --link-opt` links non-rootfs images containing top-level `opt/` (`opt/<NAME> -> ..` -> `/mnt/<app>`, or `opt/<NAME>/` -> `/mnt/<app>/opt/<NAME>`); real directories under `/opt` are never overwritten.
- **`$HOME/opt/<NAME>`:** unprivileged `nix-cfs checkout --opt [--prune] <app>` hardlinks CAS files into `$HOME/opt/.cfs/` and manages `<app>` + `<app>-stable` symlinks.
