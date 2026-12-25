# nix-composefs

Pack directories or Nix builds into deduplicated images, sync them over SSH (or OCI registries) like `rsync` or `docker pull`, and either extract them rootless or mount them read-only with Linux kernel verification.

## Why

- **Deduplicated, daemonless sync.** Files are stored once and shared across apps and releases. Pulling an update transfers only missing files over SSH (or OCI), with no background daemon.
- **Rootless or kernel-verified.** As a regular user, `cfs` works like a deduplicated archive you can pull over SSH and check out into `~/opt` with no root or mounts. On managed Linux hosts, images can be signed on a separate host and mounted read-only with kernel `fs-verity` verification.
- **No `sudo` for mounts.** Verified mounts are meant to be triggered by a locked-down system service (`systemd` or `mesh-init`), not interactive `sudo`.

**Requirements:** Rootless pack, sync, and checkout work on any Linux machine. Verified read-only mounts require Linux `>= 6.15` and an `fs-verity`-capable filesystem (`ext4`, `btrfs`, `f2fs`, or `xfs`).

## Install

```sh
# Nix flake (x86_64-linux / aarch64-linux, static musl):
nix build github:costinm/nix-composefs -o "$HOME/opt/cfs"
export PATH="$HOME/opt/cfs/bin:$PATH"

# Static release tarball (no Nix required):
VER=v1.0.0
curl -fL "https://github.com/costinm/nix-composefs/releases/download/${VER}/nix-composefs-${VER}-$(uname -m)-unknown-linux-musl.tar.gz" \
  | tar -xz -C /usr/local

# From source (static musl):
cargo build --locked --release --workspace --bins --target x86_64-unknown-linux-musl
```

## Quick Start

### Rootless (no root, no mount, no Nix required)

Pack a directory on one host and pull it over SSH on another — files are deduplicated in `~/.local/share/cfs` and hardlinked into `~/opt`:

```sh
# Machine A:
cfs import ./myapp                     # or: cfs pack myapp --bin ./myapp

# Machine B:
cfs checkout --pull user@hostA/myapp   # -> ~/opt/myapp (auto-copies across FS)
# Or independent writable copy:
cfs export myapp ./myapp-rw
```

See [docs/rootless.md](docs/rootless.md) for regular-user defaults, optional `--verify`, and rootless Nix builds.

### Signed & Verified Mounts

Split building, signing, and running across hosts. Builders and signers run unprivileged; workers verify images against pre-installed signer keys and mount them read-only through a system service:

```sh
# Builder (or `cfs import` / `cfs pack` for non-Nix):
nix build .#app -o target/app
nix-cfs build target/app

# Signer (auto-generates a signing key on first `cfs sign`):
cfs pull --unverified builder/app
cfs sign app

# Worker (after installing the signer's public key during host setup):
cfs pull app
systemctl start cfs-mount@app          # mounts read-only at /mnt/app (not `sudo cfs mount`)
```

See [docs/flow.md](docs/flow.md) for one-time host setup and distributing the signer's public key.

## Docs

- [docs/rootless.md](docs/rootless.md) — rootless pack, SSH sync, checkout, export, and `bwrap` Nix builds
- [docs/flow.md](docs/flow.md) — multi-host setup (builder, signer, worker, control) and trust provisioning
- [docs/container-layout.md](docs/container-layout.md) — `nix-cfs build` rootfs layout and `bwrap` / `podman` / `systemd` examples
- [docs/upgrades.md](docs/upgrades.md) — optional atomic A/B slot upgrades
- [docs/protocol.md](docs/protocol.md) — core sync operations, layered transports, and benchmark notes
- [docs/advanced.md](docs/advanced.md) — CLI reference (`cfs`, `nix-cfs`, `cfs-oci`), trust roots, OCI serving/pulling, `--no-copy`, `--native`, config & env vars

## Development

Activate a Rust environment with the musl target and linker first.
`scripts/build.sh` builds release binaries only. Use `scripts/build.sh test`
for tests or `scripts/build.sh all` for check, build and test.
`scripts/build.sh cfs` builds and packs the three tools as `cfs`.

`scripts/build.sh install` installs the Nix bundle at `~/opt/cfs`.

Static musl binaries are built from zero-`unsafe` pure-Rust crates (`crates/*`). `crates/composefs` extracts and forks a subset of [composefs-rs](https://github.com/composefs/composefs-rs) (`MIT OR Apache-2.0`) with different trade-offs (pure Rust, static musl, Linux `>= 6.15` new-mount API, minimal dependencies); it is not intended to be compatible with upstream `composefs-rs` beyond standard composefs EROFS images. See [LICENSE](LICENSE).
