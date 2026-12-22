# nix-composefs

Tools (`nix-cfs`, `cfs-sync`, `cfs-oci`) that build, sign, sync, verify, and mount composefs V1 EROFS images backed by a deduplicated CAS at `/nix/var/cfs`. It also works for non-nix projects.

## Why

- **Verified, zero-copy images without a worker daemon.** A signed EROFS image is the sole manifest (full POSIX metadata, `<= 64` B inline files, and per-file `fs-verity` SHA-256 digests). Unlike Nix NARs/daemons or unpacked OCI tarballs, backing objects live once in `objects/xx/<62-hex>`, are shared across apps and A/B slots, and are verified block-by-block by the Linux kernel (`verity=require`) on read-only mounts.
- **Split trust (`builder` != `signer` != `worker`).** Builders run unprivileged with no kernel `fs-verity` support required. A separate signer verifies builds (optionally cross-checking identical EROFS digests across multiple builders) and signs with Ed25519 or UEFI Secure Boot `db` keys. Workers trust only the signer's keys and can fetch objects from SSH, OCI, or untrusted mirrors.
- **No `sudo` for mounts.** `cfs-sync` is **not** designed to be run via `sudo` by interactive users. Unprivileged users build, pull, verify, inspect, GC, and hardlink-checkout into `$HOME/opt`. Mounting is owned exclusively by a locked-down service unit (`systemd` `cfs-mount@.service` / `cfs-mount-all.service`, or `mesh-init` [etc/mesh-init/cfs-mount.toml](etc/mesh-init/cfs-mount.toml)) running `cfs-sync ... --restricted` with minimal capabilities (`CAP_SYS_ADMIN`, `CAP_DAC_OVERRIDE`, `CAP_FOWNER`), hardcoded `/nix/var/cfs`, mandatory signature verification + `verity=require`, and `CFS_*` env vars / CLI overrides ignored.

```text
signer signature -> EROFS fs-verity digest -> composefs metadata -> backing-object digest
```

**Requirements:** Workers mounting verified images need Linux `>= 6.15` (`erofs` + `overlay` new-mount API) and an `fs-verity`-capable filesystem (`ext4 -O verity`, `btrfs`, `f2fs`, or `xfs`). Builders, signers, and servers need neither root nor kernel `fs-verity`.

## Binaries

| Binary | Role |
| --- | --- |
| `nix-cfs` | Build/pack/import/commit images, inspect/diff refs, hardlink checkout or R/W export, and GC |
| `cfs-sync` | Serverless `CFSSYNC1` sync (`serve`/`ls`/`pull`/`push`), keygen/sign/verify, `--restricted` mount/umount, and A/B slots |
| `cfs-oci` | Read-only OCI Distribution HTTP/1.1 server (`serve`/`prune-cache`) and OCI remote puller (`pull`) |

Full per-subcommand reference: [docs/advanced.md](docs/advanced.md#cli-reference).

The OCI server is creating deterministic layers live from the CFS repo - no separate storage, it is just
a different way to distribute the data. It is also possible to use a real OCI server for distribution.

## Install

```sh
# Nix flake (x86_64-linux / aarch64-linux, static musl + runtime tools):
nix build github:costinm/nix-composefs -o "$HOME/opt/cfs"
export PATH="$HOME/opt/cfs/bin:$PATH"

# Static release tarball (no Nix required; set VER to a release tag):
VER=v1.0.0
curl -fL "https://github.com/costinm/nix-composefs/releases/download/${VER}/nix-composefs-${VER}-$(uname -m)-unknown-linux-musl.tar.gz" \
  | tar -xz -C /usr/local

# From source (static musl):
cargo build --locked --release --workspace --bins --target x86_64-unknown-linux-musl
```

## Minimal Flow

```sh
# Builder (unprivileged, no fs-verity needed):
nix-cfs init
nix build .#app -o target/app && nix-cfs build target/app

# Signer (unprivileged; generates Ed25519 key under ~/.config/cfs/keys):
cfs-sync keygen
cfs-sync pull --pub-key /path/to/builder.pub builder/app
cfs-sync sign app

# Worker (unprivileged pull; mount runs via cfs-mount@app.service / cfs-mount.toml):
cfs-sync pull app                  # verifies signature, checks digests, enables fs-verity
# Service manager activates cfs-mount@app.service -> /mnt/app (never `sudo cfs-sync mount`)

# Or unprivileged user install without mounting (-> $HOME/opt/app):
nix-cfs checkout --opt app
```

## Docs

- [docs/flow.md](docs/flow.md) — host provisioning, builder/signer/worker/control flow, and `/mnt`/`/opt`/`$HOME/opt` layout
- [docs/container-layout.md](docs/container-layout.md) — `nix-cfs build` rootfs layout and `bwrap` / `podman` / `systemd` examples
- [docs/upgrades.md](docs/upgrades.md) — optional atomic A/B slot upgrades (`--next`, `slot`)
- [docs/advanced.md](docs/advanced.md) — CLI reference, rootless builds, `--no-copy`, `--native`, OCI, service units, config & env vars

## Development

```sh
. ./env.sh
ncp-build
ncp-test
ncp-install      # nix build path:.#nix-composefs -o "$HOME/opt/cfs"
```

Static musl binaries are built from zero-`unsafe` Rust crates (`crates/*`). See [LICENSE](LICENSE).
