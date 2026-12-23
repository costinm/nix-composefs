# nix-composefs

Tools (`nix-cfs`, `cfs-sync`, `cfs-oci`) that build, sign, sync, verify, and mount composefs V1 EROFS images backed by a deduplicated CAS (`/nix/var/cfs` when running as `root` or matching its owner UID, else `~/.local/share/cfs`). Works for both Nix closures and non-Nix projects.

## Why

- **Verified, zero-copy images without a worker daemon.** A signed EROFS image is the sole manifest (full POSIX metadata, `<= 64` B inline files, and per-file `fs-verity` SHA-256 digests). Unlike Nix NARs/daemons or unpacked OCI tarballs, backing objects live once in `objects/xx/<62-hex>`, are shared across apps and A/B slots, and are verified block-by-block by the Linux kernel (`verity=require`) on read-only mounts.
- **Split trust (`builder` != `signer` != `worker`).** Builders run unprivileged with no kernel `fs-verity` support required. A separate signer cross-checks reproducible builds and signs with Ed25519 or RSA (X.509) keys as detached `.<key-id>.sig` files. Workers trust only the signer's key-ID-indexed public keys and can fetch objects from SSH, OCI, or untrusted mirrors.
- **No `sudo` for mounts.** `cfs-sync` is **not** designed to be run via `sudo` by interactive users. `cfs-sync mount` defaults to secure verification (`verity=require`, no arbitrary key flags); production mounting is owned by a locked-down service unit (`systemd` `cfs-mount@.service` / `cfs-mount-all.service`, or `mesh-init` [etc/mesh-init/cfs-mount.toml](etc/mesh-init/cfs-mount.toml)) running `cfs-sync ctl --` (or `--restricted` on `mount`/`umount`/`slot`) with minimal capabilities (`CAP_SYS_ADMIN`, `CAP_DAC_OVERRIDE`, `CAP_FOWNER`), hardcoded `/nix/var/cfs`, `--unverified` disallowed, and `CFS_*` env vars ignored.

```text
signer signature (.<16-hex-key-id>.sig) -> EROFS fs-verity digest -> composefs metadata -> backing-object digest
```

**Trust roots (no `/etc`):** If `/run/trust/cfs` exists (owned by the identity user or `root`), verifiers open only `/run/trust/cfs/<key-id>` with no fallback. Otherwise they open `/nix/var/cfs/trust/<key-id>` (`/nix/var/cfs` must be owned by `root` or the trusted non-root identity UID; dev hosts owned by `build` do not isolate against `build`). See [docs/advanced.md](docs/advanced.md#trust-roots--verification).

**Requirements:** Workers mounting verified images need Linux `>= 6.15` (`erofs` + `overlay` new-mount API) and an `fs-verity`-capable filesystem (`ext4 -O verity`, `btrfs`, `f2fs`, or `xfs`). Builders, signers, and servers need neither root nor kernel `fs-verity`.

## Binaries

| Binary | Role |
| --- | --- |
| `nix-cfs` | Build/pack/import/commit images, inspect/diff refs, hardlink checkout or R/W export, and GC |
| `cfs-sync` | Serverless `CFSSYNC1` sync (`serve`/`ls`/`pull`/`push`), keygen/sign/verify, restricted mount/umount, and A/B slots |
| `cfs-oci` | Read-only OCI Distribution HTTP/1.1 server (`serve`/`prune-cache`) and OCI remote puller (`pull`) |

Full per-subcommand reference: [docs/advanced.md](docs/advanced.md#cli-reference).

The OCI server builds deterministic layers live from the CFS repo — no separate storage, just another distribution protocol. External OCI registries also work.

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

### Rootless (no root, no mount, no `/nix` needed for non-Nix)

All builds run identically as regular users (userspace `fs-verity` hashing; no UID-based policy). UID/permission checks apply only on workers: system `/nix/var/cfs` verifies by default, while regular-user mode defaults to `~/.local/share/cfs`, trusts SSH (`ssh://`, `user@host`, `mux://`, `unix://`), and skips download/checkout hashing like a deduplicated archive. Pass `--verify` with keys in `~/.config/cfs/trust/<key-id>` to verify signatures and newly downloaded objects at pull time.

```sh
# Machine A:
nix-cfs import ./myapp                     # or: nix-cfs pack myapp --bin ./myapp

# Machine B (regular user SSH):
cfs-sync pull user@hostA/myapp
nix-cfs checkout --opt myapp               # -> $HOME/opt/myapp (+ -stable; auto-copies across FS)
# Or: nix-cfs export myapp ./myapp-rw      # independent R/W copy/CoW
```

See [docs/rootless.md](docs/rootless.md) for rootless Nix builds via `bwrap` and running images without Nix on the target host.

### Verified Images

```sh
# Builder (unprivileged, no fs-verity needed):
nix-cfs init
nix build .#app -o target/app && nix-cfs build target/app

# Signer (unprivileged; generates Ed25519 key under ~/.config/cfs/keys; config in ~/.config/cfs/signer.conf):
cfs-sync keygen                    # prints key_id and trust install command
cfs-sync pull --unverified builder/app   # TODO: signer-issued builder certs with builder CN
cfs-sync sign app                  # writes app.cfs.<key-id>.sig

# Worker (install signer public key at /nix/var/cfs/trust/<key-id>, or /run/trust/cfs/<key-id>):
install -Dm644 image_key.pub /nix/var/cfs/trust/<key-id>
cfs-sync pull app                  # verifies .<key-id>.sig, checks digests, enables fs-verity
# Service manager activates cfs-mount@app.service -> /mnt/app (never `sudo cfs-sync mount`)
```

## Docs

- [docs/rootless.md](docs/rootless.md) — rootless / unverified build, SSH sync, checkout, export, and `bwrap` Nix builds
- [docs/flow.md](docs/flow.md) — host provisioning, builder/signer/worker/control flow, and `/mnt`/`/opt`/`$HOME/opt` layout
- [docs/container-layout.md](docs/container-layout.md) — `nix-cfs build` rootfs layout and `bwrap` / `podman` / `systemd` examples
- [docs/upgrades.md](docs/upgrades.md) — optional atomic A/B slot upgrades (`--next`, `slot`)
- [docs/advanced.md](docs/advanced.md) — trust roots, CLI reference, rootless builds, `--no-copy`, `--native`, OCI, service units, config & env vars

## Development

```sh
. ./env.sh
ncp-build
ncp-test
ncp-install      # nix build path:.#nix-composefs -o "$HOME/opt/cfs"
```

Static musl binaries are built from zero-`unsafe` Rust crates (`crates/*`). `crates/composefs` extracts and forks a subset of [composefs-rs](https://github.com/composefs/composefs-rs) (`MIT OR Apache-2.0`) with different trade-offs (pure Rust, static musl, Linux `>= 6.15` new-mount API, minimal dependencies); it is not intended to be compatible with upstream `composefs-rs` beyond standard composefs EROFS images. See [LICENSE](LICENSE).
