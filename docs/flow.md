# CFS Pull & Update Flow

Minimal workflow across `builders`, `signer`, `workers`, and `control`. See [advanced.md](advanced.md) for `bwrap`, dev/insecure options, OCI remotes, serving modes, and full config/env reference.

## Trust & Defaults

- **Signed by default (recommended):** `workers` verify images against `signer`'s public key (default: the InitOS UEFI `db` key that signs kernel and modules). Unsigned pulls remain supported (`--unsigned` — faster, no `fs-verity` needed, comparable to standard Debian/Nix installs).
- **Split trust:** `builders` never run as `root` and auto-generate lower-trust builder keys (`signer` trusts builder keys and can cross-check identical EROFS digests across multiple builders before re-signing with the prod key; prod `workers` trust only `signer`, while dev/test workers may opt in).
- **Host isolation:** `signer` may co-locate with `control`, but should stay separate from `builders` and `workers` and as isolated as possible. `builders` and `signer` serve read-only and need no SSH or push access on `workers`.
- **Defaults:** files live in `/nix/var/cfs`; `/nix/var/cfs/config` (default pull remote, trusted keys, builder key) is auto-created on first run or `nix-cfs init`; `.cfs` suffix is added automatically when omitted (`app` -> `app.cfs`).

## One-time host setup

Directory and config (no `sudo` needed with rootless Nix or a `bwrap` private `/nix` mount; see [advanced.md](advanced.md)):

```sh
sudo mkdir -p /nix/var/cfs && sudo chown "$USER" /nix/var/cfs   # only if /nix is root-owned
nix-cfs init
```

Serving and mounting:

- **Serving (`builders`, `signer`):** uses SSH like `git` (`cfs-sync pull` runs `cfs-sync serve --stdio` over SSH). Create an unprivileged `cfs` (or `git`) user with read-only access — `/nix/var/cfs` (except `keys/`) and `/nix/store` are world-readable — or use an OCI remote / standalone TCP listener in [advanced.md](advanced.md).
- **Mounting (`workers`):** configure a restricted privileged `systemd` template unit (`cfs-mount@.service`) or `mesh-init` service (`cfs-mount`) that invokes `cfs-sync mount --restricted -- <NAME>` directly (no shell script), verifying signatures first and mounting signed `<NAME>.cfs` read-only at `/mnt/<NAME>`.

## 1. Build machines (`builders`)

Have Nix + source; no `sudo`, no kernel `fs-verity` needed (digests are computed in userspace, works in CI / GitHub Actions). Can copy/`FICLONE` into `/nix/var/cfs`, or use `--no-copy` to index `/nix/store` directly via `sources.fval` (with `sources.log` delta + legacy `sources.tsv` read fallback). `.#nixtarget` is independent of the output image name:

```sh
nix build .#nixtarget -o target/app
nix-cfs build target/app           # packs closure -> app.cfs (auto-signed with builder.key)
```

Periodic cleanup (no `sudo`):

```sh
nix store gc && nix-cfs gc
```

## 2. Sign machine (`signer`)

Holds prod signing keys; pulls from `builders` (or OCI), verifies builder signatures (requiring identical reproducible EROFS digests across multi-builder pools), and re-signs with the prod UEFI `db` key:

```sh
cfs-sync pull builder/app          # verifies builder key
cfs-sync sign app                  # signs app.cfs in CAS with UEFI db key
```

## 3. Worker machines (`workers`)

Pull like OCI `pull` (`cfs-sync pull` from `signer`, or `cfs-oci pull` from an OCI remote in `/nix/var/cfs/config`), verifying `signer`'s signature (UEFI `db` or `/nix/var/cfs/config`) and sealing objects with kernel `fs-verity` (`0444`), then mount via `systemd` or `mesh-init`:

```sh
cfs-sync pull app                  # uses default remote in /nix/var/cfs/config (or signer/app)
systemctl start cfs-mount@app      # or: mesh cfs-mount cfs mount app -> /mnt/app
# or hardlink checkout + Nix DB registration:
sudo nix-cfs checkout app --import
```

Backing objects can be fetched from any untrusted mirror (`builders`, OCI, peer) because the signed EROFS authenticates every object digest.

## Optional Native Mode (`--native`, non-Nix `/opt/NAME` packages)

For static packages without `/nix/store` ceremony, `--native` (opt-in; default CAS `objects/xx/` is unchanged) keeps `objects/xx/` virtual on disk: EROFS entries use canonical tree redirects (`/bin/app`), deduplicated by digest/hardlink, while still enforcing EROFS signatures and kernel `fs-verity`:

```sh
# Builder: deterministic native-redirect EROFS in images/<hex> + sources.fval (no objects/xx/)
nix-cfs import --native --image myapp ./stage

# Worker: pull over CFSSYNC1 or OCI directly into native backing dir, write .basedir, and mount
cfs-sync pull --native /var/lib/cfs-data/myapp myapp
sudo cfs-sync mount myapp /opt/myapp   # honors <ref>.basedir + verity=require
```

## 4. Control machine (`control`)

Orchestrates builds, signing, and fan-out pulls via `ssh` or `mesh` (`mesh DEST COMPONENT METHOD ARGS`) without `sudo` on `builders` or sharing signing keys:

```sh
ssh builder "cd /ws/app && nix build .#nixtarget -o target/app && nix-cfs build target/app"
ssh signer  "cfs-sync pull builder/app && cfs-sync sign app"
for host in node1 node2 node3; do
  ssh "$host" "cfs-sync pull app && sudo systemctl start cfs-mount@app"
done

# Equivalent with mesh (mesh DEST COMPONENT METHOD ARGS):
# mesh builder cfs build /ws/app target/app
# mesh signer  cfs pull builder/app
# mesh signer  cfs sign app
# for host in node1 node2 node3; do
#   mesh "$host" cfs pull app
#   mesh "$host" cfs mount app
# done
```
