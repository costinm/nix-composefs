# Container Rootfs Layout

`nix-cfs build` emits a `dockerTools`-aligned read-only EROFS rootfs usable with `bwrap`, `podman --rootfs`, or `systemd` `RootDirectory`.

## 1. Image Layout (`nix-cfs build`)

| Path | Kind / Content | Notes |
| --- | --- | --- |
| `/nix/store/<nix32>-<name>` | Closure store paths | Preserved verbatim |
| `/nix/var/nix/profiles/default` | Symlink `-> /nix/store/<top>` | Default profile target (when top store path is known) |
| `/opt/<stem>` | Symlink `-> /nix/store/<top>` | Package stem from `<name>` or `--image` (version suffix `-<N>` stripped) |
| `/bin/*`, `/etc/*`, `/lib/*`, `/share/*`, ... | Merged entries/symlinks from `<top>` | Exposes top-level executables directly (`/bin/<app>`) |
| `/bin/sh`, `/usr/bin/env` | Compatibility symlinks | Added from closure `sh`/`bash` and `coreutils` `env` when absent |
| `/etc/ssl/certs/{ca-bundle,ca-certificates}.crt`, `/etc/pki/tls/certs/ca-bundle.crt` | CA bundle symlinks | Linked from closure `cacert` when absent |
| `/etc/{passwd,group,nsswitch.conf,hosts,resolv.conf,machine-id}` | Inline files (`<= 64` B) | Minimal NSS/identity defaults; zero extra CAS objects |
| `/home/<stem>` | Directory (`0755`) | Persistent writable data mountpoint |
| `/tmp`, `/var/tmp` | Directories (`1777`) | Volatile writable `tmpfs` mountpoints |
| `/run`, `/dev`, `/proc`, `/sys`, `/mnt` | Directories (`0755`) | Runtime/kernel mountpoints |

- `cfs commit` / `nix-cfs commit` hardlinks source files into CAS in-place (`fs-verity`); `cfs import <DIR>` copies/CoWs arbitrary directories unchanged with no synthetic rootfs wrapper.
- `nix-cfs checkout <IMAGE>` (1 arg) hardlinks `/nix/store/*` read-only, registers paths via `nix-store --load-db`, and creates/updates the `/opt/<stem>` symlink; `cfs checkout <IMAGE> <DIR>` extracts the full rootfs; `cfs export <IMAGE> <DIR>` writes independent R/W copies (`FICLONE`/copy).

## 2. Running an Image

Point the examples below at either a verified `/mnt/app` mount (via `cfs-mount@app.service`) or a rootless checkout/export directory (`cfs checkout app ~/apps/app` or `cfs export app ~/apps/app` — no mount, no root, and no host `/nix` needed for `bwrap`).

### `bwrap`

```sh
mkdir -p ~/.local/state/app
bwrap --unshare-all --share-net --die-with-parent \
  --ro-bind /mnt/app / \
  --proc /proc --dev /dev --ro-bind /sys /sys \
  --tmpfs /tmp --tmpfs /var/tmp --tmpfs /run --tmpfs /home \
  --bind ~/.local/state/app /home/app \
  --chdir /home/app --setenv HOME /home/app \
  /bin/app
```

### `podman`

```sh
mkdir -p /var/lib/app
podman run --rm --read-only \
  --rootfs /mnt/app \
  --tmpfs /tmp:rw,mode=1777 \
  --tmpfs /var/tmp:rw,mode=1777 \
  --tmpfs /run:rw,mode=0755 \
  -v /var/lib/app:/home/app \
  -w /home/app -e HOME=/home/app \
  /bin/app
```

### `systemd`

```ini
# /etc/systemd/system/app.service
[Unit]
Description=app (verified composefs rootfs)
Requires=cfs-mount@app.service
After=cfs-mount@app.service

[Service]
RootDirectory=/mnt/app
DynamicUser=yes
StateDirectory=app
BindPaths=/var/lib/app:/home/app
BindReadOnlyPaths=/etc/resolv.conf /etc/passwd /etc/group
TemporaryFileSystem=/tmp:mode=1777 /var/tmp:mode=1777 /run:mode=0755
Environment=HOME=/home/app
WorkingDirectory=/home/app
ExecStart=/bin/app

[Install]
WantedBy=multi-user.target
```
