# A/B Versioned Upgrades (Optional)

Regular builds and signing work with unversioned refs (`app.cfs`). For atomic `stable`/`next` upgrades on verified EROFS worker mounts, use `cfs pull --next` and a restricted mount service unit running `cfs ctl --` (not interactive `sudo`). Plain user `cfs checkout` does not use versioning.

## 1. Worker A/B Flow

Builders and signers continue publishing unversioned `app.cfs`. On the worker, `--next` runs unprivileged, picks `max + 1` (`app-1.cfs`, `app-2.cfs`, ...) locally, and points `app-next.cfs` at it without disturbing active `app.cfs`:

```sh
# 1. Stage next unprivileged (verifies signature + enables fs-verity):
cfs pull --next app                   # or: cfs-oci pull --next app
```

The locked-down mount unit (e.g. [etc/mesh-init/cfs-mount.toml](../etc/mesh-init/cfs-mount.toml), running `cfs ctl --` with `CAP_SYS_ADMIN`, `CAP_DAC_OVERRIDE`, `CAP_FOWNER`, or an equivalent `systemd` unit) executes the privileged slot verbs:

| Step | Restricted service args (`cfs ctl -- ...`) | Effect |
| --- | --- | --- |
| Switch | `switch app` | Verifies `-next`, saves prior active in `-stable`, mounts idempotently, flips `/mnt/app` (and `/opt/<NAME>` if `opt/` is present); restart `app` |
| Rollback | `rollback app` | Reverts active (and `/opt/<NAME>`) back to `-stable`, keeping `-next` mounted for inspection; restart `app` |
| Promote | `promote app` | Sets `-stable` to active, clears `-next`, and prunes older `-<old>.cfs` (then run `cfs gc` unprivileged) |
| Boot reconcile | `mount-all` | Idempotently mounts all slotted active/stable/next releases (`cfs-mount-all.service`) |

Enable `lib/systemd/system/cfs-mount-all.service` to reconcile all slotted mounts at boot.

For unprivileged user installs without mounts, extract directly to a plain directory (or pass a custom `<DEST>`):

```sh
cfs checkout app                      # -> $HOME/opt/app (or /opt/app if writable)
```

## 2. Ref & Mount Layout

```text
/nix/var/cfs/images/refs/
  app-1.cfs              -> ../<hex1>
  app-1.cfs.<key-id>.sig
  app-2.cfs              -> ../<hex2>
  app-2.cfs.<key-id>.sig
  app.cfs                -> app-2.cfs   # active
  app-stable.cfs         -> app-1.cfs   # rollback target
  app-next.cfs           -> app-2.cfs   # staged target

/mnt/
  app-1/                                # verified read-only composefs mount
  app-2/                                # verified read-only composefs mount
  app                    -> app-2
  app-stable             -> app-1
  app-next               -> app-2
```

- Trailing `-<N>` is stripped for `/opt/<stem>` and `/home/<stem>` inside `nix-cfs build` containers.
- Slot symlinks always target the concrete leaf (`app-2.cfs`), never `-next.cfs`.
- `pull --next` and `slot switch` enforce non-decreasing `-<N>` versions under an exclusive CAS lock (`slot rollback` allows reverting to `-stable`).

## 3. Nested Namespaces (Optional)

- `--image owner/project/app` — nested namespace; mounts default to `/mnt/cfs/owner/project/app` (`--link-mnt` maintains `/mnt/app`).
- Explicit versioned leaf refs (`app-1.cfs`) continue to be supported on verified worker mounts via `cfs pull --next`.
