# Sync Protocols

`cfs` syncs composefs EROFS manifests, detached signatures, and content-addressed objects over two read-only protocols: `9P2000.L` and OCI Distribution.

## 9P2000.L

- **Transports:** stdin/stdout (`ssh://`, `[user@]host`, `mux://`), Unix sockets (`unix://`), and TCP (`tcp://`).
- **Messages:** read-only `9P2000.L` (`Tversion`, `Tattach`, `Twalk`, `Tlopen`, `Tgetattr`, `Treaddir`, `Tread`, `Tclunk`).

### Namespace Layout

```text
/pubkeys/<16-hex-key-id>              # published public signing keys
/images/refs/<ref>                    # EROFS manifest (nested dirs allowed, e.g. slots/101.cfs)
/images/refs/<ref>.<16-hex-key-id>.sig # detached signature
/objects/<xx>/<62-hex>                # fsverity-sha256-12 object (4 KiB blocks; supports offset/count Tread)
```

### Pull Flow

1. List the ref's parent directory under `/images/refs/` (`Treaddir`) to find matching `<ref>.<16-hex-key-id>.sig` files, then read `/images/refs/<ref>` and those `.sig` files (clients may also `Twalk` directly by their configured trusted key IDs).
2. Verify the EROFS digest and detached signatures before parsing EROFS.
3. Diff required object digests from the EROFS manifest against the local CAS.
4. Stream only missing objects from `/objects/<xx>/<62-hex>`, verify each digest, and commit the ref and signatures atomically.

### Push (Reverse-Pull)

Reverse-pull over the same read-only `9P2000.L` layout (no `Twrite`): the sender exposes only the pushed ref, its `.sig` files, and reachable objects while the receiver pulls, verifies, and commits atomically.

## OCI Distribution

- **Transports:** any standard external OCI Distribution registry (`oci://`, `http(s)://`, `docker://`, bare `host.domain/prefix`) or local OCI image layout (`ocidir://`).
- **Endpoints:** standard `/v2/<repo>/manifests/<tag|digest>` (image manifest or image index, with standard registry Bearer token auth) and `/v2/<repo>/blobs/<sha256:digest>` (`.tar`, `.tar.zst`, or `.tar.gz` layers). `<repo>` is any standard registry repository name.

### Tar Layer Layout

```text
images/refs/<ref>                      # EROFS manifest (also accepts images/<ref> or <ref>)
images/refs/<ref>.<16-hex-key-id>.sig  # detached signature
objects/<xx>/<62-hex>                  # fsverity-sha256-12 object (also accepts composefs/objects/<xx>/<62-hex>)
```

### Pull Flow

1. Fetch the manifest (expanding image indexes) via `/v2/<repo>/manifests/<tag>`.
2. Scan layers in reverse order to locate `images/refs/<ref>` and matching `.sig` files (placing the small EROFS + `.sig` layer last avoids downloading object layers first).
3. Verify the EROFS digest and detached signatures before parsing EROFS, then diff required objects against the local CAS.
4. Fetch object layers only while required objects remain missing (reusing cached/incremental layers), verify each extracted object digest, and commit atomically.

### Built-In CAS-Backed Server Extensions

- Serves CAS refs directly under `/v2/{composefs,cfs}/<ref>/...` (`cfs/` is a short alias for the original `composefs/` prefix; external registries use whatever `<repo>` name you push to).
- Synthesizes deterministic uncompressed tar layers directly from CAS objects and reuses unchanged object layer digests across incremental releases so registries and clients deduplicate layers.
- Exposes read-only HTTP GET/HEAD extensions alongside `/v2/`:
  - `GET`/`HEAD /refs[?prefix=<p>]` — JSON list (`ref_name`, optional `leaf_ref`, `erofs_digest`, `erofs_size`, `sigs`), `Cache-Control: no-cache`.
  - `GET`/`HEAD /refs/<ref>` — raw EROFS + `x-cfs-digest` + repeated `x-cfs-sig: <suffix>:<b64>`, `Cache-Control: no-cache`.
  - `GET`/`HEAD /objects/<xx>/<62-hex>` — raw object bytes with `ETag` and `Cache-Control: public, max-age=31536000, immutable`.
