FROM rust:1-slim-bookworm AS build

RUN set -eu; \
    apt-get update && apt-get install -y --no-install-recommends \
      musl-tools \
      linux-libc-dev \
    && rm -rf /var/lib/apt/lists/*; \
    ARCH="$(uname -m)"; \
    mkdir -p "/usr/include/${ARCH}-linux-musl"; \
    ln -sfn /usr/include/linux "/usr/include/${ARCH}-linux-musl/linux"; \
    ln -sfn /usr/include/asm-generic "/usr/include/${ARCH}-linux-musl/asm-generic"; \
    ln -sfn "/usr/include/${ARCH}-linux-gnu/asm" "/usr/include/${ARCH}-linux-musl/asm"; \
    rustup target add "${ARCH}-unknown-linux-musl"

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY crates ./crates
COPY lib ./lib
COPY etc ./etc

RUN set -eu; \
    ARCH="$(uname -m)"; \
    TARGET="${ARCH}-unknown-linux-musl"; \
    UPPER_ARCH="$(printf '%s' "$ARCH" | tr '[:lower:]' '[:upper:]')"; \
    env \
      RUSTFLAGS="-C target-feature=+crt-static" \
      "CC_${ARCH}_unknown_linux_musl=musl-gcc" \
      "CARGO_TARGET_${UPPER_ARCH}_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc" \
      CARGO_PROFILE_RELEASE_DEBUG=0 \
      CARGO_PROFILE_RELEASE_STRIP=symbols \
      cargo build --locked --release --target "$TARGET" --workspace --bins; \
    mkdir -p /staging/bin /staging/lib/systemd/system /staging/etc/mesh-init; \
    for name in nix-cfs cfs-sync cfs-oci; do \
      bin="/src/target/${TARGET}/release/${name}"; \
      [ -x "$bin" ] || { echo "ERROR: missing executable $bin" >&2; exit 1; }; \
      readelf -h "$bin" >/dev/null; \
      if readelf -lW "$bin" | grep -F INTERP >/dev/null; then \
        echo "ERROR: $bin has PT_INTERP (dynamic loader)" >&2; exit 1; \
      fi; \
      if readelf -dW "$bin" | grep -F '(NEEDED)' >/dev/null; then \
        echo "ERROR: $bin has DT_NEEDED dependencies" >&2; exit 1; \
      fi; \
      if readelf -SW "$bin" | grep -E '[[:space:]]\.(symtab|debug_)' >/dev/null; then \
        echo "ERROR: $bin is not stripped" >&2; exit 1; \
      fi; \
      cp "$bin" "/staging/bin/${name}"; \
    done; \
    cp /src/lib/systemd/system/* /staging/lib/systemd/system/; \
    sed -i 's|/usr/bin/cfs-sync|/bin/cfs-sync|g; s|/usr/bin/cfs-oci|/bin/cfs-oci|g' /staging/lib/systemd/system/*; \
    cp /src/etc/mesh-init/cfs-mount.toml /staging/etc/mesh-init/cfs-mount.toml

FROM scratch
COPY --from=build /staging/bin/nix-cfs /bin/nix-cfs
COPY --from=build /staging/bin/cfs-sync /bin/cfs-sync
COPY --from=build /staging/bin/cfs-oci /bin/cfs-oci
COPY --from=build /staging/lib/systemd/system/ /lib/systemd/system/
COPY --from=build /staging/etc/mesh-init/cfs-mount.toml /etc/mesh-init/cfs-mount.toml
ENV PATH=/bin
ENTRYPOINT ["/bin/nix-cfs"]
