FROM rust:1-slim-bookworm AS build

RUN apt-get update && apt-get install -y --no-install-recommends \
    musl-tools \
    linux-libc-dev \
    && rm -rf /var/lib/apt/lists/* \
    && ln -sfn /usr/include/linux /usr/include/x86_64-linux-musl/linux \
    && ln -sfn /usr/include/asm-generic /usr/include/x86_64-linux-musl/asm-generic \
    && ln -sfn /usr/include/x86_64-linux-gnu/asm /usr/include/x86_64-linux-musl/asm

RUN rustup target add x86_64-unknown-linux-musl

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY crates ./crates
COPY lib ./lib

RUN set -eu; \
    RUSTFLAGS="-C target-feature=+crt-static" \
    CC_x86_64_unknown_linux_musl=musl-gcc \
    CARGO_PROFILE_RELEASE_DEBUG=0 \
    CARGO_PROFILE_RELEASE_STRIP=symbols \
    cargo build --locked --release --target x86_64-unknown-linux-musl --workspace --bins && \
    for bin in /src/target/x86_64-unknown-linux-musl/release/nix-cfs /src/target/x86_64-unknown-linux-musl/release/cfs-sync /src/target/x86_64-unknown-linux-musl/release/cfs-oci; do \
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
    done && \
    mkdir -p /staging/lib/systemd/system && \
    cp /src/lib/systemd/system/cfs-mount@.service /staging/lib/systemd/system/cfs-mount@.service && \
    sed -i 's|/usr/bin/cfs-sync|/bin/cfs-sync|g' /staging/lib/systemd/system/cfs-mount@.service

FROM scratch
COPY --from=build /src/target/x86_64-unknown-linux-musl/release/nix-cfs /bin/nix-cfs
COPY --from=build /src/target/x86_64-unknown-linux-musl/release/cfs-sync /bin/cfs-sync
COPY --from=build /src/target/x86_64-unknown-linux-musl/release/cfs-oci /bin/cfs-oci
COPY --from=build /staging/lib/systemd/system/cfs-mount@.service /lib/systemd/system/cfs-mount@.service
COPY etc/mesh-init/*.toml /etc/mesh-init/
ENV PATH=/bin
ENTRYPOINT ["/bin/nix-cfs"]
