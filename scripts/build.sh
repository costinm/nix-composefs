#!/usr/bin/env bash
#
# build.sh — iterative build entry point (mirrors initos scripts/build.sh).
#
# Usage: scripts/build.sh [check|build|test|install|deps|all]
#
# Expects either Nix (preferred; everything from the flake, including the
# musl cc) or a host with the required tools already installed.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
MUSL_TARGET="x86_64-unknown-linux-musl"

# Export the environment (reusing $DEV_ROOT/ssh-mesh-dev and $DEV_ROOT/cfs when present).
. "${ROOT}/env.sh"

deps() {
    # Generator plus composefs/runtime tools.
    nix profile add --profile "${NCP_PROFILE}" "${ROOT}/#nix-composefs" 2>/dev/null \
        || nix profile install --profile "${NCP_PROFILE}" "${ROOT}/#nix-composefs"
    echo "Profile: ${NCP_PROFILE}"
}

check() {
    cargo check --workspace --manifest-path "${ROOT}/Cargo.toml" --all-targets \
        --target ${MUSL_TARGET}
}

build() {
    cargo build --release --workspace --manifest-path "${ROOT}/Cargo.toml" \
        --target ${MUSL_TARGET}
    echo "Binaries: ${NCP_TARGET}/cargo/${MUSL_TARGET}/release/{nix-cfs,cfs-sync,cfs-oci}"
}

test() {
    cargo test --workspace --manifest-path "${ROOT}/Cargo.toml" --target ${MUSL_TARGET}
}

install() {
    ncp-install
    echo "Installed: ${CFS_OPT}"
}

all() {
    check
    build
    test
}

if [[ $# -gt 0 ]]; then
    cmd="$1"
    shift
    "$cmd" "$@"
else
    all
fi
