#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
target="$(uname -m)-unknown-linux-musl"
release="target/cargo/$target/release"
flags=(--workspace --target "$target" --target-dir target/cargo)

deps() {
    nix profile add --profile target/nix/profiles/profile .#nix-composefs 2>/dev/null \
        || nix profile install --profile target/nix/profiles/profile .#nix-composefs
}

check() {
    cargo check "${flags[@]}" --all-targets
}

build() {
    cargo build "${flags[@]}" --release
    echo "Binaries: $release/{cfs,nix-cfs,cfs-oci}"
}

cfs() {
    build
    "$release/cfs" pack cfs --bin "$release/cfs" --bin "$release/nix-cfs" --bin "$release/cfs-oci"
}

test() {
    cargo test "${flags[@]}" "$@"
}

install() {
    mkdir -p "$HOME/opt"
    nix build "path:$PWD#nix-composefs" -o "$HOME/opt/cfs"
}

all() {
    check
    build
    test
}

[[ $# -gt 0 ]] || set -- build
case "$1" in
    build|cfs|check|test|install|deps|all) "$@" ;;
    *) echo 'Usage: scripts/build.sh [build|cfs|check|test|install|deps|all]' >&2; exit 2 ;;
esac
