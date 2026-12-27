#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

target="$(uname -m)-unknown-linux-musl"
release="target/cargo/$target/release"
flags=(--workspace --target "$target" --target-dir target/cargo)

if [[ -z ${OPT:-} ]]; then
    [[ -d ${HOME:-}/opt ]] && OPT="$HOME/opt" || OPT=/opt
fi

use_env() {
    local env=$1 ref=$2 check=${3:-}
    [[ -n $check ]] && command -v "$check" >/dev/null 2>&1 && return 0
    [[ -r "$OPT/$env/bin/activate" ]] && { . "$OPT/$env/bin/activate"; return 0; }
    printf 'Missing %s. Setup:\n  nix build %s -o %s/%s\n' "$env" "$ref" "$OPT" "$env" >&2
    return 1
}

build() {
    use_env rust-dev "github:costinm/ssh-mesh?dir=devenv#rust-dev" cargo
    cargo build "${flags[@]}" --release
    echo "Binaries: $release/{cfs,nix-cfs,cfs-oci}"
}

dist() {
    local dest="${1:-target/dist}"
    rm -rf "$dest"
    install -Dm755 -t "$dest/bin" "$release/cfs" "$release/nix-cfs" "$release/cfs-oci"
    install -Dm644 -t "$dest/lib/systemd/system" lib/systemd/system/*
    install -Dm644 etc/mesh-init/cfs-mount.toml "$dest/etc/mesh-init/cfs-mount.toml"
}

cfs() {
    local image="${1:-cfs}"
    dist
    "$release/cfs" import --normalize --image "$image" target/dist
}

[[ $# -gt 0 ]] || set -- build
case "$1" in
    build|dist|cfs) "$@" ;;
    *) echo 'Usage: scripts/build.sh [build|dist|cfs]' >&2; exit 2 ;;
esac
