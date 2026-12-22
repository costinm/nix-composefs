#!/usr/bin/env bash
#
# env.sh — nix-composefs development environment.
#
# Source this from a shell (do not exec):
#
#   . ./env.sh            # export PATH and toolchain env (reusing $DEV_ROOT/ssh-mesh-dev and $DEV_ROOT/cfs)
#
# Everything built or cached stays under target/ or $DEV_ROOT ($HOME/opt):
#
#   $DEV_ROOT/cfs                 — installed nix-composefs bundle (ncp-install)
#   $DEV_ROOT/ssh-mesh-dev        — shared ssh-mesh dev flake (rustc/cargo/musl-gcc/cargo cache)
#   target/nix/profiles/profile   — optional project Nix profile
#   target/cargo                  — CARGO_TARGET_DIR (cargo build state)
#
# After sourcing, use:
#   ncp-build   — cargo build --release (--target musl)
#   ncp-test    — cargo test (--target musl)
#   ncp-install — build flake bundle and install symlink to $DEV_ROOT/cfs
#   ncp-run     — run the freshly built nix-cfs binary
#   ncp         — run the freshly built nix-cfs binary

NCP_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
NCP_TARGET="${NCP_TARGET:-${NCP_ROOT}/target}"
NCP_PROFILE="${NCP_PROFILE:-${NCP_TARGET}/nix/profiles/profile}"
NCP_MUSL_TARGET="${NCP_MUSL_TARGET:-x86_64-unknown-linux-musl}"
DEV_ROOT="${DEV_ROOT:-${HOME}/opt}"
CFS_OPT="${CFS_OPT:-${DEV_ROOT}/cfs}"
SSH_MESH_DEV="${SSH_MESH_DEV:-${DEV_ROOT}/ssh-mesh-dev}"

export NCP_ROOT
export NCP_TARGET
export NCP_PROFILE
export NCP_MUSL_TARGET
export DEV_ROOT
export CFS_OPT
export SSH_MESH_DEV
# Match initos naming so scripts can share conventions.
export NIX_PROFILE="${NCP_PROFILE}"
export NIX_CONFIG="${NIX_CONFIG:-experimental-features = nix-command flakes}"
# Keep all cargo build artifacts under target/.
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${NCP_TARGET}/cargo}"

if [ -z "${CARGO_HOME:-}" ] && [ -d "${SSH_MESH_DEV}/cargo" ]; then
    export CARGO_HOME="${SSH_MESH_DEV}/cargo"
fi

_ncp_path_prepend() {
    [ -d "$1" ] || return 0
    local _old="${PATH:-}" _new="" _part
    local _ifs="${IFS}"
    IFS=':'
    for _part in ${_old}; do
        [ -n "${_part}" ] || continue
        [ "${_part}" = "$1" ] && continue
        _new="${_new:+${_new}:}${_part}"
    done
    IFS="${_ifs}"
    PATH="$1${_new:+:${_new}}"
}

# Prepend in lowest-to-highest priority order so dev builds win inside this repo.
_ncp_path_prepend "/nix/var/nix/profiles/default/bin"
[ -n "${CARGO_HOME:-}" ] && _ncp_path_prepend "${CARGO_HOME}/bin"
_ncp_path_prepend "${SSH_MESH_DEV}/nix/build-deps/bin"
_ncp_path_prepend "${SSH_MESH_DEV}/bin"
_ncp_path_prepend "${NCP_PROFILE}/bin"
_ncp_path_prepend "${CFS_OPT}/bin"
_ncp_path_prepend "${CARGO_TARGET_DIR}/${NCP_MUSL_TARGET}/release"
export PATH
unset -f _ncp_path_prepend

# Point Cargo/CC at musl-gcc when present on PATH so native C crates (zstd-sys) build statically.
if command -v x86_64-unknown-linux-musl-gcc >/dev/null 2>&1; then
    MUSL_CC="$(command -v x86_64-unknown-linux-musl-gcc)"
    export CC_x86_64_unknown_linux_musl="${MUSL_CC}"
    export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="${MUSL_CC}"
fi

ncp-build() {
    cargo build --release --workspace --manifest-path "${NCP_ROOT}/Cargo.toml" \
        --target "${NCP_MUSL_TARGET}" "$@"
}

ncp-test() {
    cargo test --workspace --manifest-path "${NCP_ROOT}/Cargo.toml" \
        --target "${NCP_MUSL_TARGET}" "$@"
}

ncp-install() {
    mkdir -p "$(dirname "${CFS_OPT}")"
    nix build "path:${NCP_ROOT}#nix-composefs" -o "${CFS_OPT}" "$@"
    if [ -d "${SSH_MESH_DEV}" ]; then
        mkdir -p "${SSH_MESH_DEV}/bin"
        for _tool in nix-cfs cfs-sync cfs-oci; do
            [ -x "${CFS_OPT}/bin/${_tool}" ] && ln -sfn "${CFS_OPT}/bin/${_tool}" "${SSH_MESH_DEV}/bin/${_tool}"
        done
        unset _tool
    fi
}

ncp() {
    "${CARGO_TARGET_DIR}/${NCP_MUSL_TARGET}/release/nix-cfs" "$@"
}

cfs-sync-bin() {
    "${CARGO_TARGET_DIR}/${NCP_MUSL_TARGET}/release/cfs-sync" "$@"
}

cfs-oci-bin() {
    "${CARGO_TARGET_DIR}/${NCP_MUSL_TARGET}/release/cfs-oci" "$@"
}

ncp-run() {
    ncp "$@"
}
