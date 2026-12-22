{
  description = "nix-composefs — composefs images and digest stores for Nix closures";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    crane.url = "github:ipetkov/crane";
  };

  outputs = { self, nixpkgs, rust-overlay, crane }:
    let
      supportedSystems = [ "x86_64-linux" "aarch64-linux" ];
      archMeta = {
        "x86_64-linux" = {
          muslTarget = "x86_64-unknown-linux-musl";
          envLower = "x86_64_unknown_linux_musl";
          envUpper = "X86_64_UNKNOWN_LINUX_MUSL";
        };
        "aarch64-linux" = {
          muslTarget = "aarch64-unknown-linux-musl";
          envLower = "aarch64_unknown_linux_musl";
          envUpper = "AARCH64_UNKNOWN_LINUX_MUSL";
        };
      };
      forAllSystems = nixpkgs.lib.genAttrs supportedSystems;
    in
    {
      packages = forAllSystems (system:
        let
          meta = archMeta.${system};
          muslTarget = meta.muslTarget;

          pkgs = import nixpkgs {
            inherit system;
            overlays = [ (import rust-overlay) ];
          };

          rustToolchain = pkgs.rust-bin.stable.latest.default.override {
            targets = [ muslTarget ];
          };
          craneLib = (crane.mkLib pkgs).overrideToolchain (_: rustToolchain);
          src = craneLib.cleanCargoSource ./.;

          # Strictly static musl build: crane runs on host stdenv, while cargo
          # targets musl and pkgsStatic gcc compiles native C deps (e.g. zstd-sys).
          muslCc = pkgs.pkgsStatic.stdenv.cc;
          muslLinker = "${muslCc}/bin/${muslTarget}-gcc";
          muslArgs = {
            CARGO_BUILD_TARGET = muslTarget;
            CARGO_BUILD_RUSTFLAGS = "-C target-feature=+crt-static";
            "CARGO_TARGET_${meta.envUpper}_LINKER" = muslLinker;
            "CC_${meta.envLower}" = muslLinker;
            preBuild = ''
              mkdir -p .bin
              ln -s ${muslLinker} .bin/musl-gcc
              export PATH=$PWD/.bin:$PATH
            '';
          };

          nixComposefs = craneLib.buildPackage ({
            inherit src;
            pname = "nix-composefs";
            cargoExtraArgs = "--workspace";
            strictDeps = true;
            doCheck = true;
            postInstall = ''
              ln -s nix-cfs "$out/bin/nix-composefs"
              ln -s cfs-sync "$out/bin/composefs-sync"
              install -Dm644 "${./lib/systemd/system}/cfs-mount@.service" "$out/lib/systemd/system/cfs-mount@.service"
              install -Dm644 "${./lib/systemd/system}/cfs-mount-all.service" "$out/lib/systemd/system/cfs-mount-all.service"
              install -Dm644 "${./lib/systemd/system}/cfs-oci.socket" "$out/lib/systemd/system/cfs-oci.socket"
              install -Dm644 "${./lib/systemd/system}/cfs-oci@.service" "$out/lib/systemd/system/cfs-oci@.service"
              substituteInPlace \
                "$out/lib/systemd/system/cfs-mount@.service" \
                "$out/lib/systemd/system/cfs-mount-all.service" \
                --replace-fail '/usr/bin/cfs-sync' "$out/bin/cfs-sync"
              substituteInPlace "$out/lib/systemd/system/cfs-oci@.service" \
                --replace-fail '/usr/bin/cfs-oci' "$out/bin/cfs-oci"
              install -Dm644 ${./etc/mesh-init/cfs-mount.toml} "$out/etc/mesh-init/cfs-mount.toml"
            '';
          } // muslArgs);

          # Runtime tooling used by external transport and verification hooks.
          deps = pkgs.symlinkJoin {
            name = "nix-composefs-deps";
            paths = with pkgs; [
              coreutils
              erofs-utils
              fsverity-utils
              fuse3
              composefs
            ];
          };

          # Full bundle: static binaries plus runtime inspection tools.
          nixComposefsFull = pkgs.symlinkJoin {
            name = "nix-composefs-bundle";
            paths = [ nixComposefs deps ];
          };
        in
        {
          default = nixComposefsFull;
          "nix-composefs" = nixComposefsFull;
          "nix-composefs-bin" = nixComposefs;
          inherit nixComposefs deps;
        });

      devShells = forAllSystems (system:
        let
          meta = archMeta.${system};
          muslTarget = meta.muslTarget;
          pkgs = import nixpkgs {
            inherit system;
            overlays = [ (import rust-overlay) ];
          };
          rustToolchain = pkgs.rust-bin.stable.latest.default.override {
            targets = [ muslTarget ];
          };
          muslCc = pkgs.pkgsStatic.stdenv.cc;
          muslLinker = "${muslCc}/bin/${muslTarget}-gcc";
        in
        {
          default = pkgs.mkShell ({
            buildInputs = [
              rustToolchain
              muslCc
              self.packages.${system}.default
              pkgs.cargo
            ];
            shellHook = ''
              export CARGO_TARGET_DIR="$PWD/target/cargo"
              export CARGO_BUILD_TARGET=${muslTarget}
              export CARGO_BUILD_RUSTFLAGS="-C target-feature=+crt-static"
              export CC_${meta.envLower}=${muslLinker}
              export CARGO_TARGET_${meta.envUpper}_LINKER=${muslLinker}
            '';
          });
        });
    };
}
