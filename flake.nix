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
      system = "x86_64-linux";
      muslTarget = "x86_64-unknown-linux-musl";

      pkgs = import nixpkgs {
        inherit system;
        overlays = [ (import rust-overlay) ];
      };

      rustToolchain = pkgs.rust-bin.stable.latest.default.override {
        targets = [ muslTarget ];
      };
      craneLib = (crane.mkLib pkgs).overrideToolchain (_: rustToolchain);
      src = craneLib.cleanCargoSource ./.;

      # Static musl cross-build: crane runs on the glibc (host) stdenv, while
      # cargo targets musl and pkgsStatic gcc compiles native C deps (e.g. zstd-sys).
      muslLinker = "${pkgs.pkgsStatic.stdenv.cc}/bin/x86_64-unknown-linux-musl-gcc";
      muslArgs = {
        CARGO_BUILD_TARGET = muslTarget;
        CARGO_BUILD_RUSTFLAGS = "-C target-feature=+crt-static";
        CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER = muslLinker;
        CC_x86_64_unknown_linux_musl = muslLinker;
        preBuild = ''
          mkdir -p .bin
          ln -s ${muslLinker} .bin/musl-gcc
          export PATH=$PWD/.bin:$PATH
        '';
      };

      # All Rust crates are OpenSSL-free (pure-Rust sha2 via crates/composefs);
      # only cc (stdenv) + musl-gcc are needed for static musl linking and zstd-sys.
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
          substituteInPlace "$out/lib/systemd/system/cfs-mount@.service" \
            --replace-fail '/usr/bin/cfs-sync' "$out/bin/cfs-sync"
          install -Dm644 ${./etc/mesh-init/cfs.toml} "$out/etc/mesh-init/cfs.toml"
          install -Dm644 ${./etc/mesh-init/cfs-mount.toml} "$out/etc/mesh-init/cfs-mount.toml"
          install -Dm644 ${./etc/mesh-init/cfs-mount-all.toml} "$out/etc/mesh-init/cfs-mount-all.toml"
          install -Dm644 ${./etc/mesh-init/cfs-oci.toml} "$out/etc/mesh-init/cfs-oci.toml"
          install -Dm644 ${./etc/mesh-init/cfs-sync.toml} "$out/etc/mesh-init/cfs-sync.toml"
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

      # Full bundle: our generator plus runtime inspection tools.
      nixComposefsFull = pkgs.symlinkJoin {
        name = "nix-composefs-bundle";
        paths = [ nixComposefs deps ];
      };

      muslCc = pkgs.pkgsStatic.stdenv.cc;

      devShell = pkgs.mkShell {
        buildInputs = [
          rustToolchain
          muslCc
          nixComposefsFull
          pkgs.cargo
        ];
        shellHook = ''
          export CARGO_TARGET_DIR="$PWD/target/cargo"
          export CARGO_BUILD_TARGET=${muslTarget}
          export CC_x86_64_unknown_linux_musl=${muslCc}/bin/x86_64-unknown-linux-musl-gcc
          export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=${muslCc}/bin/x86_64-unknown-linux-musl-gcc
        '';
      };
    in
    {
      packages.${system} = {
        default = nixComposefsFull;
        "nix-composefs" = nixComposefsFull;
        "nix-composefs-bin" = nixComposefs;
        inherit nixComposefs deps;
      };
      devShells.${system}.default = devShell;
    };
}
