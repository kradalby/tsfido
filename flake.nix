{
  description = "tsfido - use a FIDO2 security key on another machine over Tailscale";

  # Pins live in .tack/pins.toml; `tack update` moves them. These placeholders
  # only let a plain flake `follows` a pin (manic-systems/tack#260).
  inputs = {
    empty = {
      url = "file+https://raw.githubusercontent.com/NixOS/nixpkgs/619c39f6eac5d1ed6b8f073a9414baf7034b2356/nixos/tests/empty-file";
      flake = false;
    };
    nixpkgs.follows = "empty";
    flake-utils.follows = "empty";
  };

  outputs =
    { self, ... }@args:
    let
      inputs = (import ./.tack) {
        overrides = args.tackOverrides or { };
        flakeInputs = args;
      };
      inherit (inputs) nixpkgs flake-utils;
      rust = import ./nix/rust.nix { inherit (inputs) crane advisory-db; };
      # The one build of tsfido, on whichever nixpkgs it is given, so the
      # overlay, packages and checks are the same derivations.
      tsfidoFor = pkgs: import ./nix/package.nix { inherit pkgs rust; };
      # A module of ours, with the package of this flake as the default. The key
      # lets a configuration import it twice.
      withPackage = module: package: {
        key = "tsfido#${baseNameOf module}";
        imports = [
          module
          (
            { lib, pkgs, ... }:
            {
              services.tsfido.package = lib.mkDefault (package pkgs);
            }
          )
        ];
      };
    in
    {
      overlays.default = final: _: { inherit (tsfidoFor final) tsfido tsfidod; };

      nixosModules.tsfido = withPackage ./nix/module.nix (pkgs: (tsfidoFor pkgs).tsfidod);
      nixosModules.default = self.nixosModules.tsfido;

      homeManagerModules.default = withPackage ./nix/home-manager.nix (
        pkgs:
        if pkgs.stdenv.hostPlatform.isDarwin then (tsfidoFor pkgs).tsfido else (tsfidoFor pkgs).tsfidod
      );
    }
    // flake-utils.lib.eachSystem [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" ] (
      system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
        inherit (pkgs) lib;
        inherit (pkgs.stdenv.hostPlatform) isDarwin isLinux;
        inherit (tsfidoFor pkgs)
          common
          test-agent
          tsfido
          tsfidod
          ;
        treefmt = (inputs.treefmt-nix.lib.evalModule pkgs ./treefmt.nix).config.build;
      in
      {
        packages =
          lib.optionalAttrs isLinux {
            inherit test-agent tsfidod;
            default = tsfidod;
          }
          // lib.optionalAttrs isDarwin {
            inherit tsfido;
            default = tsfido;
          };

        formatter = treefmt.wrapper;

        devShells.default = rust.rustShell (
          common
          // {
            packages = [
              pkgs.prek
              treefmt.wrapper
            ];
          }
        );

        checks = {
          build = self.packages.${system}.default;
          clippy = rust.rustClippy common;
          test = rust.rustTest common;
          deny = rust.rustDeny common;
          audit = rust.rustAudit common;
          formatting = treefmt.check self;
        }
        // lib.optionalAttrs isLinux {
          inherit test-agent;
          tsfido-linux = tsfido;
        }
        // lib.optionalAttrs (system == "x86_64-linux") (
          import ./nix/tests {
            inherit pkgs inputs test-agent;
            nixosModule = self.nixosModules.default;
            homeManagerModule = self.homeManagerModules.default;
          }
        );
      }
    );
}
