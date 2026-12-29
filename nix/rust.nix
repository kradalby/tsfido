# Cache-friendly Rust flake checks, one function per check. Same call shape as
# kranix' lib/go.nix, so that it can move there.
#
#   rustBuild  common   → packages / checks.build
#   rustClippy common   → checks.clippy
#   rustTest   common   → checks.test     (nextest)
#   rustDeny   common   → checks.deny     (licences, bans, sources)
#   rustAudit  common   → checks.audit    (advisories)
#   rustShell  common   → devShells
#
# `common` is one attrset shared across the calls; each function takes `...`
# and ignores keys it does not use:
#
#   common = { inherit pkgs; root = ./.; pname = "app"; };
#
# `extraSources` lists files that the build or the tests read besides Cargo's.
#
# `cargoExtraArgs` picks the packages and features. The dependency build gets
# the same flags as its consumer, or cargo would rebuild the dependencies.
{ crane, advisory-db }:
let
  mkCtx =
    {
      pkgs,
      root,
      pname,
      extraSources ? [ ],
      cargoExtraArgs ? "--locked --workspace",
      nativeBuildInputs ? [ ],
      buildInputs ? [ ],
      # crane's hook to patch a vendored crate: package: drv: drv
      overrideVendorCargoPackage ? _: drv: drv,
      ...
    }:
    let
      inherit (pkgs) lib;
      craneLib = crane.mkLib pkgs;
      src = lib.fileset.toSource {
        inherit root;
        fileset = lib.fileset.unions ([ (craneLib.fileset.commonCargoSources root) ] ++ extraSources);
      };
      args = {
        inherit
          src
          pname
          cargoExtraArgs
          nativeBuildInputs
          buildInputs
          ;
        inherit (craneLib.crateNameFromCargoToml { inherit src; }) version;
        strictDeps = true;
        cargoVendorDir = craneLib.vendorCargoDeps { inherit src overrideVendorCargoPackage; };
      };
    in
    {
      inherit craneLib src args;
      withDeps = args // {
        cargoArtifacts = craneLib.buildDepsOnly args;
      };
    };
in
{
  # postInstall and meta go to the package only, not to the dependency build.
  rustBuild =
    {
      postInstall ? "",
      meta ? { },
      ...
    }@common:
    let
      c = mkCtx common;
    in
    c.craneLib.buildPackage (
      c.withDeps
      // {
        inherit postInstall meta;
        # rustTest runs them.
        doCheck = false;
      }
    );

  rustClippy =
    common:
    let
      c = mkCtx common;
    in
    c.craneLib.cargoClippy (
      c.withDeps // { cargoClippyExtraArgs = "--all-targets -- --deny warnings"; }
    );

  rustTest =
    { pkgs, ... }@common:
    let
      c = mkCtx common;
    in
    c.craneLib.cargoNextest (
      c.withDeps
      // pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isDarwin {
        # The agent tests listen on loopback.
        __darwinAllowLocalNetworking = true;
      }
    );

  rustDeny =
    { root, ... }@common:
    let
      c = mkCtx common;
      inherit (common.pkgs) lib;
    in
    c.craneLib.cargoDeny {
      inherit (c.args) pname version cargoVendorDir;
      src = lib.fileset.toSource {
        inherit root;
        fileset = lib.fileset.unions [
          (c.craneLib.fileset.commonCargoSources root)
          (root + "/deny.toml")
        ];
      };
    };

  rustAudit =
    common:
    let
      c = mkCtx common;
    in
    c.craneLib.cargoAudit {
      inherit advisory-db;
      inherit (c.args) src pname version;
    };

  # packages: extra tools on PATH.
  rustShell =
    {
      pkgs,
      packages ? [ ],
      ...
    }@common:
    let
      c = mkCtx common;
    in
    c.craneLib.devShell {
      inputsFrom = [ c.withDeps.cargoArtifacts ];
      packages = [
        pkgs.cargo-audit
        pkgs.cargo-deny
        pkgs.cargo-nextest
        pkgs.rust-analyzer
      ]
      ++ packages;
    };
}
