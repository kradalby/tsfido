# The packages, built with the given pkgs. `common` is the attribute set that
# the checks share, see rust.nix.
{ pkgs, rust }:
let
  inherit (pkgs) lib;
  inherit (pkgs.stdenv.hostPlatform) isDarwin isLinux;
  inherit ((lib.importTOML ../Cargo.toml).workspace.package) version;

  common = {
    inherit pkgs;
    root = ../.;
    pname = "tsfido-workspace";
    extraSources = [
      ../crates/tsfido-proto/tests/traces
      ../crates/tsfido/assets
    ];
    # The checks cover test-agent, which is behind a feature. tsfidod needs the
    # kernel interfaces of Linux.
    cargoExtraArgs =
      "--locked --workspace" + lib.optionalString isDarwin " --exclude tsfidod" + " --all-features";

    nativeBuildInputs = lib.optionals isLinux [ pkgs.pkg-config ];
    # GPUI; only the tsfido crate needs them.
    buildInputs =
      lib.optionals isLinux [
        pkgs.fontconfig
        pkgs.libxcb
        pkgs.libxkbcommon
      ]
      ++ lib.optionals isDarwin [ pkgs.apple-sdk_15 ];

    # The build script looks for gpui's sources in `../gpui`, but vendored
    # directories carry a version. They are also symlinks, so `..` would
    # resolve inside the store; with_file_name does not touch the filesystem.
    overrideVendorCargoPackage =
      package: drv:
      if package.name == "gpui_platform_apple" then
        drv.overrideAttrs {
          postPatch = ''
            substituteInPlace build.rs \
              --replace-fail 'manifest_dir.join("../gpui")' \
                             'manifest_dir.with_file_name("gpui-${package.version}")'
          '';
        }
      else
        drv;
  };

  meta = {
    homepage = "https://github.com/kradalby/tsfido";
    license = lib.licenses.eupl12;
  };

  infoPlist = pkgs.writeText "Info.plist" (
    lib.generators.toPlist { escape = true; } {
      CFBundleExecutable = "tsfido";
      CFBundleIdentifier = "no.kradalby.tsfido";
      CFBundleInfoDictionaryVersion = "6.0";
      CFBundleName = "tsfido";
      CFBundlePackageType = "APPL";
      CFBundleShortVersionString = version;
      CFBundleVersion = version;
      LSMinimumSystemVersion = pkgs.stdenv.hostPlatform.darwinMinVersion;
      # No Dock icon.
      LSUIElement = true;
      NSHighResolutionCapable = true;
    }
  );
in
{
  inherit common;

  tsfidod = rust.rustBuild (
    common
    // {
      pname = "tsfidod";
      cargoExtraArgs = "--locked --package tsfidod";
      postInstall = ''
        install -Dm444 ${./udev/71-tsfido.rules} $out/lib/udev/rules.d/71-tsfido.rules
      '';
      meta = meta // {
        description = "Virtual FIDO2 security key backed by a key on another machine";
        mainProgram = "tsfidod";
        platforms = lib.platforms.linux;
      };
    }
  );

  test-agent = rust.rustBuild (
    common
    // {
      pname = "test-agent";
      cargoExtraArgs = "--locked --package tsfido-agent --features test-agent";
      meta = meta // {
        description = "tsfido agent with a software key and a scripted approver, for tests";
        mainProgram = "test-agent";
      };
    }
  );

  # On Linux this is a check, not a product: only `tsfido --demo` works there.
  tsfido = rust.rustBuild (
    common
    // {
      pname = "tsfido";
      cargoExtraArgs = "--locked --package tsfido";
      postInstall = lib.optionalString isDarwin ''
        app=$out/Applications/tsfido.app/Contents
        install -Dm444 ${infoPlist} "$app/Info.plist"
        install -Dm755 "$out/bin/tsfido" "$app/MacOS/tsfido"
        ln -sf "$app/MacOS/tsfido" "$out/bin/tsfido"
      '';
      meta = meta // {
        description = "Menu bar agent that lends a FIDO2 security key to remote machines";
        mainProgram = "tsfido";
      };
    }
  );
}
