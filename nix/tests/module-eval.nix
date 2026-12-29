# Evaluates the modules in the ways they are meant to be used, and looks at
# what matters. Running them is up to the VM tests.
{
  pkgs,
  nixpkgs,
  homeManager,
  nixosModule,
  homeManagerModule,
}:
let
  inherit (pkgs) lib;
  nixos =
    settings:
    (nixpkgs.lib.nixosSystem {
      modules = [
        nixosModule
        {
          nixpkgs.hostPlatform = pkgs.stdenv.hostPlatform.system;
          system.stateVersion = "26.11";
          services.tsfido = settings;
        }
      ];
    }).config;
  home =
    pkgs: homeDirectory: settings:
    (homeManager.lib.homeManagerConfiguration {
      inherit pkgs;
      modules = [
        homeManagerModule
        {
          home = {
            username = "carol";
            inherit homeDirectory;
            stateVersion = "26.11";
          };
          services.tsfido = settings // {
            enable = true;
          };
        }
      ];
    }).config;

  ports = c: c.networking.firewall.interfaces.tailscale0.allowedTCPPorts or [ ];
  # Other modules have assertions too, which so small a system fails.
  failed = c: lib.filter (a: !a.assertion && lib.hasInfix "tsfido" a.message) c.assertions;

  off = nixos { };
  system = nixos {
    enable = true;
    listenAddr = "100.64.0.1:1234";
  };
  udevOnly = nixos { udev.enable = true; };
  broken = nixos {
    enable = true;
    udev.enable = false;
  };
  unit = system.systemd.services.tsfidod.serviceConfig;
  socket = system.systemd.sockets."tsfidod-100.64.0.1:1234";
  sockets = c: lib.filter (lib.hasPrefix "tsfidod") (lib.attrNames c.systemd.sockets);
  linuxHome = home pkgs "/home/carol" {
    listenAddr = "[::1]:1234";
    environment.TSFIDO_UHID = "/dev/other";
  };
  userUnit = linuxHome.systemd.user.services.tsfidod.Service;
  userSocket = linuxHome.systemd.user.sockets.tsfidod;

  # Only evaluated: nothing here may need a build for macOS.
  macPkgs = nixpkgs.legacyPackages.aarch64-darwin;
  mac = home macPkgs "/Users/carol" { hosts = [ "dev" ]; };
  macAgent = mac.launchd.agents.tsfido;
  macConfig = mac.home.file.".config/tsfido/config.toml".source;

  checks = {
    "off changes nothing" =
      !(off.systemd.services ? tsfidod)
      && sockets off == [ ]
      && ports off == [ ]
      && !(off.users.groups ? tsfido);
    "systemd holds the port of the service" =
      socket.socketConfig.ListenStream == "100.64.0.1:1234"
      && socket.wantedBy == [ "sockets.target" ]
      && unit.StandardInput == "socket"
      && lib.hasSuffix "--listen -" unit.ExecStart
      && unit.Sockets == "tsfidod-100.64.0.1:1234.socket"
      && socket.socketConfig.Service == "tsfidod.service";
    "without an address the port is held on all of them" =
      (nixos { enable = true; }).systemd.sockets."tsfidod-7717".socketConfig.ListenStream == "7717";
    "an IPv6 address gives a valid unit name" =
      sockets (nixos {
        enable = true;
        listenAddr = "[fd7a:115c:a1e0::1]:7717";
      }) == [ "tsfidod-fd7a:115c:a1e0::1:7717" ];
    "the port of listenAddr is open" = ports system == [ 1234 ];
    "a correct configuration has no complaints" = failed system == [ ];
    "udev.enable alone has no service" =
      !(udevOnly.systemd.services ? tsfidod) && sockets udevOnly == [ ];
    "udev.enable alone prepares the system" =
      ports udevOnly == [ 7717 ]
      && udevOnly.users.groups ? tsfido
      && udevOnly.users.groups ? tsfido-uhid
      && lib.elem "uhid" udevOnly.boot.kernelModules;
    "a service without udev is refused" = failed broken != [ ];
    "the user service has the options" =
      userSocket.Socket.ListenStream == "[::1]:1234"
      && userSocket.Socket.FreeBind
      && userSocket.Install.WantedBy == [ "sockets.target" ]
      && userUnit.StandardInput == "socket"
      && lib.hasSuffix "--listen -" (toString userUnit.ExecStart)
      && userUnit.Environment == [ "TSFIDO_UHID=/dev/other" ];
    "Linux has no launchd agent" = !(linuxHome.launchd.agents ? tsfido);
    "macOS has no systemd service" = !(mac.systemd.user.services ? tsfidod);
    "the launchd agent runs the app with the generated configuration" =
      macAgent.enable
      &&
        macAgent.config.ProgramArguments == [
          "${mac.services.tsfido.package}/Applications/tsfido.app/Contents/MacOS/tsfido"
          "--config"
          "${macConfig}"
        ];
    "the checks cover all crates, on macOS all but the daemon" =
      cargoArgs pkgs == "--locked --workspace --all-features"
      && cargoArgs macPkgs == "--locked --workspace --exclude tsfidod --all-features";
    "the generated configuration has the hosts" = macConfig.value == { hosts = [ "dev" ]; };
  };
  cargoArgs =
    pkgs:
    (import ../package.nix {
      inherit pkgs;
      # Only the arguments for it are looked at.
      rust = null;
    }).common.cargoExtraArgs;

  problems = lib.attrNames (lib.filterAttrs (_: ok: !ok) checks);
in
pkgs.runCommand "tsfido-module-eval" { } (
  if problems == [ ] then
    "touch $out"
  else
    ''
      printf '%s\n' ${lib.escapeShellArgs problems} >&2
      exit 1
    ''
)
