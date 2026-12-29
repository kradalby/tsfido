# Home-manager module. The flake sets the default of `package`.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.tsfido;
  inherit (pkgs.stdenv.hostPlatform) isDarwin isLinux;
  configFile = (pkgs.formats.toml { }).generate "tsfido.toml" { inherit (cfg) hosts; };
in
{
  options.services.tsfido = {
    enable = lib.mkEnableOption ''
      tsfido.

      On Linux this runs tsfidod as a user, which gives this machine a virtual
      FIDO2 security key. NixOS has to prepare the system for it:

      ```nix
      services.tailscale.enable = true;
      services.tsfido.udev.enable = true;
      # The port of listenAddr, when it is not the default.
      services.tsfido.listenAddr = ":7717";
      users.users.<name> = {
        extraGroups = [ "tsfido" "tsfido-uhid" ];
        # Without this, the daemon runs only while the user is logged in.
        linger = true;
      };
      ```

      Group membership starts with the next login; a lingering user needs a
      reboot. Do not set `services.tsfido.enable` in NixOS as well: both daemons
      would want the same port.

      On macOS this starts the menu bar app at login. It lends the security key
      of the Mac to `hosts`'';

    package = lib.mkPackageOption pkgs (if isDarwin then "tsfido" else "tsfidod") { };

    listenAddr = lib.mkOption {
      type = lib.types.strMatching "([0-9.]+|\\[[0-9a-fA-F:]+])?:[0-9]+";
      default = ":7717";
      example = "100.64.0.1:7717";
      description = ''
        Linux only. Where agents connect, as `address:port`, with an IPv6
        address in brackets. No address means all addresses; the daemon still
        refuses connections to an address that does not belong to Tailscale.

        The systemd instance of the user holds the port, also while the daemon
        is stopped. Before that instance starts, any other user of this machine
        can take the port and show false requests on the Mac. Use the NixOS
        module `services.tsfido.enable` with the default wildcard address on a
        machine with users that you do not trust.
      '';
    };

    # Declared on Linux as well: options that depend on `pkgs` recurse without end.
    hosts = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [
        "dev"
        "other:7717"
      ];
      description = ''
        macOS only. The machines that may use the security key, as `host` or
        `host:port`. Written to `~/.config/tsfido/config.toml`.
      '';
    };

    environment = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = { };
      example.TSFIDO_TAILSCALED_SOCKET = "/run/other/tailscaled.sock";
      description = "Linux only. Environment variables of the daemon, see `tsfidod --help`.";
    };
  };

  config = lib.mkIf cfg.enable (
    lib.mkMerge [
      (lib.mkIf isLinux {
        systemd.user.sockets.tsfidod = {
          Unit = {
            Description = "Port of tsfidod";
            Documentation = "https://github.com/kradalby/tsfido";
          };
          Socket = {
            ListenStream = lib.removePrefix ":" cfg.listenAddr;
            BindIPv6Only = "both";
            # An address of Tailscale is absent until Tailscale is up, and a
            # lingering user manager can start before that.
            FreeBind = true;
            # A limit would close the socket when it is reached.
            TriggerLimitIntervalSec = 0;
          };
          Install.WantedBy = [ "sockets.target" ];
        };

        # The first connection starts it.
        systemd.user.services.tsfidod = {
          Unit = {
            Description = "Virtual FIDO2 security key backed by a key on another machine";
            Documentation = "https://github.com/kradalby/tsfido";
            # It has the port of the socket. systemd refuses to restart the
            # socket for a new address while the daemon still runs.
            Requires = [ "tsfidod.socket" ];
            After = [ "tsfidod.socket" ];
            # A limit would close the socket as well when it is reached.
            StartLimitIntervalSec = 0;
          };
          Service = {
            Environment = lib.mapAttrsToList (name: value: "${name}=${value}") cfg.environment;
            ExecStart = lib.escapeShellArgs [
              (lib.getExe cfg.package)
              "--listen"
              "-"
            ];
            StandardInput = "socket";
            StandardOutput = "journal";
            Restart = "on-failure";
            RestartSec = 5;

            # SIGTERM destroys the key and closes the connection.
            KillSignal = "SIGTERM";
            KillMode = "mixed";
            TimeoutStopSec = 10;

            # What a user manager can enforce without a namespace.
            LockPersonality = true;
            MemoryDenyWriteExecute = true;
            NoNewPrivileges = true;
            # The socket of tailscaled. The port comes from systemd.
            RestrictAddressFamilies = [ "AF_UNIX" ];
            RestrictNamespaces = true;
            RestrictRealtime = true;
            SystemCallArchitectures = "native";
            SystemCallFilter = [ "@system-service" ];
            TasksMax = 64;
          };
        };
      })

      (lib.mkIf isDarwin {
        # Where the app looks when it is started by hand.
        home.file.".config/tsfido/config.toml".source = configFile;

        launchd.agents.tsfido = {
          enable = true;
          config = {
            ProgramArguments = [
              "${cfg.package}/Applications/tsfido.app/Contents/MacOS/tsfido"
              # The path in the store, so that new hosts restart the app.
              "--config"
              "${configFile}"
            ];
            RunAtLoad = true;
            # Quit in the menu means quit, until the next login.
            KeepAlive.SuccessfulExit = false;
            ProcessType = "Interactive";
            StandardErrorPath = "${config.home.homeDirectory}/Library/Logs/tsfido.log";
          };
        };
      })
    ]
  );
}
