# NixOS module: the daemon as a system service, and what any tsfidod needs from
# the system. The flake sets the default of `package`.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.tsfido;
  listenStream = lib.removePrefix ":" cfg.listenAddr;
  # A switch leaves a socket unit alone when it changes, so another address
  # makes another unit. The switch stops the old one and starts the new one.
  socketName = "tsfidod-${lib.replaceStrings [ "[" "]" ] [ "" "" ] listenStream}";
  socketUnit = "${socketName}.socket";
in
{
  options.services.tsfido = {
    enable = lib.mkEnableOption "tsfidod, a virtual FIDO2 security key backed by a key on another machine of the tailnet";

    package = lib.mkPackageOption pkgs "tsfidod" { };

    listenAddr = lib.mkOption {
      type = lib.types.strMatching "([0-9.]+|\\[[0-9a-fA-F:]+])?:[0-9]+";
      default = ":7717";
      example = "100.64.0.1:7717";
      description = ''
        Where agents connect, as `address:port`, with an IPv6 address in
        brackets. No address means all addresses; the daemon still refuses
        connections to an address that does not belong to Tailscale.

        By default systemd holds the port on all addresses from boot. If you
        name one address, another user can take the port on the others. A Mac
        connecting by name may reach that user and see false requests.

        The systemd socket is named after it, by default `tsfidod-7717.socket`.
        A switch to another address stops the old one and starts the new one,
        which ends the connection of the Mac. The new port is free for others
        until then: when somebody else has it, the switch reports that the
        socket failed.
      '';
    };

    environment = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = { };
      example.TSFIDO_TAILSCALED_SOCKET = "/run/other/tailscaled.sock";
      description = "Environment variables of the daemon, see `tsfidod --help`.";
    };

    udev.enable = lib.mkOption {
      type = lib.types.bool;
      default = cfg.enable;
      defaultText = lib.literalExpression "config.services.tsfido.enable";
      description = ''
        Whether to prepare the system for tsfidod: the groups, the `uhid`
        kernel module, the udev rules, and the port of
        {option}`services.tsfido.listenAddr` open on `tailscale0`.

        Set this alone to run tsfidod as a user, with the home-manager module.

        - Members of group `tsfido` share one virtual key. Each can read and
          disrupt the requests of the others.
        - Members of group `tsfido-uhid` can create HID devices, and so type
          into any session of this machine. Only a user that runs tsfidod needs
          it. The system service has it by itself.

        When `uhid` was loaded before this was enabled, the rules apply after a
        reboot or after `udevadm trigger /dev/uhid`.
      '';
    };
  };

  config = lib.mkMerge [
    (lib.mkIf cfg.udev.enable {
      users.groups.tsfido = { };
      users.groups.tsfido-uhid = { };
      boot.kernelModules = [ "uhid" ];
      services.udev.packages = [ cfg.package ];
      networking.firewall.interfaces.tailscale0.allowedTCPPorts = [
        (lib.toInt (lib.last (lib.splitString ":" cfg.listenAddr)))
      ];
    })

    (lib.mkIf cfg.enable {
      assertions = [
        {
          assertion = cfg.udev.enable;
          message = "services.tsfido.enable needs services.tsfido.udev.enable.";
        }
      ];

      systemd.sockets.${socketName} = {
        description = "Port of tsfidod";
        documentation = [ "https://github.com/kradalby/tsfido" ];
        wantedBy = [ "sockets.target" ];
        # Not BindToDevice=tailscale0: systemd then closes the socket whenever
        # tailscaled restarts, and the port is free for anyone.
        socketConfig = {
          ListenStream = listenStream;
          Service = "tsfidod.service";
          BindIPv6Only = "both";
          # An address of Tailscale is absent until Tailscale is up.
          FreeBind = true;
          # A limit would close the socket when it is reached.
          TriggerLimitIntervalSec = 0;
        };
      };

      # The first connection starts it.
      systemd.services.tsfidod = {
        description = "Virtual FIDO2 security key backed by a key on another machine";
        documentation = [ "https://github.com/kradalby/tsfido" ];
        # It has the port of this socket, and must end with it.
        requires = [ socketUnit ];
        after = [
          "network.target"
          "tailscaled.service"
          socketUnit
        ];
        inherit (cfg) environment;
        # A limit would close the socket as well when it is reached.
        startLimitIntervalSec = 0;
        # Otherwise a switch closes the socket while it replaces the service.
        stopIfChanged = false;

        serviceConfig = {
          ExecStart = lib.escapeShellArgs [
            (lib.getExe cfg.package)
            "--listen"
            "-"
          ];
          StandardInput = "socket";
          Sockets = socketUnit;
          StandardOutput = "journal";
          Restart = "on-failure";
          RestartSec = 5;

          # SIGTERM destroys the key and closes the connection.
          KillSignal = "SIGTERM";
          KillMode = "mixed";
          TimeoutStopSec = 10;

          DynamicUser = true;
          SupplementaryGroups = [ "tsfido-uhid" ];

          DevicePolicy = "closed";
          DeviceAllow = [ "/dev/uhid rw" ];
          # Each connection has a thread.
          TasksMax = 64;
          MemoryMax = "256M";

          CapabilityBoundingSet = [ "" ];
          LockPersonality = true;
          MemoryDenyWriteExecute = true;
          NoNewPrivileges = true;
          PrivateTmp = true;
          ProcSubset = "pid";
          ProtectClock = true;
          ProtectControlGroups = true;
          ProtectHome = true;
          ProtectHostname = true;
          ProtectKernelLogs = true;
          ProtectKernelModules = true;
          ProtectKernelTunables = true;
          ProtectProc = "invisible";
          ProtectSystem = "strict";
          RemoveIPC = true;
          # The socket of tailscaled. The port comes from systemd.
          RestrictAddressFamilies = [ "AF_UNIX" ];
          RestrictNamespaces = true;
          RestrictRealtime = true;
          RestrictSUIDSGID = true;
          SystemCallArchitectures = "native";
          SystemCallErrorNumber = "EPERM";
          SystemCallFilter = [
            "@system-service"
            "~@privileged @resources"
          ];
          UMask = "0077";
        };
      };
    })
  ];
}
