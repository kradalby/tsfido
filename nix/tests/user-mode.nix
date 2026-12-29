# The daemon as a user service of home-manager. The system only has
# `udev.enable`.
{
  vmTest,
  homeManager,
  homeManagerModule,
}:
vmTest {
  name = "user-mode";

  remote = {
    imports = [ homeManager.nixosModules.home-manager ];
    services.tsfido.udev.enable = true;
    users.users.carol = {
      isNormalUser = true;
      linger = true;
      extraGroups = [
        "tsfido"
        "tsfido-uhid"
      ];
    };
    home-manager.useGlobalPkgs = true;
    # Else the activation after the reboot runs nix-env, which wants
    # derivations that the store of a test machine lacks, and fails.
    home-manager.useUserPackages = true;
    home-manager.users.carol = {
      imports = [ homeManagerModule ];
      services.tsfido.enable = true;
      home.stateVersion = "26.11";
    };
  };

  testScript = ''
    remote.wait_for_unit("home-manager-carol.service")
    join()
    remote.shutdown()
    remote.start()
    # Lingering starts the user manager, but some time after the boot.
    remote.wait_for_unit(f"user@{remote.succeed('id -u carol').strip()}.service")
    remote.wait_for_unit("tsfidod.socket", user="carol")
    remote.fail("systemctl cat tsfidod.service")
    wait_for_grant(True)

    # The port is held although the daemon does not run yet.
    remote.fail("systemctl --user --machine=carol@ is-active tsfidod.service")
    port_is_held("alice")

    key = attach()
    info = remote.succeed(f"runuser -u alice -- fido2-token -I {key}")
    assert "FIDO_2_1" in info and "U2F_V2" not in info, info

    # As a switch to another port does it.
    remote.succeed("systemctl --user --machine=carol@ restart tsfidod.socket")
    remote.succeed("systemctl --user --machine=carol@ is-active tsfidod.socket")
    agent_says("state attached", count=2)
    wait_for_key()

    remote.succeed("systemctl --user --machine=carol@ stop tsfidod.socket tsfidod.service")
    wait_for_no_key()
    agent_says("state offline")
  '';
}
