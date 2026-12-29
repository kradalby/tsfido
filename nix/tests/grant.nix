# Who may attach a key, and who may use it.
{ pkgs, vmTest }:
vmTest {
  name = "grant";

  remote = {
    services.tsfido.enable = true;
    # A link that a test can remove, to take the LocalAPI away and nothing else.
    services.tsfido.environment.TSFIDO_TAILSCALED_SOCKET = "/run/tailscaled.link";
    systemd.tmpfiles.rules = [ "L /run/tailscaled.link - - - - /run/tailscale/tailscaled.sock" ];
    # Has a seat, but none of the groups.
    users.users.bob.isNormalUser = true;
    services.getty.autologinUser = "bob";
    environment.systemPackages = [ pkgs.acl ];
  };

  testScript = ''
    def as_user(user, command):
        return f"runuser -u {user} -- {command}"


    def can_open(user, path):
        return as_user(user, f"sh -c {shlex.quote(f': <>{path}')}")


    def use_fails(key):
        """fido2-token reports success even when the key does not answer."""
        assert "FIDO_2" not in remote.execute(as_user("alice", f"fido2-token -I {key}"))[1]


    remote.wait_for_unit("tsfidod-7717.socket")
    join()

    with subtest("no other user can take the port"):
        remote.fail("systemctl is-active tsfidod.service")
        port_is_held("bob")

    with subtest("a peer with the grant attaches its key"):
        key = attach()
        info = remote.succeed(as_user("alice", f"fido2-token -I {key}"))
        print(info)
        assert "FIDO_2_1" in info
        assert "U2F_V2" not in info, "the reply is not filtered"
        assert "credMgmt" not in info, "the reply is not filtered"
        daemon_says(": success")

    with subtest("only the groups give access"):
        remote.wait_until_succeeds("loginctl list-sessions | grep bob | grep -q seat0")
        remote.succeed(can_open("alice", key))
        remote.fail(can_open("bob", key))
        assert "user:bob" not in remote.succeed(f"getfacl -p {key}")
        assert remote.succeed(f"stat -c '%U:%G %a' {key}").strip() == "root:tsfido 660"
        for user in ("alice", "bob"):
            remote.fail(can_open(user, "/dev/uhid"))
        assert remote.succeed("stat -c '%U:%G %a' /dev/uhid").strip() == "root:tsfido-uhid 660"

    with subtest("the port is open on Tailscale only"):
        lan_ip = remote.succeed("ip -4 -o addr show eth1 | awk '{print $4}' | cut -d/ -f1").split()[0]
        reach = "timeout 5 bash -c 'echo >/dev/tcp/{}/7717'"
        desk.succeed(reach.format(remote_ip))
        desk.fail(reach.format(lan_ip))

    with subtest("a grant that is removed ends the use of the key"):
        set_policy(None)
        wait_for_grant(False)
        forget_daemon_log()
        desk.succeed(reach.format(remote_ip))
        remote.succeed("virtual-key")
        use_fails(key)
        wait_for_no_key()
        daemon_says("grant removed")
        agent_says("state refused: grant removed")

    with subtest("a peer without the capability is refused"):
        agent_says("state refused: not authorised")
        daemon_says("has no grant")
        remote.fail("virtual-key")

    with subtest("a peer with another capability is refused"):
        set_policy({CAPABILITY + "2": [{}]})
        remote.wait_until_succeeds(f"tailscale whois --json {desk_ip} | grep -qF '\"{CAPABILITY}2\"'", timeout=60)
        start_agent()
        agent_says("state refused: not authorised")
        remote.fail("virtual-key")

    with subtest("the grant takes effect without a restart"):
        set_policy({CAPABILITY: [{}]})
        wait_for_grant(True)
        key = attach()

    with subtest("connections past Tailscale are refused"):
        start_agent("--any-interface", node=remote, host="127.0.0.1")
        agent_says("state refused: not authorised", node=remote)
        daemon_says("127.0.0.1 is not a Tailscale address of this node")

    with subtest("the machine cannot attach a key to itself"):
        set_policy({CAPABILITY: [{}]}, src=("desk@", "remote@"))
        # tailscaled reports the grant, so the daemon alone can refuse.
        wait_for_grant(True, remote_ip)
        desk.succeed("systemctl stop agent")
        wait_for_no_key()
        start_agent("--any-interface", node=remote, host=remote_ip)
        agent_says("state refused: not authorised", node=remote)
        daemon_says("the peer is this node")
        remote.fail("virtual-key")
        remote.succeed("systemctl stop agent")
        key = attach()

    with subtest("a check that fails ends the use of the key"):
        remote.succeed("rm /run/tailscaled.link")
        forget_daemon_log()
        # The connection of the agent is fine.
        desk.succeed(reach.format(remote_ip))
        use_fails(key)
        wait_for_no_key()
        daemon_says("whois")
        daemon_says(": not authorised")
        agent_says("state refused: not authorised")
        remote.succeed("ln -s /run/tailscale/tailscaled.sock /run/tailscaled.link")
        key = attach()

    with subtest("without tailscaled nobody gets in"):
        remote.succeed("systemctl stop tailscaled")
        forget_daemon_log()
        use_fails(key)
        wait_for_no_key()
        daemon_says(": not authorised")
        start_agent("--any-interface", node=remote, host="127.0.0.1")
        agent_says("state refused: not authorised", node=remote)
        remote.fail("virtual-key")
  '';
}
