# What the VM tests share: a headscale control server, `remote` that runs
# tsfidod, and `desk` where test-agent plays the Mac.
{
  pkgs,
  headscale,
  test-agent,
  nixosModule,
}:
let
  # Prints the device node of the virtual key, or fails. Other devices of the
  # VM have hidraw nodes too.
  virtual-key = pkgs.writeShellApplication {
    name = "virtual-key";
    text = ''
      for device in /sys/class/hidraw/*; do
        if grep -qs '^HID_ID=0003:00001209:00000001$' "$device/device/uevent"; then
          echo "/dev/''${device##*/}"
          exit 0
        fi
      done
      exit 1
    '';
  };

  # Listens once, with every option that shares a port.
  take-port = pkgs.writers.writePython3Bin "take-port" { } ''
    import socket
    import sys

    ip, port = sys.argv[1:]
    with socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        s.bind((ip, int(port)))
        s.listen()
  '';

  prelude = ''
    import json
    import shlex

    CAPABILITY = "kradalby.no/cap/tsfido"
    start_all()
    # What the daemon said before this place in the journal is old news.
    daemon_cursor = ""


    def set_policy(app, src=("desk@",)):
        """Lets `src` reach the port, with these capabilities on top."""
        grant = {"src": src, "dst": ["remote@"], "ip": ["tcp:7717"]}
        policy = {"grants": [grant | ({"app": app} if app else {})]}
        text = shlex.quote(json.dumps(policy))
        headscale.succeed(f"echo {text} >/tmp/policy.json; headscale policy set /tmp/policy.json")


    def wait_for_grant(present, ip=None):
        """Waits until tailscaled on the remote machine has the policy."""
        has = f"tailscale whois --json {ip or desk_ip} | grep -qF '\"{CAPABILITY}\"'"
        remote.wait_until_succeeds(has if present else f"! {has}", timeout=60)


    def join():
        global desk_ip, remote_ip
        # hs-authkey also creates the users that the policy names.
        keys = {node: headscale.succeed(f"hs-authkey {node.name}").strip() for node in (desk, remote)}
        set_policy({CAPABILITY: [{}]})
        for node, key in keys.items():
            node.succeed(f"hs-join {key}")
        desk_ip = desk.succeed("tailscale ip -4").strip()
        remote_ip = remote.succeed("tailscale ip -4").strip()
        desk.wait_until_succeeds("tailscale status --json | grep -qF '\"HostName\": \"remote\"'", timeout=60)
        wait_for_grant(True)
        forget_daemon_log()


    def forget_daemon_log():
        """Call this before something that the daemon has to talk about."""
        global daemon_cursor
        last = "journalctl --sync; journalctl -n 1 --show-cursor | sed -n 's/^-- cursor: //p'"
        daemon_cursor = remote.succeed(last).strip()


    def start_agent(*arguments, node=None, host=None):
        """Starts test-agent. Its log starts empty."""
        node = node or desk
        node.execute("systemctl stop agent")
        if node == desk:
            # The key of the old agent must not pass for that of the new one.
            wait_for_no_key()
        forget_daemon_log()
        node.succeed("rm -f /run/agent.*; mkfifo /run/agent.in")
        command = shlex.join(["test-agent", "--host", host or remote_ip, *arguments])
        # Opened for both, so that commands come one by one without an end.
        shell = shlex.quote(f"exec {command} <>/run/agent.in >/run/agent.out")
        node.succeed(f"systemd-run --collect --unit=agent -E PATH=$PATH bash -c {shell}")


    def tell_agent(command):
        desk.succeed(f"echo {command} >/run/agent.in")


    def agent_says(line, count=1, node=None):
        found = f'[ "$(grep -cF -- {shlex.quote(line)} /run/agent.out)" -ge {count} ]'
        (node or desk).wait_until_succeeds(found, timeout=60)


    def daemon_says(line):
        """Waits until the daemon says this, after what it said before."""

        def said(_):
            global daemon_cursor
            entries = remote.succeed(f"journalctl -q -t tsfidod -o json --after-cursor={shlex.quote(daemon_cursor)}")
            for entry in map(json.loads, entries.splitlines()):
                if line in entry["MESSAGE"]:
                    daemon_cursor = entry["__CURSOR"]
                    return True
            return False

        retry(said, timeout_seconds=30)


    def port_is_held(user):
        """Fails when the user can listen on the port of tsfidod."""
        for ip in ("0.0.0.0", remote_ip, "::", remote.succeed("tailscale ip -6").strip()):
            take = f"runuser -u {user} -- take-port {ip}"
            # Shows that the port is what makes the difference.
            remote.succeed(f"{take} 7718")
            error = remote.fail(f"{take} 7717 2>&1")
            assert "Address already in use" in error, error


    def wait_for_key():
        remote.wait_until_succeeds("virtual-key", timeout=60)
        remote.succeed("udevadm settle")
        return remote.succeed("virtual-key").strip()


    def wait_for_no_key(timeout=10):
        remote.wait_until_fails("virtual-key", timeout=timeout)


    def attach(*arguments):
        start_agent(*arguments)
        agent_says("state attached")
        return wait_for_key()

  '';
in
{
  name,
  # Module of the machine that has the virtual key.
  remote,
  testScript,
}:
pkgs.testers.runNixOSTest {
  name = "tsfido-${name}";

  nodes = {
    headscale.imports = [ headscale.nixosModules.testkit ];

    remote = {
      imports = [
        headscale.nixosModules.testkit-peer
        nixosModule
        remote
      ];
      users.users.alice = {
        isNormalUser = true;
        extraGroups = [ "tsfido" ];
      };
      environment.systemPackages = [
        pkgs.libfido2
        take-port
        test-agent
        virtual-key
      ];
    };

    desk = {
      imports = [ headscale.nixosModules.testkit-peer ];
      environment.systemPackages = [ test-agent ];
    };
  };

  # The prelude gets its names from the driver.
  skipTypeCheck = true;
  testScript = prelude + testScript;
}
