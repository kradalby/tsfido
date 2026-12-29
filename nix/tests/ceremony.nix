# What a program that uses the virtual key sees when the person approves,
# denies, waits or leaves.
{ pkgs, vmTest }:
let
  cancel = pkgs.writers.writePython3Bin "cancel-request" {
    libraries = [ pkgs.python3Packages.fido2 ];
  } ./cancel.py;
  keep-channel = pkgs.writers.writePython3Bin "keep-channel" { } ./channel.py;
in
vmTest {
  name = "ceremony";

  remote = {
    services.tsfido.enable = true;
    environment.systemPackages = [
      cancel
      keep-channel
    ];
  };

  testScript = ''
    # Client data hash, site, user name and user ID.
    remote.succeed(
        "head -c 32 /dev/urandom | base64 >/tmp/register",
        "echo example.com >>/tmp/register",
        "echo alice >>/tmp/register",
        "echo YWxpY2U= >>/tmp/register",
        "chmod 644 /tmp/register",
    )


    def register(key):
        return f"runuser -u alice -- fido2-cred -M -i /tmp/register {key}"


    def start_request(key):
        """Runs a registration in the background, in the unit `request`."""
        forget_daemon_log()
        remote.execute("systemctl reset-failed request")
        remote.succeed(f"systemd-run --unit=request -E PATH=$PATH {register(key)}")


    def request_fails():
        remote.wait_until_succeeds("systemctl is-failed request", timeout=60)


    remote.wait_for_unit("tsfidod-7717.socket")
    join()

    with subtest("approve"):
        key = attach()
        remote.succeed(f"{register(key)} >/tmp/credential")
        agent_says("decision approve register")
        agent_says("touch register")
        agent_says("rp=example.com")
        # The assertion needs the credential ID, which is on line 5.
        remote.succeed(
            "(head -c 32 /dev/urandom | base64; echo example.com; sed -n 5p /tmp/credential) >/tmp/sign-in",
            "chmod 644 /tmp/sign-in",
            f"runuser -u alice -- fido2-assert -G -i /tmp/sign-in {key}",
        )
        agent_says("touch sign-in")

    with subtest("a program keeps the key across a network change"):
        key = attach()
        in_unit = "systemd-run --unit=channel --uid=alice -E PATH=$PATH -p RemainAfterExit=yes"
        remote.succeed(f"{in_unit} keep-channel {key} /tmp/held /tmp/go")
        remote.wait_for_file("/tmp/held")
        tell_agent("network-changed")
        daemon_says("replaced the connection")
        remote.succeed("touch /tmp/go")
        remote.wait_until_succeeds("systemctl show -p SubState channel | grep -q exited", timeout=30)
        assert wait_for_key() == key

    with subtest("a network change does not cut a request"):
        key = attach("--approver-delay", "6000")
        desk.succeed("(sleep 2; echo network-changed >/run/agent.in) >/dev/null 2>&1 &")
        remote.succeed(register(key))
        daemon_says(": success")
        daemon_says("replaced the connection")

    with subtest("deny"):
        key = attach("--approver", "deny")
        error = remote.fail(f"{register(key)} 2>&1")
        assert "OPERATION_DENIED" in error, error
        agent_says("decision deny register")
        daemon_says("status 0x27")
        assert wait_for_key() == key, "a denial must not remove the key"

    with subtest("nobody answers"):
        key = attach("--approver", "never")
        # Longer than the timeout of the popup, which must be what ends this.
        error = remote.fail(f"timeout 120 {register(key)} 2>&1")
        assert "USER_ACTION_TIMEOUT" in error, error
        agent_says("dismiss")
        daemon_says("status 0x2f")
        assert wait_for_key() == key, "a timeout must not remove the key"

    with subtest("cancel before the approval"):
        forget_daemon_log()
        remote.succeed(f"runuser -u alice -- cancel-request {key}")
        agent_says("dismiss", count=2)
        daemon_says("status 0x2d")

    with subtest("the program leaves before the approval"):
        start_request(key)
        agent_says("prompt register", count=3)
        remote.succeed("systemctl kill --signal=KILL request")
        agent_says("dismiss", count=3)
        daemon_says("abandoned by the browser")

    with subtest("cancel during the touch"):
        key = attach("--touch", "never")
        remote.succeed(f"runuser -u alice -- cancel-request {key}")
        agent_says("touch register")
        agent_says("dismiss")

    with subtest("unplug during the touch"):
        start_request(key)
        agent_says("touch register", count=2)
        tell_agent("unplug")
        request_fails()
        wait_for_no_key()
        tell_agent("plug")
        wait_for_key()

    with subtest("the agent dies during a request"):
        start_request(key := wait_for_key())
        agent_says("touch register", count=3)
        desk.succeed("systemctl kill --signal=KILL agent")
        wait_for_no_key()
        request_fails()

    with subtest("the agent goes silent during a request"):
        key = attach("--touch", "never")
        start_request(key)
        agent_says("touch register")
        desk.succeed("systemctl kill --signal=STOP agent")
        wait_for_no_key()
        request_fails()
        daemon_says("the agent is silent")
        desk.succeed("systemctl kill --signal=KILL agent")

    with subtest("the daemon stops cleanly during a request"):
        key = attach("--touch", "never")
        start_request(key)
        agent_says("touch register")
        forget_daemon_log()
        # The agent dials again at once, and the socket would start the daemon.
        remote.succeed("systemctl stop tsfidod-7717.socket tsfidod.service")
        remote.fail("virtual-key")
        daemon_says("the daemon stops")
        assert "Result=success" in remote.succeed("systemctl show -p Result tsfidod.service")
        agent_says("state offline")
  '';
}
