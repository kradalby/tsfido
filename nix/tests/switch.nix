# What a switch does to the port, while the daemon runs and while it does not.
{ pkgs, nixosModule }:
pkgs.testers.runNixOSTest {
  name = "tsfido-switch";

  nodes.machine =
    { lib, ... }:
    {
      imports = [ nixosModule ];
      services.tsfido.enable = true;
      specialisation = {
        moved.configuration.services.tsfido.listenAddr = lib.mkForce "127.0.0.1:7719";
        updated.configuration.services.tsfido.environment.UPDATED = "1";
      };
    };

  testScript = ''
    BASE = machine.succeed("readlink -f /run/current-system").strip()


    def switch(name=None):
        system = f"{BASE}/specialisation/{name}" if name else BASE
        machine.succeed(f"{system}/bin/switch-to-configuration test >&2")


    def listener(port):
        """The socket that listens on a port, with its inode. Empty without one."""
        return machine.succeed(f"ss -Hltne 'sport = :{port}'").strip()


    def is_active():
        return machine.execute("systemctl is-active tsfidod.service")[0] == 0


    def hello(port):
        """The first message of the daemon, which the connection starts."""
        read = "exec 3<>/dev/tcp/127.0.0.1/{}; head -c 3 <&3 | od -An -tx1"
        reply = machine.succeed(f"timeout 20 bash -c '{read.format(port)}'")
        assert reply.split() == ["00", "03", "01"], reply
        assert is_active()


    machine.wait_for_unit("sockets.target")
    machine.wait_for_unit("multi-user.target")

    with subtest("an idle daemon moves to another port"):
        assert not is_active()
        assert listener(7717) and not listener(7719)
        switch("moved")
        assert listener(7719) and not listener(7717)
        hello(7719)

    with subtest("a running daemon moves to another port"):
        switch()
        assert listener(7717) and not listener(7719)
        hello(7717)

    with subtest("an update of the daemon keeps the port"):
        before = listener(7717)
        pid = machine.succeed("systemctl show -p MainPID tsfidod.service")
        switch("updated")
        assert "ino:" in before and listener(7717).split("ino:")[1] == before.split("ino:")[1]
        assert machine.succeed("systemctl show -p MainPID tsfidod.service") != pid
        hello(7717)
  '';
}
