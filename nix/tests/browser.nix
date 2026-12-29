# Chromium registers and signs in, with the key on the desk. The trace of each
# run is in the output, in the format of crates/tsfido-proto/tests/traces.rs.
{ pkgs, vmTest }:
let
  browser = pkgs.writers.writePython3Bin "webauthn-browser" {
    libraries = [ pkgs.python3Packages.playwright ];
    flakeIgnore = [ "E501" ];
  } ./browser.py;
in
vmTest {
  name = "browser";

  remote = {
    services.tsfido.enable = true;
    virtualisation.memorySize = 2048;
    environment.systemPackages = [
      browser
      pkgs.openbox
      pkgs.xdotool
      pkgs.xorg-server
    ];
    environment.variables.PLAYWRIGHT_BROWSERS_PATH = "${pkgs.playwright-driver.browsers}";
  };

  testScript = ''
    def in_background(unit, command):
        remote.succeed(
            f"systemd-run --unit={unit} --uid=alice -E PATH=$PATH -E HOME=/home/alice -E DISPLAY=:1"
            f" -E PLAYWRIGHT_BROWSERS_PATH=$PLAYWRIGHT_BROWSERS_PATH -p RemainAfterExit=yes {command}"
        )


    def press(keys):
        remote.succeed(f"runuser -u alice -- env DISPLAY=:1 sh -c {shlex.quote(keys)}")


    def type_pin(operation, count):
        """Types the PIN into the dialog of Chromium, which no browser API reaches."""

        # The dialog opens at some time after the browser has asked for the
        # retries, so an early attempt gets lost.
        def typed(_):
            press("xdotool key ctrl+a; xdotool type 123456; xdotool key Return")
            touches = f"$(grep -c '^touch {operation}' /run/agent.out)"
            touched = shlex.quote(f'until [ "{touches}" -ge {count} ]; do sleep 0.2; done')
            return desk.execute(f"timeout 3 sh -c {touched}")[0] == 0

        retry(typed, timeout_seconds=60)


    remote.wait_for_unit("tsfidod-7717.socket")
    join()

    with subtest("headless, without a PIN"):
        attach("--trace", "/tmp/browser.trace")
        print(remote.succeed("runuser -l alice -c 'timeout 120 webauthn-browser' 2>&1"))
        for operation in ("register", "sign-in"):
            agent_says(f"decision approve {operation}")
        agent_says("rp=localhost")
        desk.copy_from_vm("/tmp/browser.trace")

    with subtest("with a PIN"):
        attach("--trace", "/tmp/browser-pin.trace", "--pin", "123456")
        in_background("display", "Xvfb :1 -screen 0 1024x768x24")
        remote.wait_for_file("/tmp/.X11-unix/X1")
        # Gives the dialog the focus.
        in_background("window-manager", "openbox")
        in_background("browser", "webauthn-browser --headed")
        for count, (operation, touches) in enumerate((("register", 1), ("sign-in", 1), ("sign-in", 2)), start=1):
            retries = '"$(grep -c "^request 06a201020201$" /tmp/browser-pin.trace)"'
            desk.wait_until_succeeds(f"[ {retries} -ge {count} ]", timeout=60)
            type_pin(operation, touches)

        # Without a user name, Chromium can ask which account to use.
        def finished(_):
            press("xdotool key Return")
            return "SubState=exited" in remote.succeed("systemctl show -p SubState browser")

        retry(finished, timeout_seconds=60)
        # An assertion that fails in between leaves the unit in another state.
        remote.succeed("[ $(journalctl -u browser | grep -c 'signed in') -eq 2 ]")
        desk.copy_from_vm("/tmp/browser-pin.trace")
  '';
}
