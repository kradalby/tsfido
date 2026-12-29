# tsfido

tsfido lets a browser on a remote Linux machine sign in with a FIDO2 security
key that is plugged into your Mac. Requests travel over Tailscale. Every sign-in,
every registration and every use of the PIN needs your approval on the Mac
before it reaches the key.

- `tsfidod` runs on the Linux machine and provides a virtual security key.
- `tsfido` runs on the Mac, asks for approval and talks to the real key.

The Mac connects to the Linux machine. The virtual key exists only while the
Mac is connected and a security key is plugged in.

The key has to be a USB security key that speaks FIDO2 (CTAP 2.0 or later) in
HID reports of 64 bytes, as YubiKeys do. The app ignores keys with other report
sizes. Keys that only speak U2F, NFC and Bluetooth do not work.
The app uses the first key plugged in. If that key speaks only U2F, unplug
it to use the next key.

- Set the PIN of the key on the Mac first. A remote browser can use the PIN, but
  not set or change it.
- Passkeys in a password manager are out of reach: no password manager lets
  another program sign with them.

## Tailscale policy

Both machines run Tailscale. The Linux machine accepts a Mac only when the
tailnet policy gives it the capability `kradalby.no/cap/tsfido`:

```json
{
  "grants": [
    {
      "src": ["you@example.com"],
      "dst": ["tag:dev"],
      "ip": ["tcp:7717"],
      "app": { "kradalby.no/cap/tsfido": [{}] }
    }
  ]
}
```

`tsfidod` asks the local `tailscaled` who each connection is, at connect and
again before every request. After the grant is removed, the key disappears at
the next request. Until then, the daemon refuses other nodes as busy.

## Linux machine

As a system service, with NixOS:

```nix
{
  imports = [ inputs.tsfido.nixosModules.default ];

  services.tailscale.enable = true;
  services.tsfido.enable = true;
  users.users.you.extraGroups = [ "tsfido" ];
}
```

Or as a user service, with home-manager. NixOS still prepares the system. On a
machine with users that you do not trust, use the system service on all
addresses. See the limits below.

```nix
# NixOS
{
  imports = [ inputs.tsfido.nixosModules.default ];

  services.tailscale.enable = true;
  services.tsfido.udev.enable = true;
  users.users.you = {
    extraGroups = [ "tsfido" "tsfido-uhid" ];
    linger = true;
  };
}

# home-manager
{
  imports = [ inputs.tsfido.homeManagerModules.default ];

  services.tsfido.enable = true;
}
```

- Members of group `tsfido` share one virtual key. Each can read and disrupt
  the requests of the others. Add only users who trust each other.
- Group `tsfido-uhid` may create input devices, and so type into any session
  of the machine. Only a user that runs `tsfidod` needs it.
- Group membership starts with the next login. If `linger` is enabled for the
  user, reboot for new groups to take effect.
- When the `uhid` kernel module was loaded before the rules were installed,
  reboot or run `udevadm trigger /dev/uhid`.
- The module opens the port on `tailscale0` only. With the NixOS firewall
  disabled, the daemon still refuses connections that do not arrive on one of
  the machine's Tailscale addresses.
- systemd holds the port and starts `tsfidod` at the first connection. A change
  of `listenAddr` takes effect with the switch and ends the connection of the
  Mac. Until the switch has started the new socket, another user can take the
  new port. The switch then fails for that unit.
- `tsfidod` refuses connections from its own machine, whatever the policy says.

## Mac

The Mac app is built only for Apple silicon.

```nix
{
  imports = [ inputs.tsfido.homeManagerModules.default ];

  services.tsfido = {
    enable = true;
    hosts = [ "dev:7717" ];
  };
}
```

Without home-manager, first list the machines in `~/.config/tsfido/config.toml`:

```toml
hosts = ["dev:7717"]
```

Then run `nix build .#tsfido` and open `result/Applications/tsfido.app`.
Restart the app after changing `config.toml`.

The menu bar app shows the state of each machine. Pause in the menu drops all
connections. A local Nix build needs no Developer ID certificate.

## What you approve

A popup names the machine and what it asks to do, for example sign in to
`github.com`. The popup shows no site when it asks you to select the key or
unlock it with the older PIN protocol. That protocol gives the machine a
token good for any site.

A site approval covers one operation on that site. A key with a fingerprint
reader can ask for your finger and then a separate touch under that approval.

If the machine may also get a lasting secret for the site, the popup warns
you. If you already approved a PIN or fingerprint without that warning, the
app asks again before sending the request to the key.

Approve works only after the popup has been visible for a second, so that a
click meant for something else cannot approve. Only a click or a press through
assistive technology can approve. Escape denies. When the agent ends a question
without approval, it waits a second before asking another. Sleep ends every
request and clears every approval. Locking the screen does neither.

Some requests reach the key without a popup of their own, together at most 60 in
a minute:

- what kind of key it is, and whether it has a PIN,
- how many PIN and fingerprint attempts are left,
- a public key to encrypt the PIN,
- whether the key has one of the listed credentials for the site that you just
  approved.

After you touched the key for a sign-in without a user name, the machine also
gets the other accounts that the key has for that site.

Know the limits:

- The site name is a claim of the remote machine. tsfido cannot see the
  browser there. A compromised machine can ask for any site, so read the popup.
- The popup shows the identifier that the site registered, not the page
  address.
- A U2F credential tied to the site's domain still works through CTAP2.
  tsfido cannot sign you in with a credential tied to a U2F AppID URL or
  detect it during registration.
- Registering a passkey can replace the one the key already holds for the same
  account on that site.
- At registration the machine gets any attestation certificate the key sends,
  which identifies the model and sometimes the individual key, even if the
  browser hides it from the site.
- tsfido refuses requests with extensions it cannot explain in the popup,
  such as large blobs. On keys with `hmac-secret`, the WebAuthn PRF
  (pseudorandom function) extension works. Sites get the result only at sign-in.
- A PIN is typed in the browser on the remote machine. That machine sees it.
- The Mac knows a machine by its Tailscale address only. It cannot tell which
  program there answers on the port.
- With the user service, another user of the Linux machine can take the port
  before the systemd instance of your user starts, and then ask for approvals
  in the name of the machine. The system service closes this gap only when
  it listens on all addresses. If `listenAddr` names one address, another
  user can take the port on the others. A Mac connecting by name may reach
  that user.
- The Mac needs an IPv6 address from Tailscale to find its network interface.
- If `hosts` lists one machine under two names or addresses, the first to
  connect stays connected. The other stays offline until that connection ends.
- A user in group `tsfido-uhid` can act as a keyboard on the Linux machine.

## Development

```sh
nix develop
nix flake check
```

`nix flake check` runs the unit tests. On x86-64 Linux it also runs NixOS virtual
machine tests, which cover the grant and a real Chromium against a software key.
On macOS, CI links the app and runs its unit tests. Nobody has run the menu
bar app or tried a real key on a Mac yet.

The Rust build wiring is in `nix/rust.nix`. It belongs in
[kranix](https://github.com/kradalby/kranix) and moves there when a second
Rust repository needs it.

## Licence

[EUPL-1.2](LICENSE)
