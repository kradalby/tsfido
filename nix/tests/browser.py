"""Registers a passkey in Chromium and signs in with it.

With `--headed` it needs a display and asks for the PIN of the key each time. It
then also signs in without telling the key which passkey, as sites do that ask
for no user name.
"""

import http.server
import sys
import threading

from playwright.sync_api import sync_playwright


class Page(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b"<!doctype html><title>test</title>")


CREATE = """async ([userVerification, residentKey]) => {
  const credential = await navigator.credentials.create({publicKey: {
    challenge: new Uint8Array(32),
    rp: {name: "test"},
    user: {id: new Uint8Array([1]), name: "alice", displayName: "Alice"},
    pubKeyCredParams: [{type: "public-key", alg: -7}],
    authenticatorSelection: {authenticatorAttachment: "cross-platform", userVerification, residentKey},
    timeout: 60000,
  }});
  return Array.from(new Uint8Array(credential.rawId));
}"""

GET = """async ([id, userVerification]) => {
  const credential = await navigator.credentials.get({publicKey: {
    challenge: new Uint8Array(32),
    allowCredentials: id ? [{type: "public-key", id: new Uint8Array(id), transports: ["usb"]}] : [],
    userVerification,
    timeout: 60000,
  }});
  return Array.from(new Uint8Array(credential.rawId));
}"""

headed = "--headed" in sys.argv
verification = "required" if headed else "discouraged"
server = http.server.ThreadingHTTPServer(("127.0.0.1", 8080), Page)
threading.Thread(target=server.serve_forever, daemon=True).start()
with sync_playwright() as playwright:
    # The full browser: the headless shell is another program.
    browser = playwright.chromium.launch(channel="chromium", headless=not headed, args=["--disable-gpu"])
    page = browser.new_page()
    page.goto("http://localhost:8080")
    created = page.evaluate(CREATE, [verification, "required" if headed else "discouraged"])
    print("registered", bytes(created).hex())
    for known in [created, None] if headed else [created]:
        used = page.evaluate(GET, [known, verification])
        assert used == created
        print("signed in", bytes(used).hex(), flush=True)
    browser.close()
