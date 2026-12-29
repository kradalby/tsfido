"""Uses one channel of a security key before and after a file appears.

keep-channel <hidraw> <file to create when ready> <file to wait for>
"""

import os
import pathlib
import secrets
import sys
import time

BROADCAST = 0xFFFFFFFF
PING, INIT, CBOR, KEEPALIVE = 0x81, 0x86, 0x90, 0xBB
# The longest message that fits into the packets of CTAPHID.
LONGEST = 57 + 128 * 59

device, ready, go = sys.argv[1:]
key = os.open(device, os.O_RDWR)


def exchange(channel, command, payload):
    head = channel.to_bytes(4)
    first = head + bytes([command]) + len(payload).to_bytes(2) + payload[:57]
    rest = range(57, len(payload), 59)
    packets = [first] + [
        head + bytes([number]) + payload[at:at + 59]
        for number, at in enumerate(rest)
    ]
    for sent, packet in enumerate(packets):
        # The kernel drops what a program writes faster than the daemon runs.
        # Requests of a browser are too short for that.
        if sent % 8 == 7:
            time.sleep(0.02)
        # The first byte is the number of the report, of which there is one.
        os.write(key, b"\0" + packet.ljust(64, b"\0"))
    while True:
        packet = os.read(key, 64)
        if packet[:4] == head and packet[4] != KEEPALIVE:
            break
    assert packet[4] == command, packet
    length = int.from_bytes(packet[5:7])
    reply = packet[7:]
    number = 0
    while len(reply) < length:
        packet = os.read(key, 64)
        assert packet[:5] == head + bytes([number]), "a packet is missing"
        reply += packet[5:]
        number += 1
    return reply[:length]


def use(channel):
    info = exchange(channel, CBOR, b"\x04")
    assert info[0] == 0, info
    ping = secrets.token_bytes(LONGEST)
    assert exchange(channel, PING, ping) == ping


nonce = secrets.token_bytes(8)
reply = exchange(BROADCAST, INIT, nonce)
assert reply[:8] == nonce
channel = int.from_bytes(reply[8:12])
use(channel)
pathlib.Path(ready).touch()
while not os.path.exists(go):
    time.sleep(0.1)
use(channel)
