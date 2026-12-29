"""Starts a registration on a security key and cancels it."""

import sys
import threading

from fido2.ctap import CtapError
from fido2.ctap2 import Ctap2
from fido2.hid import open_device

event = threading.Event()
threading.Timer(3, event.set).start()
try:
    Ctap2(open_device(sys.argv[1])).make_credential(
        bytes(32),
        {"id": "example.com", "name": "Example"},
        {"id": b"alice", "name": "alice"},
        [{"type": "public-key", "alg": -7}],
        event=event,
    )
except CtapError as error:
    assert error.code == CtapError.ERR.KEEPALIVE_CANCEL, error
else:
    sys.exit("the registration succeeded")
