"""Interoperability with the C++ peer of the VSCP driver.

Runs only when the peer is given, for example::

    VSCP_PEER=/path/to/build/vscp-udp-peer pytest tests/test_interop.py

The peer is built with the driver (BUILD_UDP_PEER / BUILD_MULTICAST_PEER).
"""

import json
import os
import subprocess
import time

import pytest

from vscpudp import UdpClient as Client, new_event, format_guid

HOST = "127.0.0.1"
PORT_BASE = 40400
PEER_EXTRA = {}
CLIENT_EXTRA = {}
SENDER_EXTRA = {"bind_port": 0}

PEER = os.environ.get("VSCP_PEER")
pytestmark = pytest.mark.skipif(not PEER, reason="set VSCP_PEER to the C++ peer program")

AES = {"aes128": "000102030405060708090A0B0C0D0E0F",
       "aes256": "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F"}
HMAC = "6465666768696A6B6C6D6E6F707172737475767778797A7B7C7D7E7F80818283"
GUID = "FF:FF:FF:FF:FF:FF:FF:FE:00:26:55:CA:00:06:00:01"
CASES = [("none", False), ("aes128", False), ("aes256", False), ("aes128", True), ("aes256", True)]


def config(tmp_path, port, flags, encryption, hmac):
    security = {"encryption": encryption, "key": "", "hmac": ""}
    if encryption != "none":
        (tmp_path / "key").write_text(AES[encryption])
        security["key"] = str(tmp_path / "key")
    if hmac:
        (tmp_path / "hmac").write_text(HMAC)
        security["hmac"] = str(tmp_path / "hmac")
    cfg = {"interface": "udp://{}:{}".format(HOST, port), "flags": flags, "security": security,
           "logging": {"console-enable": False}}
    cfg.update(PEER_EXTRA)
    path = tmp_path / "config-{}.json".format(flags)
    path.write_text(json.dumps(cfg))
    return str(path)


def options(encryption, hmac):
    return dict(encryption=encryption, key=AES.get(encryption), hmac_key=HMAC if hmac else None,
                **CLIENT_EXTRA)


@pytest.mark.parametrize("encryption,hmac", CASES)
def test_peer_to_python(tmp_path, encryption, hmac):
    port = PORT_BASE + CASES.index((encryption, hmac)) * 2
    with Client(HOST, port, **options(encryption, hmac)) as client:
        subprocess.run([PEER, "send", "--config", config(tmp_path, port, 2, encryption, hmac),
                        "--class", "10", "--type", "6", "--guid", GUID, "--data", "89,02,00,e6"],
                       check=True, capture_output=True, timeout=20)
        ev = client.receive(timeout=5)
    assert ev is not None
    assert (ev.vscpclass, ev.vscptype, format_guid(ev.guid), bytes(ev.data[:ev.sizedata])) == \
        (10, 6, GUID, bytes([0x89, 0x02, 0x00, 0xE6]))


@pytest.mark.parametrize("encryption,hmac", CASES)
def test_python_to_peer(tmp_path, encryption, hmac):
    port = PORT_BASE + CASES.index((encryption, hmac)) * 2 + 1
    peer = subprocess.Popen([PEER, "receive", "--config", config(tmp_path, port, 1, encryption, hmac),
                             "--timeout", "5000"], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            universal_newlines=True)
    time.sleep(0.5)
    with Client(HOST, port, **dict(options(encryption, hmac), **SENDER_EXTRA)) as client:
        client.send(new_event(head=0x60, vscp_class=20, vscp_type=3, guid=GUID, data=bytes(range(30)),
                              timestamp_ns=1767000000123456000))
    out, err = peer.communicate(timeout=20)
    assert peer.returncode == 0, err
    got = json.loads(out.strip().splitlines()[-1])
    assert (got["class"], got["type"], got["guid"], got["data"], int(got["timestamp_ns"]), got["head"]) == \
        (20, 3, GUID, list(range(30)), 1767000000123456000, 0x160)
