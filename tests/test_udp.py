"""UDP client tests over the loopback interface."""

import json
import socket
import time

import pytest

from vscpudp import UdpClient, DatagramError, new_event, frame
from vscpudp.datagram import parse_endpoint

KEY = "000102030405060708090A0B0C0D0E0F"
HMAC = "6465666768696A6B6C6D6E6F707172737475767778797A7B7C7D7E7F80818283"


def free_port(family=socket.AF_INET):
    with socket.socket(family, socket.SOCK_DGRAM) as s:
        s.bind(("::1" if family == socket.AF_INET6 else "127.0.0.1", 0))
        return s.getsockname()[1]


def pair(host="127.0.0.1", family=socket.AF_INET, **options):
    port = free_port(family)
    receiver = UdpClient(host, port, **options)
    sender = UdpClient(host, port, bind_port=0, **options)
    return receiver, sender


def ipv6_available():
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
            s.bind(("::1", 0))
        return True
    except OSError:
        return False


@pytest.mark.parametrize("options", [{}, {"encryption": "aes128", "key": KEY},
                                     {"encryption": 1, "key": KEY, "hmac_key": HMAC}])
def test_send_receive(options):
    receiver, sender = pair(**options)
    with receiver, sender:
        sender.send(new_event(vscp_class=10, vscp_type=6, data=[1, 2, 3]))
        ev = receiver.receive(timeout=2)
    assert ev is not None and (ev.vscpclass, ev.vscptype) == (10, 6)
    assert bytes(ev.data[:ev.sizedata]) == b"\x01\x02\x03"


@pytest.mark.skipif(not ipv6_available(), reason="no IPv6 loopback")
def test_ipv6():
    receiver, sender = pair("::1", socket.AF_INET6)
    with receiver, sender:
        sender.send(new_event(vscp_class=20, vscp_type=3))
        ev = receiver.receive(timeout=2)
    assert ev is not None and ev.vscpclass == 20


def test_hmac_client_drops_plain_frames():
    port = free_port()
    with UdpClient("127.0.0.1", port, encryption=1, key=KEY, hmac_key=HMAC) as receiver, \
            UdpClient("127.0.0.1", port, bind_port=0) as plain:
        plain.send(new_event(vscp_class=10, vscp_type=6))
        assert receiver.receive(timeout=0.5) is None


def test_filter_and_callback():
    receiver, sender = pair(filter={"class-filter": 10, "class-mask": 0xFFFF})
    got = []
    with receiver, sender:
        receiver.on_event = got.append
        sender.send(new_event(vscp_class=20, vscp_type=1))
        sender.send(new_event(vscp_class=10, vscp_type=2))
        deadline = time.monotonic() + 2
        while not got and time.monotonic() < deadline:
            time.sleep(0.02)
        time.sleep(0.2)
    assert [(e.vscpclass, e.vscptype) for e in got] == [(10, 2)]
    assert receiver.count() == 0


def test_queue_count_clear():
    receiver, sender = pair()
    with receiver, sender:
        for i in range(3):
            sender.send(new_event(vscp_class=10, vscp_type=i))
        deadline = time.monotonic() + 2
        while receiver.count() < 3 and time.monotonic() < deadline:
            time.sleep(0.02)
        assert receiver.count() == 3
        assert receiver.receive(0).vscptype == 0
        receiver.clear()
        assert receiver.receive(0) is None


def test_configuration_errors():
    with pytest.raises(DatagramError):
        UdpClient(encryption=1, key="0011")                    # key too short
    with pytest.raises(DatagramError):
        UdpClient(encryption=1, hmac_key=HMAC)                 # HMAC needs an explicit key
    with pytest.raises(DatagramError):
        UdpClient(encryption=1, key=KEY, hmac_key=KEY + KEY)   # keys must differ
    with pytest.raises(DatagramError):
        UdpClient(require_encryption=True)
    with pytest.raises(DatagramError):
        UdpClient().send(new_event())                          # not connected


def test_from_config():
    client = UdpClient.from_config(json.dumps({
        "ip": "udp://[::1]:40000", "encryption": 1, "key": KEY, "hmac-key": HMAC,
        "class-filter": 10, "class-mask": 65535, "guid-mask": "-", "unknown": 1}))
    assert (client.host, client.port, client.encryption) == ("::1", 40000, 1)
    assert client.hmac_key == bytes.fromhex(HMAC)
    assert client.filter.filter_class == 10
    client = UdpClient.from_config({"ip": "192.168.1.255", "port": 1234, "hmac-key": ""})
    assert (client.host, client.port, client.hmac_key) == ("192.168.1.255", 1234, None)
    assert UdpClient.from_config({}).port == 33333


def test_parse_endpoint():
    assert parse_endpoint("udp://10.0.0.1:9999", 1) == ("10.0.0.1", 9999)
    assert parse_endpoint("10.0.0.1", 33333) == ("10.0.0.1", 33333)
    assert parse_endpoint("[fe80::1%25eth0]:5", 1) == ("fe80::1%25eth0", 5)
    assert parse_endpoint("udp://[fe80::1%25eth0]:5", 1) == ("fe80::1%eth0", 5)
    assert parse_endpoint("ff02::1", 7) == ("ff02::1", 7)
    for bad in ("udp://host/x", "[::1", "host:0", ""):
        with pytest.raises(DatagramError):
            parse_endpoint(bad, 1)


def test_scoped_ipv6_needs_interface():
    if not ipv6_available():
        pytest.skip("no IPv6")
    with pytest.raises(DatagramError):
        UdpClient("fe80::1", free_port(socket.AF_INET6)).connect()


def test_frame_module_exported():
    assert frame.crc16(b"123456789") == 0x29B1
