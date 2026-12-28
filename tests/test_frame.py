"""Tests for the binary frame format, AES and HMAC authenticated frames."""

import struct

import pytest

from vscpudp import frame, new_event, event_timestamp_ns, format_guid

GUID = "FF:FF:FF:FF:FF:FF:FF:FE:00:26:55:CA:00:06:00:01"
KEY16 = bytes(range(16))
KEY32 = bytes(range(32))
HMAC_KEY = bytes(range(100, 132))
NS = 1767000000123456000


def event(**kwargs):
    values = dict(head=0x60, vscp_class=10, vscp_type=6, guid=GUID,
                  data=[0x89, 0x02, 0x00, 0xE6], timestamp_ns=NS)
    values.update(kwargs)
    return new_event(**values)


def same(a, b):
    return (a.head, a.vscpclass, a.vscptype, format_guid(a.guid), bytes(a.data[:a.sizedata]),
            event_timestamp_ns(a)) == \
        (b.head, b.vscpclass, b.vscptype, format_guid(b.guid), bytes(b.data[:b.sizedata]),
         event_timestamp_ns(b))


def test_crc_check_value():
    assert frame.crc16(b"123456789") == 0x29B1


def test_encode_layout():
    data = frame.encode_event(event())
    assert len(data) == 38 + 4
    assert data[0] == 0x10                                     # packet type 1, no encryption
    assert struct.unpack(">H", data[1:3])[0] == 0x0160         # frame version 1 in the head
    assert struct.unpack(">Q", data[3:11])[0] == NS
    assert data[11:14] == bytes(3)
    assert struct.unpack(">HH", data[14:18]) == (10, 6)
    assert format_guid(data[18:34]) == GUID
    assert struct.unpack(">H", data[34:36])[0] == 4
    assert data[36:40] == bytes([0x89, 0x02, 0x00, 0xE6])
    assert struct.unpack(">H", data[-2:])[0] == frame.crc16(data[1:-2])


def test_decode_round_trip_and_bad_crc():
    ev = event()
    data = frame.encode_event(ev)
    assert same(frame.decode_event(data), ev)
    assert same(frame.decode_event(data + bytes(10)), ev)      # padding after the frame
    broken = bytearray(data)
    broken[20] ^= 1
    with pytest.raises(frame.FrameError):
        frame.decode_event(bytes(broken))
    with pytest.raises(frame.FrameError):
        frame.decode_event(data[:-1])


def test_decode_packet_type_0():
    body = bytearray([0x00])
    body += struct.pack(">HIH", 0x60, 123456, 2026) + bytes([12, 28, 10, 20, 30])
    body += struct.pack(">HH", 10, 6) + bytes(16) + struct.pack(">H", 1) + b"\x07"
    body += struct.pack(">H", frame.crc16(body[1:]))
    ev = frame.decode_event(bytes(body))
    assert (ev.year, ev.month, ev.day, ev.hour, ev.minute, ev.second, ev.timestamp) == \
        (2026, 12, 28, 10, 20, 30, 123456)
    assert bytes(ev.data[:ev.sizedata]) == b"\x07"


def test_no_crc_flag():
    data = bytearray(frame.encode_event(event(head=0x60 | frame.HEAD_NO_CRC)))
    data[-2:] = struct.pack(">H", frame.NOCRC_DUMMY_CRC)
    assert frame.decode_event(bytes(data)).vscptype == 6


@pytest.mark.parametrize("encryption,key", [(1, KEY16), (2, bytes(24)), (3, KEY32)])
def test_legacy_aes(encryption, key):
    ev = event()
    wire = frame.pack(ev, encryption, key)
    plain = frame.encode_event(ev)
    assert wire[0] == 0x10 | encryption
    assert len(wire) == 1 + ((len(plain) - 1) // 16 + 1) * 16 + 16   # PKCS#7 + IV
    assert same(frame.unpack(wire, encryption, key), ev)
    with pytest.raises(frame.FrameError):
        frame.unpack(wire, encryption, b"\xaa" * len(key))


def test_legacy_default_key():
    wire = frame.pack(event(), frame.ENCRYPTION_AES128)
    assert same(frame.unpack(wire), event())


def test_require_encryption():
    plain = frame.pack(event())
    assert same(frame.unpack(plain, 1, KEY16), event())
    with pytest.raises(frame.FrameError):
        frame.unpack(plain, 1, KEY16, require_encryption=True)
    assert same(frame.unpack(frame.pack(event(), 1, KEY16), 1, KEY16, require_encryption=True), event())


@pytest.mark.parametrize("encryption,key", [(1, KEY16), (3, KEY32)])
def test_authenticated(encryption, key):
    ev = event(data=bytes(range(40)))
    wire = frame.pack(ev, encryption, key, HMAC_KEY)
    assert wire[0] == 0x55
    word = struct.unpack(">H", wire[1:3])[0]
    assert word >> 13 == 1 and word & 0x1FFF == len(wire) - 3
    assert wire[3] == 0x10 | encryption
    assert same(frame.unpack(wire, encryption, key, HMAC_KEY), ev)
    tampered = bytearray(wire)
    tampered[10] ^= 1
    for bad in (bytes(tampered), wire[:-1], frame.pack(ev, encryption, key)):
        with pytest.raises(frame.FrameError):
            frame.unpack(bad, encryption, key, HMAC_KEY)
    with pytest.raises(frame.FrameError):  # other HMAC key
        frame.unpack(wire, encryption, key, bytes(32))
    with pytest.raises(frame.FrameError):  # other algorithm than configured
        frame.unpack(wire, 2, bytes(24), HMAC_KEY)


def test_authenticated_known_vector():
    """Tag over [0x55, 0x20|len] + type + ciphertext + IV, as vscp_frameHmac()."""
    import hashlib
    import hmac
    iv = bytes(range(200, 216))
    wire = frame.encode_authenticated(frame.encode_event(event()), 1, KEY16, HMAC_KEY, iv=iv)
    assert wire[-32:-16] == iv
    assert wire[-16:] == hmac.new(HMAC_KEY, wire[:-16], hashlib.sha256).digest()[:16]


def test_authentication_key_rules():
    with pytest.raises(frame.FrameError):
        frame.check_authentication_keys(0, None, HMAC_KEY)
    with pytest.raises(frame.FrameError):
        frame.check_authentication_keys(1, KEY16, KEY16 + bytes(16))   # same as AES key
    with pytest.raises(frame.FrameError):
        frame.check_authentication_keys(1, KEY16, bytes(16))           # too short
    frame.check_authentication_keys(1, KEY16, HMAC_KEY)


def test_too_much_data():
    with pytest.raises(ValueError):
        new_event(data=bytes(513))
