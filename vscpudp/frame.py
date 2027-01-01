# FILE: frame.py
#
# VSCP binary event frames for UDP and multicast. The same file is in
# pyvscpudp and pyvscpmulticast. Keep the copies equal.
#
# This file is part of the VSCP (https://www.vscp.org)
#
# The MIT License (MIT)
#
# Copyright (c) 2000-2027 Ake Hedman, Grodans Paradis AB <info@grodansparadis.com>
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

"""VSCP binary event frames, as used by VSCP over UDP and multicast.

The functions follow vscp_writeEventToFrame(), vscp_getEventFromFrame(),
vscp_encryptFrame()/vscp_decryptFrame() and the authenticated (version 1)
frames of vscp_encryptFrameV1()/vscp_decryptFrameV1() in the vscp
repository.

Plain frame (packet type 1, nanosecond timestamp)::

    0      packet type (high nibble) | encryption (low nibble)
    1-2    head (frame version bits 8-9 = 01)
    3-10   timestamp, nanoseconds since the Unix epoch
    11-13  reserved
    14-15  class      16-17  type      18-33  GUID
    34-35  data size  36-    data      last 2 bytes  CRC-CCITT

Packet type 0 has a 32-bit microsecond timestamp at 3-6 and year (2 bytes),
month, day, hour, minute, second at 7-13 instead. Both are received, packet
type 1 is always sent.

AES frame (legacy)::

    [type|alg] [AES-CBC(PKCS#7 padded frame bytes 1-)] [IV 16]

Authenticated frame (HMAC)::

    [0x55] [version 1 << 13 | length] [type|alg] [AES-CBC(...)] [IV 16] [tag 16]

The tag is the first 16 bytes of HMAC-SHA256 over everything before it,
with a 32-byte key that is independent of the AES key.
"""

import hashlib
import hmac
import os
import struct

from . import _common

ENCRYPTION_NONE = 0
ENCRYPTION_AES128 = 1
ENCRYPTION_AES192 = 2
ENCRYPTION_AES256 = 3

KEY_LENGTHS = {ENCRYPTION_AES128: 16, ENCRYPTION_AES192: 24, ENCRYPTION_AES256: 32}

ENCRYPTION_NAMES = {"none": ENCRYPTION_NONE, "": ENCRYPTION_NONE,
                    "aes128": ENCRYPTION_AES128, "aes192": ENCRYPTION_AES192,
                    "aes256": ENCRYPTION_AES256}

PACKET_TYPE_EVENT0 = 0
PACKET_TYPE_EVENT1 = 1

HEADER_LENGTH = 35
POS_PKTTYPE = 0
POS_HEAD = 1
POS_TIMESTAMP = 3
POS_YEAR = 7
POS_CLASS = 14
POS_TYPE = 16
POS_GUID = 18
POS_SIZE = 34
POS_DATA = 36
MIN_FRAME_SIZE = 1 + HEADER_LENGTH + 2

HEAD_NO_CRC = 0x08
NOCRC_DUMMY_CRC = 0xAA55

AUTH_SYNC = 0x55
AUTH_VERSION = 1
AUTH_HEADER_SIZE = 3
TAG_SIZE = 16
IV_SIZE = 16
BLOCK_SIZE = 16
MAX_DATAGRAM = 4096

# Key the VSCP clients use when encryption is set without a key
VSCP_DEFAULT_KEY16 = bytes.fromhex("A4A86F7D7E119BA3F0CD06881E371B98")


class FrameError(ValueError):
    """A frame could not be built or was rejected."""


def _crc_table():
    table = []
    for byte in range(256):
        value = byte << 8
        for _ in range(8):
            value = ((value << 1) ^ 0x1021) if value & 0x8000 else (value << 1)
        table.append(value & 0xFFFF)
    return table


_CRC_TABLE = _crc_table()


def crc16(data):
    """CRC-CCITT (poly 0x1021, initial 0xFFFF, no reflection, no final XOR)."""
    value = 0xFFFF
    for byte in bytearray(data):
        value = ((value << 8) & 0xFFFF) ^ _CRC_TABLE[((value >> 8) ^ byte) & 0xFF]
    return value


def encryption_from(value):
    """Return the encryption code (0-3) for a number or a name like 'aes128'."""
    if isinstance(value, str):
        name = value.strip().lower()
        if name in ENCRYPTION_NAMES:
            return ENCRYPTION_NAMES[name]
        value = int(name, 0)
    value = int(value)
    if not ENCRYPTION_NONE <= value <= ENCRYPTION_AES256:
        raise FrameError("Unsupported encryption algorithm {}".format(value))
    return value


def key_from(value):
    """Return key bytes from a hex string or bytes (None stays None)."""
    if value is None:
        return None
    if isinstance(value, str):
        value = value.strip()
        if not value:
            return None
        try:
            return bytes.fromhex(value)
        except ValueError:
            raise FrameError("A key must be hexadecimal")
    return bytes(value)


# ---------------------------------------------------------------------------
#                               Plain frames
# ---------------------------------------------------------------------------

def encode_event(event, encryption_nibble=0):
    """Return the plain frame (packet type 1) for a vscpEventEx."""
    data = _common.event_data(event)
    timestamp_ns = _common.event_timestamp_ns(event)
    if not 0 <= timestamp_ns < (1 << 64):
        raise FrameError("Event time is out of range")
    head = (int(event.head) & ~_common.FRAME_VERSION_MASK & 0xFFFF) | \
        _common.FRAME_VERSION_UNIX_NS
    frame = bytearray([(PACKET_TYPE_EVENT1 << 4) | (encryption_nibble & 0x0F)])
    frame += struct.pack(">HQ3xHH", head, timestamp_ns,
                         int(event.vscpclass) & 0xFFFF, int(event.vscptype) & 0xFFFF)
    frame += _common.parse_guid(event.guid)
    frame += struct.pack(">H", len(data))
    frame += data
    frame += struct.pack(">H", crc16(frame[1:]))
    return bytes(frame)


def valid_crc(frame):
    """True if the last two bytes are the CRC of frame bytes 1 to -2."""
    if len(frame) < 5:
        return False
    return crc16(frame[1:-2]) == struct.unpack(">H", frame[-2:])[0]


def decode_event(frame):
    """Return a vscpEventEx from a plain frame (packet type 0 or 1).

    Bytes after the frame (padding) are ignored. Raises FrameError on a
    short frame, too much data or a bad CRC.
    """
    frame = bytes(frame)
    if len(frame) < MIN_FRAME_SIZE:
        raise FrameError("Frame is too short")
    size = struct.unpack(">H", frame[POS_SIZE:POS_SIZE + 2])[0]
    if size > _common.MAX_DATA:
        raise FrameError("Frame has more than {} data bytes".format(_common.MAX_DATA))
    length = MIN_FRAME_SIZE + size
    if len(frame) < length:
        raise FrameError("Frame is shorter than its data size")
    frame = frame[:length]
    crc = struct.unpack(">H", frame[-2:])[0]
    if not ((frame[POS_HEAD + 1] & HEAD_NO_CRC) and crc == NOCRC_DUMMY_CRC):
        if crc16(frame[1:-2]) != crc:
            raise FrameError("Frame CRC is wrong")
    head = struct.unpack(">H", frame[POS_HEAD:POS_HEAD + 2])[0]
    vscp_class, vscp_type = struct.unpack(">HH", frame[POS_CLASS:POS_CLASS + 4])
    guid = frame[POS_GUID:POS_GUID + 16]
    data = frame[POS_DATA:POS_DATA + size]
    if (frame[POS_PKTTYPE] >> 4) == PACKET_TYPE_EVENT1:
        timestamp_ns = struct.unpack(">Q", frame[POS_TIMESTAMP:POS_TIMESTAMP + 8])[0]
        event = _common.new_event(head, vscp_class, vscp_type, guid, data,
                                  timestamp_ns=timestamp_ns or None)
    else:
        timestamp, year = struct.unpack(">IH", frame[POS_TIMESTAMP:POS_YEAR + 2])
        date = (year,) + tuple(frame[POS_YEAR + 2:POS_YEAR + 7])
        if any(date):
            event = _common.new_event(head, vscp_class, vscp_type, guid, data,
                                      date=date, timestamp=timestamp)
        else:
            event = _common.new_event(head, vscp_class, vscp_type, guid, data)
    event.crc = crc
    return event


# ---------------------------------------------------------------------------
#                                   AES
# ---------------------------------------------------------------------------

def _cipher(key, iv):
    try:
        from Crypto.Cipher import AES
    except ImportError:  # pragma: no cover
        raise FrameError("AES needs the pycryptodome package")
    return AES.new(key, AES.MODE_CBC, iv=iv)


def _pkcs7_pad(data):
    pad = BLOCK_SIZE - len(data) % BLOCK_SIZE
    return data + bytes([pad]) * pad


def _pkcs7_unpad(data):
    if not data or len(data) % BLOCK_SIZE:
        raise FrameError("Encrypted data is not whole AES blocks")
    pad = data[-1]
    if not 1 <= pad <= BLOCK_SIZE or data[-pad:] != bytes([pad]) * pad:
        raise FrameError("Bad padding (wrong key?)")
    return data[:-pad]


def _check_key(encryption, key):
    length = KEY_LENGTHS.get(encryption)
    if length is None:
        raise FrameError("Unsupported encryption algorithm {}".format(encryption))
    if key is None or len(key) != length:
        raise FrameError("AES{} needs a {} byte key".format(length * 8, length))


def encrypt_frame(frame, encryption, key, iv=None):
    """Encrypt a plain frame (legacy AES-CBC, no authentication).

    Returns the frame unchanged for ENCRYPTION_NONE (with the encryption
    nibble cleared).
    """
    frame = bytes(frame)
    if encryption == ENCRYPTION_NONE:
        return bytes([frame[0] & 0xF0]) + frame[1:]
    _check_key(encryption, key)
    iv = os.urandom(IV_SIZE) if iv is None else bytes(iv)
    body = _cipher(key, iv).encrypt(_pkcs7_pad(frame[1:]))
    return bytes([(frame[0] & 0xF0) | encryption]) + body + iv


def decrypt_frame(datagram, key):
    """Decrypt a legacy frame, using the algorithm in its first byte.

    Returns the plain frame. Raises FrameError if it cannot be decrypted or
    the CRC is wrong.
    """
    datagram = bytes(datagram)
    encryption = datagram[0] & 0x0F if datagram else 0
    if encryption == ENCRYPTION_NONE:
        return datagram
    _check_key(encryption, key)
    if len(datagram) < 1 + BLOCK_SIZE + IV_SIZE or (len(datagram) - 1 - IV_SIZE) % BLOCK_SIZE:
        raise FrameError("Encrypted frame has a bad length")
    iv = datagram[-IV_SIZE:]
    plain = _pkcs7_unpad(_cipher(key, iv).decrypt(datagram[1:-IV_SIZE]))
    frame = datagram[:1] + plain
    if not valid_crc(frame):
        raise FrameError("Frame CRC is wrong (wrong key?)")
    return frame


# ---------------------------------------------------------------------------
#                        Authenticated frames (HMAC)
# ---------------------------------------------------------------------------

def check_authentication_keys(encryption, key, hmac_key):
    """Raise FrameError unless the AES and HMAC keys can be used together."""
    if encryption == ENCRYPTION_NONE:
        raise FrameError("Authenticated frames need AES encryption")
    _check_key(encryption, key)
    if hmac_key is None or len(hmac_key) != 32:
        raise FrameError("The HMAC key must be 32 bytes")
    if hmac.compare_digest(hmac_key[:len(key)], key):
        raise FrameError("The HMAC key and the AES key must be independent")


def _auth_header(length):
    return bytes([AUTH_SYNC]) + struct.pack(">H", (AUTH_VERSION << 13) | length)


def encode_authenticated(frame, encryption, key, hmac_key, iv=None):
    """Encrypt and authenticate a plain frame. Returns the datagram."""
    frame = bytes(frame)
    check_authentication_keys(encryption, key, hmac_key)
    iv = os.urandom(IV_SIZE) if iv is None else bytes(iv)
    body = bytes([(frame[0] & 0xF0) | encryption]) + \
        _cipher(key, iv).encrypt(_pkcs7_pad(frame[1:])) + iv
    length = len(body) + TAG_SIZE
    if length > 0x1FFF:
        raise FrameError("Frame is too large")
    header = _auth_header(length)
    tag = hmac.new(hmac_key, header + body, hashlib.sha256).digest()[:TAG_SIZE]
    return header + body + tag


def decode_authenticated(datagram, encryption, key, hmac_key):
    """Check and decrypt an authenticated datagram. Returns the plain frame.

    The datagram must use exactly the configured algorithm. Raises
    FrameError if it is rejected.
    """
    datagram = bytes(datagram)
    check_authentication_keys(encryption, key, hmac_key)
    if len(datagram) < AUTH_HEADER_SIZE + 1 or datagram[0] != AUTH_SYNC:
        raise FrameError("Not an authenticated frame")
    word = struct.unpack(">H", datagram[1:3])[0]
    length = word & 0x1FFF
    if word >> 13 != AUTH_VERSION or length != len(datagram) - AUTH_HEADER_SIZE:
        raise FrameError("Authenticated frame has a bad header")
    inner = datagram[AUTH_HEADER_SIZE:]
    if (inner[0] >> 4) > PACKET_TYPE_EVENT1 or (inner[0] & 0x0F) != encryption:
        raise FrameError("Authenticated frame has another packet type or encryption")
    if length < 49 or (length - 33) % BLOCK_SIZE:
        raise FrameError("Authenticated frame has a bad length")
    expected = hmac.new(hmac_key, datagram[:-TAG_SIZE], hashlib.sha256).digest()[:TAG_SIZE]
    if not hmac.compare_digest(expected, inner[-TAG_SIZE:]):
        raise FrameError("Authentication tag is wrong")
    iv = inner[-TAG_SIZE - IV_SIZE:-TAG_SIZE]
    plain = _pkcs7_unpad(_cipher(key, iv).decrypt(inner[1:-TAG_SIZE - IV_SIZE]))
    frame = inner[:1] + plain
    if not valid_crc(frame):
        raise FrameError("Frame CRC is wrong")
    size = struct.unpack(">H", frame[POS_SIZE:POS_SIZE + 2])[0] if len(frame) >= MIN_FRAME_SIZE else -1
    if len(frame) != MIN_FRAME_SIZE + size:
        raise FrameError("Authenticated frame has a bad event length")
    return frame


# ---------------------------------------------------------------------------
#                              Whole datagrams
# ---------------------------------------------------------------------------

def pack(event, encryption=ENCRYPTION_NONE, key=None, hmac_key=None):
    """Return the datagram for an event.

    With ``hmac_key`` the frame is authenticated (version 1), else it is
    plain or legacy AES encrypted.
    """
    frame = encode_event(event)
    if hmac_key is not None:
        return encode_authenticated(frame, encryption, key, hmac_key)
    return encrypt_frame(frame, encryption, key_for(encryption, key))


def unpack(datagram, encryption=ENCRYPTION_NONE, key=None, hmac_key=None,
           require_encryption=False):
    """Return the event in a received datagram.

    Works like the receive loop of the VSCP C++ datagram clients:

    * with ``hmac_key`` only authenticated frames with the configured
      algorithm are accepted;
    * else plain frames and AES frames (algorithm from the frame's first byte)
      are accepted, unless ``require_encryption`` is set, which only accepts
      frames encrypted with the configured algorithm.

    Raises FrameError if the datagram is rejected.
    """
    datagram = bytes(datagram)
    if not datagram:
        raise FrameError("Empty datagram")
    if len(datagram) > MAX_DATAGRAM:
        raise FrameError("Datagram is too large")
    if hmac_key is not None:
        frame = decode_authenticated(datagram, encryption, key, hmac_key)
    else:
        if require_encryption and (datagram[0] & 0x0F) != encryption:
            raise FrameError("Frame is not encrypted with the required algorithm")
        frame = decrypt_frame(datagram, key_for(datagram[0] & 0x0F, key))
    return decode_event(frame)


def key_for(encryption, key):
    """Return the key to use for a legacy frame with this algorithm.

    Without a configured key the VSCP default key is used, zero filled to the
    key length, as the C++ clients do.
    """
    if encryption == ENCRYPTION_NONE:
        return None
    length = KEY_LENGTHS.get(encryption)
    if length is None:
        raise FrameError("Unsupported encryption algorithm {}".format(encryption))
    if key is None:
        return VSCP_DEFAULT_KEY16.ljust(length, b"\x00")
    return key
