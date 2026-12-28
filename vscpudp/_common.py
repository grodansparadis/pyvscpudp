# FILE: _common.py
#
# Helpers shared by the VSCP Python transport packages pyvscpudp,
# pyvscpmulticast, pyvscpws1 and pyvscpws2. The same file is in each package
# so that every package can be installed on its own. Keep the copies equal.
#
# This file is part of the VSCP (https://www.vscp.org)
#
# The MIT License (MIT)
#
# Copyright (c) 2000-2026 Ake Hedman, Grodans Paradis AB <info@grodansparadis.com>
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

"""Event, GUID, timestamp and filter helpers.

Events are :class:`vscp.vscpEventEx` objects from the pyvscp package.
Received events use the original date/time fields (``year`` ... ``second``
plus ``timestamp`` in microseconds), which both pyvscp 0.3.x and later
releases understand. Events that carry a nanosecond Unix timestamp
(frame version 1, head bits 8-9 = 01, field ``timestamp_ns``) are accepted
when sending.
"""

import calendar
import time

import vscp

FRAME_VERSION_MASK = 0x0300
FRAME_VERSION_ORIGINAL = 0x0000
FRAME_VERSION_UNIX_NS = 0x0100
MAX_DATA = 512

_NS = 1000000000


def parse_guid(text):
    """Parse a GUID string into 16 bytes.

    Accepts the normal form ``FF:FF:...:00`` (16 colon separated hex bytes),
    the compact form where a leading ``::`` stands for leading 0xFF bytes
    (``::`` alone is all 0xFF), the UUID form with dashes and ``-`` or an
    empty string for the all zero GUID.
    """
    if isinstance(text, (bytes, bytearray)):
        if len(text) != 16:
            raise ValueError("A GUID has 16 bytes")
        return bytes(text)
    if not isinstance(text, str):
        # ctypes array or list of numbers
        values = bytes(bytearray(text))
        if len(values) != 16:
            raise ValueError("A GUID has 16 bytes")
        return values
    value = text.strip()
    if value in ("", "-"):
        return bytes(16)
    if "-" in value and ":" not in value:
        digits = value.replace("-", "")
        if len(digits) != 32:
            raise ValueError("Invalid GUID: " + text)
        return bytes.fromhex(digits)
    if value.startswith("::"):
        rest = value[2:]
        tail = [int(part, 16) for part in rest.split(":")] if rest else []
        if len(tail) > 16 or any(not 0 <= b <= 255 for b in tail):
            raise ValueError("Invalid GUID: " + text)
        return bytes([0xFF] * (16 - len(tail)) + tail)
    parts = value.split(":")
    if len(parts) != 16:
        raise ValueError("Invalid GUID: " + text)
    result = bytes(int(part, 16) for part in parts)
    return result


def format_guid(guid):
    """Return a GUID as ``FF:FF:...:00``."""
    return ":".join("{:02X}".format(b) for b in bytes(bytearray(guid))[:16])


def event_data(event):
    """Return the data of an event as bytes."""
    size = int(event.sizedata)
    if size > MAX_DATA:
        raise ValueError("Event data is larger than {} bytes".format(MAX_DATA))
    return bytes(bytearray(event.data[:size]))


def event_timestamp_ns(event):
    """Return the time of an event as nanoseconds since the Unix epoch (UTC).

    Uses ``timestamp_ns`` for events with frame version 1 (UNIX_NS). Else the
    date/time fields plus ``timestamp`` (microseconds) are used, as
    vscp_writeEventToFrame() does. An event without a date gets the current
    time.
    """
    if (int(event.head) & FRAME_VERSION_MASK) == FRAME_VERSION_UNIX_NS and \
            hasattr(event, "timestamp_ns"):
        return int(event.timestamp_ns)
    if not event.year:
        return time.time_ns()
    seconds = calendar.timegm((int(event.year), int(event.month), int(event.day),
                               int(event.hour), int(event.minute), int(event.second),
                               0, 0, 0))
    return seconds * _NS + int(event.timestamp) * 1000


def new_event(head=0, vscp_class=0, vscp_type=0, guid=None, data=b"",
              timestamp_ns=None, obid=0, date=None, timestamp=0):
    """Create a :class:`vscp.vscpEventEx`.

    The time is ``timestamp_ns`` (nanoseconds since the Unix epoch, UTC) or,
    for original frames, ``date`` as (year, month, day, hour, minute, second)
    plus ``timestamp`` in microseconds. With neither the current time is used.
    The frame version bits of the head are cleared, as the date/time fields
    hold the time.
    """
    data = bytes(bytearray(data))
    if len(data) > MAX_DATA:
        raise ValueError("Event data is larger than {} bytes".format(MAX_DATA))
    ex = vscp.vscpEventEx()
    ex.head = int(head) & ~FRAME_VERSION_MASK & 0xFFFF
    ex.obid = int(obid) & 0xFFFFFFFF
    if date is not None:
        ex.year, ex.month, ex.day, ex.hour, ex.minute, ex.second = date
        ex.timestamp = int(timestamp) & 0xFFFFFFFF
    else:
        ex.setFromNsTimestamp(time.time_ns() if timestamp_ns is None else int(timestamp_ns))
    ex.vscpclass = int(vscp_class) & 0xFFFF
    ex.vscptype = int(vscp_type) & 0xFFFF
    guid = bytes(16) if guid is None else parse_guid(guid)
    for i in range(16):
        ex.guid[i] = guid[i]
    ex.sizedata = len(data)
    for i, b in enumerate(data):
        ex.data[i] = b
    return ex


def event_priority(event):
    """Return the priority (0-7) of an event."""
    return (int(event.head) >> 5) & 0x07


def make_filter(config=None, **kwargs):
    """Create a :class:`vscp.vscpEventFilter`.

    Takes the keys of the VSCP client JSON configuration
    (``priority-filter``, ``priority-mask``, ``class-filter``,
    ``class-mask``, ``type-filter``, ``type-mask``, ``guid-filter``,
    ``guid-mask``) or the field names of vscpEventFilter
    (``filter_priority`` ...) as keyword arguments. A zero mask lets
    everything through.
    """
    values = {}
    if config:
        values.update(config)
    values.update(kwargs)
    names = {
        "priority-filter": "filter_priority", "priority-mask": "mask_priority",
        "class-filter": "filter_class", "class-mask": "mask_class",
        "type-filter": "filter_type", "type-mask": "mask_type",
        "guid-filter": "filter_guid", "guid-mask": "mask_guid",
    }
    flt = vscp.vscpEventFilter()
    for key, value in values.items():
        name = names.get(key, key)
        if name in ("filter_guid", "mask_guid"):
            guid = parse_guid(value)
            target = getattr(flt, name)
            for i in range(16):
                target[i] = guid[i]
        elif name in ("filter_priority", "mask_priority", "filter_class", "mask_class",
                      "filter_type", "mask_type"):
            setattr(flt, name, int(value, 0) if isinstance(value, str) else int(value))
        elif key in names or name in names.values():
            continue
        else:
            raise ValueError("Unknown filter setting: " + str(key))
    return flt


def filter_matches(flt, event):
    """Return True if an event passes a filter (as vscp_doLevel2Filter)."""
    if flt is None:
        return True
    if (~(flt.filter_class ^ event.vscpclass) | ~flt.mask_class) & 0xFFFF != 0xFFFF:
        return False
    if (~(flt.filter_type ^ event.vscptype) | ~flt.mask_type) & 0xFFFF != 0xFFFF:
        return False
    for i in range(16):
        if (~(flt.filter_guid[i] ^ event.guid[i]) | ~flt.mask_guid[i]) & 0xFF != 0xFF:
            return False
    if (~(flt.filter_priority ^ event_priority(event)) | ~flt.mask_priority) & 0xFF != 0xFF:
        return False
    return True
