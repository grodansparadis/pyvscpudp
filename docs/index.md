---
layout: default
title: pyvscpudp - VSCP over UDP for Python
---

# pyvscpudp

Send and receive [VSCP](https://www.vscp.org) events over UDP from Python.

The package uses the same frames and security as the VSCP C++ UDP client
(`vscpClientUdp` in the [vscp](https://github.com/grodansparadis/vscp)
repository), the [vscpl2drv-udp](https://github.com/grodansparadis/vscpl2drv-udp)
driver and VSCP firmware:

- Event frames with a nanosecond Unix timestamp (packet type 1). Frames of
  the original format (packet type 0) are received too.
- AES-128, AES-192 and AES-256 encryption.
- HMAC authenticated frames, which protect against changed and forged frames.
- IPv4 and IPv6, unicast and broadcast.
- A receive filter, a receive queue and an event callback.

It has been tested against `vscp-udp-peer` built from vscpl2drv-udp with
vscp b77097bc: events go both ways, plain, AES-128/256 and AES+HMAC.

## Install

```bash
pip install pyvscpudp
```

Python 3.8 or later. It installs [pyvscp](https://github.com/grodansparadis/pyvscp)
(the event classes) and [pycryptodome](https://pypi.org/project/pycryptodome/)
(AES).

## Quick start

```python
from vscpudp import UdpClient, new_event

# Sends to 192.168.1.255:33333 and receives on port 33333
with UdpClient("192.168.1.255") as client:
    # CLASS1.MEASUREMENT, TYPE=6 temperature
    client.send(new_event(vscp_class=10, vscp_type=6,
                          guid="FF:FF:FF:FF:FF:FF:FF:FE:00:26:55:CA:00:06:00:01",
                          data=[0x89, 0x02, 0x00, 0xE6]))
    event = client.receive(timeout=5)     # None if nothing came in 5 s
    if event:
        print(event.vscpclass, event.vscptype, bytes(event.data[:event.sizedata]))
```

## Events

Events are `vscp.vscpEventEx` objects from pyvscp. Create one with
`new_event()`:

```python
new_event(head=0, vscp_class=0, vscp_type=0, guid=None, data=b"",
          timestamp_ns=None, obid=0)
```

- `guid` is a string (`"FF:FF:...:01"`, the compact `"::01"` form, or `"-"`
  for all zero) or 16 bytes.
- `data` is up to 512 bytes (bytes or a list of numbers).
- `timestamp_ns` is the time in nanoseconds since 1970-01-01 UTC. The
  default is now.

Received events have the time in the date fields (`year`, `month`, `day`,
`hour`, `minute`, `second`) plus `timestamp`, the microseconds within the
second. `event_timestamp_ns(event)` gives the time as nanoseconds. The time
is kept to the microsecond: the nanoseconds below that are lost, because
pyvscp 0.3 events hold microseconds.

The priority is bits 5-7 of `head` (0 highest, 7 lowest).

## UdpClient

```python
UdpClient(host="255.255.255.255", port=33333, interface=None,
          encryption=0, key=None, hmac_key=None, require_encryption=False,
          filter=None, bind_port=None)
```

| Argument | Meaning |
| --- | --- |
| `host`, `port` | Where events are sent. A broadcast address, a unicast address or an IPv6 address (`"fe80::1%eth0"`). |
| `interface` | Network interface to use: a name (`"eth0"`), an IPv6 interface index or, for IPv4, the interface's address. Needed for link-local IPv6 addresses. |
| `encryption` | `0`/`"none"`, `1`/`"aes128"`, `2`/`"aes192"` or `3`/`"aes256"`. |
| `key` | The AES key as hex (32, 48 or 64 digits) or bytes. Without a key the VSCP default key is used, as in the C++ client. Use your own key. |
| `hmac_key` | 32-byte HMAC key (64 hex digits). Turns on authenticated frames. Needs AES and an explicit `key` that differs from it. |
| `require_encryption` | Without HMAC: drop frames that are not encrypted with the configured algorithm. By default plain frames are accepted too. |
| `filter` | Receive filter, see below. |
| `bind_port` | The local port to receive on, if not `port`. `0` lets the system choose (useful for a sender on the same host as a receiver). |

The socket is bound to `port` on all addresses (with `SO_REUSEADDR`), so the
client receives what is sent to that port and sends from it, as the C++
client does.

Methods:

| Method | Description |
| --- | --- |
| `connect()` | Open the socket and start the receive thread. |
| `disconnect()` / `close()` | Stop and close. |
| `is_connected()` | True while open. |
| `send(event)` | Send an event. Raises `DatagramError` on failure. |
| `receive(timeout=None)` | The next received event, or `None` after `timeout` seconds (`None` waits for ever, `0` does not wait). |
| `count()` | Events waiting in the receive queue (at most 2000; more are dropped and counted in `dropped`). |
| `clear()` | Empty the receive queue. |
| `set_filter(filter)` | Change the receive filter. |
| `on_event` | Set to a function `f(event)` to get events in the receive thread instead of the queue. |
| `UdpClient.from_config(config)` | Create a client from the JSON configuration of the C++ client (a dict or a JSON string), see below. |

The client is a context manager: `with UdpClient(...) as client:` connects
and disconnects.

### Configuration from JSON

`from_config()` takes the keys of the C++ client's configuration (the one
VSCP Works and other VSCP tools use):

```json
{
  "ip": "udp://192.168.1.255:33333",
  "interface": "eth0",
  "encryption": 1,
  "key": "A4A86F7D7E119BA3F0CD06881E371B98",
  "hmac-key": "",
  "require-encryption": false,
  "class-filter": 10, "class-mask": 65535
}
```

`ip` may be `udp://host:port`, `host:port`, `[ipv6]:port` or just a host;
`port` overrides the port. An empty `hmac-key` turns HMAC off.

## Receive filter

The filter works as `vscp_doLevel2Filter()`: an event passes when the
bits set in each mask are the same in the event and the filter. A zero mask
lets everything through. Give a `vscp.vscpEventFilter`, or a dict with the
configuration keys:

```python
client.set_filter({"class-filter": 10, "class-mask": 0xFFFF,      # only class 10
                   "priority-filter": 0, "priority-mask": 0,
                   "guid-filter": "FF:FF:FF:FF:FF:FF:FF:FE:00:00:00:00:00:00:00:00",
                   "guid-mask":   "FF:FF:FF:FF:FF:FF:FF:FF:00:00:00:00:00:00:00:00"})
```

`make_filter()` creates a `vscp.vscpEventFilter` from the same keys or from
the field names (`filter_class=10, mask_class=0xFFFF`).

## Security

| Setting | Sent | Accepted |
| --- | --- | --- |
| no encryption | plain frames | plain and AES frames (the algorithm is in the frame) |
| `encryption` + `key` | AES-CBC frames | plain and AES frames |
| + `require_encryption` | AES-CBC frames | only frames with the configured algorithm |
| + `hmac_key` | authenticated frames | only authenticated frames with the configured algorithm and keys |

AES without HMAC hides the content, but a changed or replayed frame is not
detected. Use `hmac_key` when that matters. The two keys must be different;
share them with the other nodes in a safe way.

## Frame format

The `vscpudp.frame` module builds and reads frames, if you need them
without a socket (`frame.pack(event, encryption, key, hmac_key)` and
`frame.unpack(datagram, encryption, key, hmac_key)`).

Plain frame:

| Bytes | Content |
| --- | --- |
| 0 | packet type (high nibble, 1) and encryption (low nibble) |
| 1-2 | head; bits 8-9 = 01 (frame version 1) |
| 3-10 | time in nanoseconds since the Unix epoch |
| 11-13 | reserved (0) |
| 14-15 | class |
| 16-17 | type |
| 18-33 | GUID |
| 34-35 | data size |
| 36- | data |
| last 2 | CRC-CCITT (polynomial 0x1021, start 0xFFFF) of bytes 1 to the end of the data |

All numbers are big endian. In packet type 0 bytes 3-6 hold a microsecond
timestamp and bytes 7-13 the year (2 bytes), month, day, hour, minute and
second.

AES frame: byte 0, then bytes 1- of the frame AES-CBC encrypted with
PKCS#7 padding, then the 16-byte IV.

Authenticated frame: `0x55`, a 16-bit word with version 1 in the top three
bits and the length of the rest below, the AES frame, and a 16-byte tag:
the first half of HMAC-SHA256 over everything before it.

## Logging

Dropped frames (bad CRC, wrong key, failed authentication, filtered) are
logged at debug level on the `vscpudp.datagram` logger:

```python
import logging
logging.basicConfig(level=logging.DEBUG)
```

## Tests

```bash
pip install pytest
pytest
```

The tests against the C++ peer run when it is given:

```bash
VSCP_PEER=/path/to/vscpl2drv-udp/build/vscp-udp-peer pytest tests/test_interop.py
```

## Links

- [Source code](https://github.com/grodansparadis/pyvscpudp)
- [Changes](https://github.com/grodansparadis/pyvscpudp/blob/main/README_CHANGES.md)
- [pyvscpmulticast](https://grodansparadis.github.io/pyvscpmulticast/), the same for multicast
- [VSCP over UDP in the specification](https://grodansparadis.github.io/vscp-doc-spec/#/vscp_over_udp)
- [VSCP project](https://www.vscp.org)
