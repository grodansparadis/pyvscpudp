# FILE: datagram.py
#
# Datagram (UDP and multicast) client shared by pyvscpudp and pyvscpmulticast.
# The same file is in both packages. Keep the copies equal.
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

"""A VSCP datagram client: sends and receives events over UDP or multicast.

It works like vscpClientUdp and vscpClientMulticast in the vscp repository
(vscp-client-datagram.h): one socket, bound to the port of the destination,
that sends to the destination and receives on that port. IPv4 and IPv6 work.
"""

import collections
import ipaddress
import json
import logging
import socket
import struct
import sys
import threading
import time

from . import _common
from . import frame as _frame

log = logging.getLogger(__name__)

MAX_QUEUED_EVENTS = 2000


class DatagramError(Exception):
    """A datagram client could not be configured, opened or used."""


def parse_endpoint(text, port):
    """Split ``host``, ``host:port``, ``[ipv6]:port`` or ``udp://...``.

    Returns (host, port). ``port`` is the default port.
    """
    value = text.strip()
    uri = value.startswith("udp://")
    if uri:
        value = value[6:]
    if not value or any(c in value for c in " \t\r\n/?#"):
        raise DatagramError("Invalid destination: " + text)
    if value.startswith("["):
        end = value.find("]")
        if end <= 1:
            raise DatagramError("Invalid destination: " + text)
        host = value[1:end]
        if uri:
            host = host.replace("%25", "%", 1)
        rest = value[end + 1:]
        if rest:
            if not rest.startswith(":"):
                raise DatagramError("Invalid destination: " + text)
            port = _port(rest[1:])
        try:
            ipaddress.IPv6Address(host.split("%", 1)[0])
        except ValueError:
            raise DatagramError("Invalid IPv6 address: " + host)
        return host, port
    if value.count(":") == 1:
        host, number = value.split(":")
        return host, _port(number)
    if value.count(":") > 1:
        # A bare IPv6 address without a port
        try:
            ipaddress.IPv6Address(value.split("%", 1)[0])
        except ValueError:
            raise DatagramError("Invalid destination: " + text)
    return value, port


def _port(value):
    try:
        number = int(value, 0) if isinstance(value, str) else int(value)
    except ValueError:
        raise DatagramError("Invalid port: {}".format(value))
    if not 0 < number <= 65535:
        raise DatagramError("Invalid port: {}".format(value))
    return number


def _ipv4_interface_address(interface):
    """Return the IPv4 address (packed) of an interface name or address."""
    if not interface:
        return socket.inet_aton("0.0.0.0")
    try:
        return socket.inet_aton(str(ipaddress.IPv4Address(interface)))
    except ValueError:
        pass
    if sys.platform.startswith("linux"):
        import fcntl
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            request = struct.pack("256s", interface.encode()[:15])
            reply = fcntl.ioctl(probe.fileno(), 0x8915, request)  # SIOCGIFADDR
            return reply[20:24]
        except OSError:
            raise DatagramError("Interface {} has no IPv4 address".format(interface))
        finally:
            probe.close()
    raise DatagramError("Give the IPv4 interface as its address on this platform")


def _interface_index(interface):
    if not interface:
        return 0
    if isinstance(interface, int) or str(interface).isdigit():
        return int(interface)
    try:
        return socket.if_nametoindex(interface)
    except OSError:
        raise DatagramError("Unknown network interface: {}".format(interface))


class DatagramClient(object):
    """Send and receive VSCP events as datagrams.

    Arguments (all optional):

    host, port
        Destination. The socket is bound to the same port (or
        ``bind_port``) and receives events sent to it.
    interface
        Network interface: a name (``eth0``), an IPv6 interface index or,
        for IPv4, the address of the interface.
    encryption
        0/none, 1/aes128, 2/aes192 or 3/aes256.
    key
        AES key as hex string or bytes (16, 24 or 32 bytes). Without a key
        the VSCP default key is used for legacy AES frames.
    hmac_key
        32-byte HMAC key (hex string or bytes). Turns on authenticated
        frames: only authenticated frames with the configured algorithm are
        sent and accepted. Needs an explicit AES key that differs from it.
    require_encryption
        Without HMAC: only accept frames encrypted with the configured
        algorithm. Plain frames are accepted by default.
    filter
        A vscp.vscpEventFilter or a dict (see _common.make_filter).
    bind_port
        Local port to receive on, if not the destination port. 0 lets the
        system choose one.
    """

    _multicast = False
    _default_host = "255.255.255.255"
    _default_port = 33333

    def __init__(self, host, port, interface=None, encryption=0, key=None,
                 hmac_key=None, require_encryption=False, filter=None,
                 bind_port=None, ttl=1, loopback=False):
        self.host = host
        self.port = _port(port)
        self.interface = interface
        self.encryption = _frame.encryption_from(encryption)
        self.key = _frame.key_from(key)
        self.hmac_key = _frame.key_from(hmac_key)
        self.require_encryption = bool(require_encryption)
        self.bind_port = None if bind_port is None else int(bind_port)
        self.ttl = int(ttl)
        self.loopback = bool(loopback)
        self.filter = filter if not isinstance(filter, dict) else _common.make_filter(filter)
        self.on_event = None
        self._check_security()
        self._sock = None
        self._destination = None
        self._thread = None
        self._running = threading.Event()
        self._queue = collections.deque()
        self._ready = threading.Condition()
        self._send_lock = threading.Lock()
        self.dropped = 0

    # -- configuration -----------------------------------------------------

    def _check_security(self):
        if self.key is not None and self.encryption and \
                len(self.key) != _frame.KEY_LENGTHS[self.encryption]:
            raise DatagramError("The key does not fit the encryption algorithm")
        if self.hmac_key is not None:
            if self.key is None:
                raise DatagramError("Authenticated frames need an explicitly configured AES key")
            try:
                _frame.check_authentication_keys(self.encryption, self.key, self.hmac_key)
            except _frame.FrameError as error:
                raise DatagramError(str(error))
        if self.require_encryption and (not self.encryption or self.key is None):
            raise DatagramError("require-encryption needs an AES algorithm and its key")

    @classmethod
    def _options_from_config(cls, config):
        if isinstance(config, str):
            config = json.loads(config)
        config = dict(config)
        options = {}
        host, port = cls._default_host, cls._default_port
        if "ip" in config:
            host, port = parse_endpoint(config.pop("ip"), port)
        if "port" in config:
            port = _port(config.pop("port"))
        options["host"], options["port"] = host, port
        for name, option in (("interface", "interface"), ("encryption", "encryption"),
                             ("key", "key"), ("hmac-key", "hmac_key"),
                             ("require-encryption", "require_encryption"),
                             ("ttl", "ttl"), ("bind-port", "bind_port"),
                             ("loopback", "loopback")):
            if name in config:
                options[option] = config.pop(name)
        padding = config.pop("padding", "pkcs7")
        if padding != "pkcs7":
            raise DatagramError("Invalid padding: {}".format(padding))
        filter_keys = [k for k in config if k.endswith("-filter") or k.endswith("-mask")]
        if filter_keys:
            options["filter"] = _common.make_filter({k: config.pop(k) for k in filter_keys})
        if options.get("hmac_key") == "":
            options["hmac_key"] = None
        return options

    @classmethod
    def from_config(cls, config):
        """Create a client from the JSON configuration of the C++ client.

        ``config`` is a dict or a JSON string with the keys ``ip``
        (``udp://host:port``), ``port``, ``interface``, ``encryption``,
        ``key``, ``hmac-key``, ``require-encryption``, the filter keys and,
        for multicast, ``ttl``. Unknown keys are ignored.
        """
        options = cls._options_from_config(config)
        return cls(options.pop("host"), options.pop("port"), **options)

    # -- connection --------------------------------------------------------

    def connect(self):
        """Open the socket and start receiving."""
        if self._sock is not None:
            return
        try:
            infos = socket.getaddrinfo(self.host, self.port, socket.AF_UNSPEC, socket.SOCK_DGRAM)
        except socket.gaierror as error:
            raise DatagramError("Cannot resolve {}: {}".format(self.host, error))
        family, _, _, _, destination = infos[0]
        sock = socket.socket(family, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        try:
            self._setup(sock, family, destination)
        except OSError as error:
            sock.close()
            raise DatagramError("Cannot open the socket: {}".format(error))
        except DatagramError:
            sock.close()
            raise
        sock.settimeout(0.1)
        self._sock = sock
        self._destination = destination
        self._running.set()
        self._thread = threading.Thread(target=self._receive_loop, name="vscp-datagram",
                                        daemon=True)
        self._thread.start()

    def _setup(self, sock, family, destination):
        local_port = self.port if self.bind_port is None else self.bind_port
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT") and not sys.platform.startswith(("linux", "win")):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        if family == socket.AF_INET:
            interface = _ipv4_interface_address(self.interface)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, interface)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            if self._multicast:
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, self.ttl)
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, int(self.loopback))
            sock.bind(("", local_port))
            if self._multicast:
                membership = socket.inet_aton(destination[0]) + interface
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, membership)
        else:
            index = _interface_index(self.interface) or destination[3]
            if destination[3] and index != destination[3]:
                raise DatagramError("IPv6 address scope conflicts with the configured interface")
            address = ipaddress.IPv6Address(destination[0].split("%", 1)[0])
            if not index and (address.is_link_local or
                              (address.is_multicast and (address.packed[1] & 0x0F) <= 2)):
                raise DatagramError("A network interface is needed for a scoped IPv6 destination")
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY,
                            0 if address.ipv4_mapped else 1)
            if index:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
            if self._multicast:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, self.ttl)
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_LOOP, int(self.loopback))
            sock.bind(("::", local_port, 0, 0))
            if self._multicast:
                membership = address.packed + struct.pack("@I", index)
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, membership)
            destination = (destination[0], destination[1], destination[2], index)
        self._resolved = destination

    def disconnect(self):
        """Stop receiving and close the socket. Queued events are kept."""
        self._running.clear()
        thread, self._thread = self._thread, None
        if thread is not None and thread is not threading.current_thread():
            thread.join(2)
        sock, self._sock = self._sock, None
        if sock is not None:
            sock.close()

    close = disconnect

    def is_connected(self):
        return self._sock is not None and self._running.is_set()

    @property
    def local_port(self):
        """The port the socket is bound to (None when not connected)."""
        return None if self._sock is None else self._sock.getsockname()[1]

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *exc):
        self.disconnect()

    # -- sending -----------------------------------------------------------

    def send(self, event):
        """Send a vscp.vscpEventEx to the destination."""
        if not self.is_connected():
            raise DatagramError("Not connected")
        try:
            datagram = _frame.pack(event, self.encryption, self.key, self.hmac_key)
        except _frame.FrameError as error:
            raise DatagramError(str(error))
        with self._send_lock:
            sent = self._sock.sendto(datagram, self._resolved)
        if sent != len(datagram):
            raise DatagramError("Sent {} of {} bytes".format(sent, len(datagram)))

    # -- receiving ---------------------------------------------------------

    def _receive_loop(self):
        while self._running.is_set():
            try:
                datagram = self._sock.recv(_frame.MAX_DATAGRAM + 1)
            except socket.timeout:
                continue
            except OSError as error:
                if self._running.is_set():
                    log.error("Datagram receive failed: %s", error)
                    self._running.clear()
                break
            self._handle(datagram)

    def _handle(self, datagram):
        try:
            event = _frame.unpack(datagram, self.encryption, self.key, self.hmac_key,
                                  self.require_encryption)
        except _frame.FrameError as error:
            log.debug("Datagram dropped: %s", error)
            return
        if not _common.filter_matches(self.filter, event):
            return
        callback = self.on_event
        if callback is not None:
            try:
                callback(event)
            except Exception:  # noqa: B902 - a callback must not stop receiving
                log.exception("Event callback failed")
            return
        with self._ready:
            if len(self._queue) >= MAX_QUEUED_EVENTS:
                self.dropped += 1
                log.warning("Receive queue full (%d events), event dropped", MAX_QUEUED_EVENTS)
                return
            self._queue.append(event)
            self._ready.notify()

    def receive(self, timeout=None):
        """Return the next received event, or None if none came in time.

        ``timeout`` is in seconds; None waits forever, 0 does not wait.
        Events go to ``on_event`` instead when it is set.
        """
        deadline = None if timeout is None else time.monotonic() + timeout
        with self._ready:
            while not self._queue:
                remaining = None if deadline is None else deadline - time.monotonic()
                if remaining is not None and remaining <= 0:
                    return None
                self._ready.wait(remaining)
            return self._queue.popleft()

    def count(self):
        """Number of received events waiting in the queue."""
        with self._ready:
            return len(self._queue)

    def clear(self):
        """Remove all received events from the queue."""
        with self._ready:
            self._queue.clear()

    def set_filter(self, flt):
        """Set the receive filter (vscp.vscpEventFilter, dict or None)."""
        self.filter = flt if not isinstance(flt, dict) else _common.make_filter(flt)
