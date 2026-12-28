# FILE: udp.py
#
# VSCP UDP client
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

"""VSCP over UDP."""

from .datagram import DatagramClient

VSCP_DEFAULT_UDP_PORT = 33333


class UdpClient(DatagramClient):
    """Send and receive VSCP events over UDP (IPv4 or IPv6).

    The default destination is the broadcast address 255.255.255.255 on port
    33333, as for vscpClientUdp. See DatagramClient for the arguments.

    Example::

        from vscpudp import UdpClient, new_event

        with UdpClient("192.168.1.255", encryption="aes128",
                       key="A4A86F7D7E119BA3F0CD06881E371B98") as client:
            client.send(new_event(vscp_class=10, vscp_type=6,
                                  data=[0x89, 0x02, 0x00, 0xE6]))
            event = client.receive(timeout=5)
    """

    _multicast = False
    _default_host = "255.255.255.255"
    _default_port = VSCP_DEFAULT_UDP_PORT

    def __init__(self, host="255.255.255.255", port=VSCP_DEFAULT_UDP_PORT, **kwargs):
        super(UdpClient, self).__init__(host, port, **kwargs)
