# pyvscpudp

**Documentation:** <https://grodansparadis.github.io/pyvscpudp/>

Send and receive [VSCP](https://www.vscp.org) events over UDP from Python, compatible with the VSCP C++ UDP client, the [vscpl2drv-udp](https://github.com/grodansparadis/vscpl2drv-udp) driver and VSCP firmware: nanosecond event frames, AES-128/192/256, HMAC authenticated frames, IPv4 and IPv6.

## Install

```bash
pip install pyvscpudp
```

Python 3.8 or later.

## Example

```python
from vscpudp import UdpClient, new_event

with UdpClient("192.168.1.255") as client:
    # CLASS1.MEASUREMENT, TYPE=6 temperature
    client.send(new_event(vscp_class=10, vscp_type=6, data=[0x89, 0x02, 0x00, 0xE6]))
    event = client.receive(timeout=5)
    if event:
        print(event.vscpclass, event.vscptype, bytes(event.data[:event.sizedata]))
```

The [documentation](https://grodansparadis.github.io/pyvscpudp/) describes all
settings, the security options and the message format.

## Tests

```bash
pip install pytest
pytest
```

## License

MIT, see [LICENSE](LICENSE). Part of the [VSCP project](https://www.vscp.org).
