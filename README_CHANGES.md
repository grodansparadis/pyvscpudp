# Changes in pyvscpudp

Every change that goes into a release is listed here, newest release first.
Add each change under **Unreleased** when it is made. When a release is
tagged, rename **Unreleased** to the version and date, and start a new
**Unreleased** section above it.

## Unreleased

- UdpClient: send and receive VSCP events over UDP with the frames of the current VSCP library (packet type 1 with a nanosecond Unix timestamp; packet type 0 is received too), AES-128/192/256 (PKCS#7, IV after the frame), HMAC authenticated frames, require-encryption, IPv4/IPv6, a receive filter, queue and callback, and configuration from the C++ client's JSON. Tested against vscp-udp-peer (vscpl2drv-udp, vscp b77097bc). The old udp.py could not run (it imported vscp.py and had an old frame layout)
- Packaging: version 1.0.0, Python 3.8 or later, depends on pyvscp, pycryptodome; the template sample package (which installed a `sample` command), its data file and the tests copied from pyvscp are removed, and pytest tests are added
- Docs: the README and the GitHub Pages manual (docs/index.md) describe the package
- Docs: link to the documentation at the top of the README
- Separated multicast code from pyvscp (2d23889)
- Initial commit (fe00611)

No release has been tagged yet.
