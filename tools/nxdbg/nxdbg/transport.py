"""Byte pipes to the console: USB (the real thing) or TCP (the fake console)."""

import socket

VID = 0x057E
PID = 0x3000  # libnx usbComms default; Goldleaf, DBI etc. use it too


class TransportError(Exception):
    pass


class UsbTransport:
    # A multiple of the bulk packet size, so a read never ends mid-packet.
    CHUNK = 1 << 20

    def __init__(self, vid=VID, pid=PID):
        try:
            import usb.core
            import usb.util
        except ImportError as e:
            raise TransportError("pyusb is not installed: pip install pyusb") from e
        self._usb = usb
        backend = None
        try:
            # On Windows, libusb-package ships the libusb DLL that pyusb
            # cannot find on its own.
            import libusb_package
            backend = libusb_package.get_libusb1_backend()
        except ImportError:
            pass
        dev = usb.core.find(idVendor=vid, idProduct=pid, backend=backend)
        if dev is None:
            raise TransportError(
                "no Switch found on USB (%04x:%04x). Is the console connected by USB-C, "
                "is nxdbg installed and the console rebooted, and is no other USB tool "
                "(DBI, Goldleaf, usb-botbase) running on it?" % (vid, pid))
        try:
            dev.set_configuration()
        except usb.core.USBError:
            pass  # already configured
        cfg = dev.get_active_configuration()
        intf = cfg[(0, 0)]
        ENDPOINT_IN, ENDPOINT_OUT = usb.util.ENDPOINT_IN, usb.util.ENDPOINT_OUT
        self.ep_out = usb.util.find_descriptor(
            intf, custom_match=lambda e: usb.util.endpoint_direction(e.bEndpointAddress) == ENDPOINT_OUT)
        self.ep_in = usb.util.find_descriptor(
            intf, custom_match=lambda e: usb.util.endpoint_direction(e.bEndpointAddress) == ENDPOINT_IN)
        if self.ep_out is None or self.ep_in is None:
            raise TransportError("unexpected USB interface layout")
        self.dev = dev
        self.description = "usb %04x:%04x bus %s addr %s" % (vid, pid, dev.bus, dev.address)

    def write(self, data, timeout_ms):
        try:
            done = 0
            while done < len(data):
                done += self.ep_out.write(data[done:], timeout=timeout_ms)
        except self._usb.core.USBError as e:
            raise TransportError("USB write failed: %s" % e) from e

    def read_exact(self, n, timeout_ms):
        out = bytearray()
        try:
            while len(out) < n:
                want = min(n - len(out), self.CHUNK)
                out += self.ep_in.read(want, timeout=timeout_ms)
        except self._usb.core.USBError as e:
            raise TransportError("USB read failed: %s" % e) from e
        return bytes(out)

    def drain(self):
        """Throw away whatever the console still has queued for us."""
        for _ in range(64):
            try:
                self.ep_in.read(self.CHUNK, timeout=100)
            except self._usb.core.USBError:
                return

    def close(self):
        self._usb.util.dispose_resources(self.dev)


class TcpTransport:
    """For the fake console (nxdbg fake) and tests."""

    def __init__(self, host, port):
        self.sock = socket.create_connection((host, port), timeout=10)
        self.description = "tcp %s:%d" % (host, port)

    def write(self, data, timeout_ms):
        self.sock.settimeout(timeout_ms / 1000)
        try:
            self.sock.sendall(data)
        except OSError as e:
            raise TransportError("TCP write failed: %s" % e) from e

    def read_exact(self, n, timeout_ms):
        self.sock.settimeout(timeout_ms / 1000)
        out = bytearray()
        try:
            while len(out) < n:
                chunk = self.sock.recv(n - len(out))
                if not chunk:
                    raise TransportError("connection closed")
                out += chunk
        except OSError as e:
            raise TransportError("TCP read failed: %s" % e) from e
        return bytes(out)

    def drain(self):
        self.sock.settimeout(0.1)
        try:
            while self.sock.recv(65536):
                pass
        except OSError:
            pass

    def close(self):
        self.sock.close()


def open_transport(spec=None):
    """spec: None/'usb' for the console, or 'tcp://host:port' for a fake."""
    if not spec or spec == "usb":
        return UsbTransport()
    if spec.startswith("tcp://"):
        host, _, port = spec[6:].rpartition(":")
        return TcpTransport(host or "127.0.0.1", int(port))
    raise ValueError("unknown transport %r (use usb or tcp://host:port)" % spec)
