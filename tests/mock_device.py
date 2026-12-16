"""Mock BACnet device for end-to-end testing.

Answers Who-Is, ReadProperty, and ReadPropertyMultiple (including
propertyArrayIndex batches), and counts the round trips it served so tests can
assert on exchange cost rather than only on correctness.

`rpm_mode` controls how the device handles ReadPropertyMultiple:
    "full"        answer everything, including array-index batches
    "reject"      reply Error to every RPM (the Tracer Ensemble behavior)
    "no_arrays"   answer plain RPM but reject requests carrying array indices
                  (a stack that implements RPM but not propertyArrayIndex)
"""
import socket
import struct
import threading
import time

from hvac_scanner import codec
from hvac_scanner.constants import BACNET_OBJ_TYPES


def _bvlc(payload, fn=0x0A):
    return struct.pack('!BBH', 0x81, fn, 4 + len(payload)) + payload


def _cs(text):
    b = b'\x00' + text.encode()
    return bytes([0x75, len(b)]) + b


class MockBACnetDevice:
    def __init__(self, instance=1234, n_objects=200, vendor_id=2,
                 model='Tracer SC+', max_apdu=1476, rpm_mode='full',
                 host='127.0.0.1', patch_port=True, drop_rpm=(), drop_rp=(),
                 delay=0.0):
        self.instance = instance
        # ReadPropertyMultiple requests to ignore, by their number (1 = the
        # first): a lossy link or a controller busy for a moment.
        self.drop_rpm = set(drop_rpm)
        # Property ids whose first plain ReadProperty is ignored the same way.
        self.drop_rp = set(drop_rp)
        # Seconds to wait before answering each confirmed request: a slow
        # controller, for the per-device time limit.
        self.delay = delay
        self.rp_props: list[int] = []  # property id of every ReadProperty, in order
        self.rpm_requests = 0
        self.vendor_id = vendor_id
        self.model = model
        self.max_apdu = max_apdu
        self.rpm_mode = rpm_mode
        self.exchanges = 0            # request packets served
        self.rpm_batches = 0          # array-index RPM requests served
        self.single_reads = 0         # plain ReadProperty requests served
        self.multi_object_batches = 0  # RPM requests carrying >1 object
        self.largest_request_apdu = 0  # biggest confirmed-request APDU received
        self.aborts = 0               # replies too big for max_apdu, aborted

        # Contiguous type blocks, the way real controllers enumerate
        self.objects = []
        blocks = [('Analog Input', 0.58), ('Analog Output', 0.08),
                  ('Analog Value', 0.16), ('Binary Input', 0.09),
                  ('Binary Output', 0.05), ('Multi-State Value', 0.04)]
        for name, share in blocks:
            for i in range(max(1, round(n_objects * share))):
                self.objects.append((name, i))
        # Rounding can land just under the target; pad so the device really
        # holds n_objects and a test asserting full coverage means something.
        while len(self.objects) < n_objects:
            self.objects.append(('Analog Value', len(self.objects)))
        self.objects = self.objects[:n_objects]

        self.dev_props = {
            77: _cs('Mock Controller'), 121: _cs('The Trane Company'),
            70: _cs(model), 44: _cs('5.20'), 12: _cs('5.20'),
            28: _cs('mock device'), 98: bytes([0x21, 0x01]),
            139: bytes([0x21, 0x0F]),
            120: bytes([0x21, vendor_id]), 62: bytes([0x22]) + max_apdu.to_bytes(2, 'big'),
            107: bytes([0x91, 0x03]),
        }
        # Bind an ephemeral port, not 47808. Hardcoding the BACnet port makes
        # the suite fail on any machine already running a BACnet tool — which
        # is most machines this project gets developed on — and risks flakiness
        # wherever the port is briefly held. Callers point the client at
        # `self.port`.
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind((host, 0))
        self.port = self._sock.getsockname()[1]
        # Whether entering this device retargets the scanner at it. A device
        # sitting behind a mock BBMD must NOT: the scanner has to keep talking
        # to the BBMD, which relays. Two mocks both grabbing the global would
        # silently make the innermost `with` win.
        self.patch_port = patch_port
        self._stop = False
        self._thread = threading.Thread(target=self._serve, daemon=True)

    # -- lifecycle ---------------------------------------------------------

    def __enter__(self):
        # Point the client's destination at this mock for the duration. The
        # scanner sends to hvac_scanner.bacnet.BACNET_PORT; the mock is on an
        # ephemeral port so it never fights a real BACnet service for 47808.
        import hvac_scanner.bacnet as _b
        self._saved_port = _b.BACNET_PORT
        if self.patch_port:
            _b.BACNET_PORT = self.port
        self._thread.start()
        return self

    def __exit__(self, *a):
        import hvac_scanner.bacnet as _b
        if self.patch_port:
            _b.BACNET_PORT = self._saved_port
        self._stop = True
        self._sock.close()

    # -- encoding helpers --------------------------------------------------

    def _obj_id_value(self, idx):
        """Application-tagged object identifier for objectList[idx] (1-based)."""
        if not 1 <= idx <= len(self.objects):
            return None
        t, i = self.objects[idx - 1]
        return bytes([0xC4]) + codec.encode_object_id(t, i)

    def _point_prop(self, otype, oinst, prop):
        name = BACNET_OBJ_TYPES.get(otype, '?')
        if prop == 85:
            if name.startswith('Binary'):
                return bytes([0x91, 0x01])
            if name.startswith('Multi'):
                return bytes([0x21, 0x02])
            return bytes([0x44]) + struct.pack('!f', 72.5)
        if prop == 77:
            return _cs('%s-%d' % (name, oinst))
        if prop == 117:
            return bytes([0x91, 64])
        if prop == 28:
            return _cs('mock point')
        return None

    def _prop_value(self, otype, oinst, prop, array_index):
        if otype == 8:
            if prop == 75:
                # Answered at its own instance and at the wildcard 4194303,
                # as unicast discovery asks it.
                return bytes([0xC4]) + struct.pack('!I', (8 << 22) | self.instance)
            if prop == 76:
                if array_index == 0:
                    return bytes([0x21, len(self.objects)]) if len(self.objects) < 256 \
                        else bytes([0x22, (len(self.objects) >> 8) & 0xFF,
                                    len(self.objects) & 0xFF])
                if array_index is not None:
                    return self._obj_id_value(array_index)
                return None
            return self.dev_props.get(prop)
        return self._point_prop(otype, oinst, prop)

    # -- server ------------------------------------------------------------

    def handle_forwarded(self, data, reply_to):
        """Answer a Forwarded-NPDU relayed by a BBMD.

        The originating device's 6-byte B/IP address sits between the BVLC
        header and the NPDU, so the Who-Is APDU is 6 bytes further in than in a
        direct broadcast. The reply goes straight to the scanner rather than
        back through the BBMD, which is how a real deployment behaves.
        """
        self.exchanges += 1
        if len(data) >= 18 and data[16] == 0x10 and data[17] == 0x08:
            oid = struct.pack('!I', (8 << 22) | self.instance)
            iam = (bytes([0x10, 0x00, 0xC4]) + oid
                   + bytes([0x22, (self.max_apdu >> 8) & 0xFF, self.max_apdu & 0xFF])
                   + bytes([0x91, 0x03])
                   + bytes([0x21, self.vendor_id]))
            self._sock.sendto(_bvlc(bytes([0x01, 0x00]) + iam, 0x0B), reply_to)

    def _serve(self):
        while not self._stop:
            try:
                data, addr = self._sock.recvfrom(4096)
            except OSError:
                return
            self.exchanges += 1
            try:
                self._handle(data, addr)
            except Exception:
                pass

    def _handle(self, data, addr):
        if len(data) >= 4 and data[1] in (0x02, 0x06):
            # Read-BDT / Read-FDT: not a BBMD, so a NAK (Annex J.4).
            nak = 0x0020 if data[1] == 0x02 else 0x0040
            self._sock.sendto(struct.pack('!BBHH', 0x81, 0x00, 6, nak), addr)
            return
        if len(data) >= 12 and data[10:12] == b'\x10\x08':
            oid = struct.pack('!I', (8 << 22) | self.instance)
            iam =(bytes([0x10, 0x00, 0xC4]) + oid
                   + bytes([0x22, (self.max_apdu >> 8) & 0xFF, self.max_apdu & 0xFF])
                   + bytes([0x91, 0x03])
                   + bytes([0x21, self.vendor_id]))
            self._sock.sendto(_bvlc(b'\x01\x00' + iam, 0x0B), addr)
            return

        inv = codec._extract_invoke_id(data, requests=True)
        if inv is None or len(data) < 11:
            return
        self.largest_request_apdu = max(self.largest_request_apdu, len(data) - 6)
        svc = data[9]
        if self.delay:
            time.sleep(self.delay)

        if svc == 0x0C:
            self.single_reads += 1
            self.rp_props.append(data[16])
            if data[16] in self.drop_rp:
                self.drop_rp.discard(data[16])
                return
            self._handle_rp(data, inv, addr)
        elif svc == 0x0E:
            self.rpm_requests += 1
            if self.rpm_requests in self.drop_rpm:
                return
            self._handle_rpm(data, inv, addr)

    def _handle_rp(self, data, inv, addr):
        raw = struct.unpack('!I', data[11:15])[0]
        otype, oinst = (raw >> 22) & 0x3FF, raw & 0x3FFFFF
        prop = data[16]
        ai = data[18] if len(data) > 18 and data[17] == 0x29 else None
        if ai is None and len(data) > 19 and data[17] == 0x2A:
            ai = struct.unpack('!H', data[18:20])[0]
        val = self._prop_value(otype, oinst, prop, ai)
        if val is None:
            # A real device answers an Error (unknown property, invalid
            # array index) rather than staying silent.
            self._error(inv, 0x0C, addr)
            return
        ack = (bytes([0x30, inv, 0x0C, 0x0C])
               + codec.encode_object_id(otype, oinst)
               + bytes([0x19, prop])
               + (codec.encode_context_unsigned(2, ai) if ai is not None else b'')
               + bytes([0x3E]) + val + bytes([0x3F]))
        self._sock.sendto(_bvlc(b'\x01\x00' + ack), addr)

    def _error(self, inv, service, addr):
        self._sock.sendto(_bvlc(b'\x01\x00' + bytes([0x50, inv, service, 0x09])), addr)

    def _handle_rpm(self, data, inv, addr):
        if self.rpm_mode == 'reject':
            self._error(inv, 0x0E, addr)
            return

        # listOfReadAccessSpecifications — a request may carry MANY objects,
        # each with its own property list. A mock that only parsed the first
        # one would make batched reads look broken when they are not.
        # BVLC(4) + NPDU(2) + APDU header(4) = 10, where ctx tag 0x0C begins.
        idx = 10
        specs = []
        while idx < len(data):
            if data[idx] != 0x0C:
                break
            raw = struct.unpack('!I', data[idx + 1:idx + 5])[0]
            otype, oinst = (raw >> 22) & 0x3FF, raw & 0x3FFFFF
            idx += 5
            if idx >= len(data) or data[idx] != 0x1E:
                break
            idx += 1
            refs = []
            while idx < len(data) and data[idx] != 0x1F:
                tag = data[idx]
                if (tag & 0xF8) != 0x08:              # ctx0 propertyIdentifier
                    break
                n = tag & 0x07
                prop = int.from_bytes(data[idx + 1:idx + 1 + n], 'big')
                idx += 1 + n
                ai = None
                # ctx1 propertyArrayIndex. The length nibble must be excluded
                # from 6/7: closing tag 1 is 0x1F, which also satisfies
                # `& 0xF8 == 0x18` and would otherwise be read as an 7-byte
                # array index, swallowing the next object in the list.
                if (idx < len(data) and (data[idx] & 0xF8) == 0x18
                        and (data[idx] & 0x07) not in (6, 7)):
                    m = data[idx] & 0x07
                    ai = int.from_bytes(data[idx + 1:idx + 1 + m], 'big')
                    idx += 1 + m
                refs.append((prop, ai))
            if idx < len(data) and data[idx] == 0x1F:
                idx += 1
            specs.append((otype, oinst, refs))

        if not specs:
            self._error(inv, 0x0E, addr)
            return

        has_arrays = any(ai is not None for _o, _i, refs in specs for _p, ai in refs)
        if self.rpm_mode == 'no_arrays' and has_arrays:
            self._error(inv, 0x0E, addr)
            return
        if has_arrays:
            self.rpm_batches += 1
        if len(specs) > 1:
            self.multi_object_batches += 1

        body = bytearray()
        for otype, oinst, refs in specs:
            body += bytes([0x0C]) + codec.encode_object_id(otype, oinst)
            body += bytes([0x1E])
            for prop, ai in refs:
                val = self._prop_value(otype, oinst, prop, ai)
                body += codec.encode_context_unsigned(2, prop)
                if ai is not None:
                    body += codec.encode_context_unsigned(3, ai)
                if val is None:
                    body += bytes([0x5E, 0x91, 0x02, 0x91, 0x20, 0x5F])  # access error
                else:
                    body += bytes([0x4E]) + val + bytes([0x4F])
            body += bytes([0x1F])
        ack = bytes([0x30, inv, 0x0E]) + bytes(body)
        if len(ack) > self.max_apdu:
            # Too big for one APDU, and the request did not accept a
            # segmented reply: a real device aborts (segmentation not
            # supported, or buffer overflow).
            self.aborts += 1
            self._sock.sendto(_bvlc(b'\x01\x00' + bytes([0x71, inv, 0x04])), addr)
            return
        self._sock.sendto(_bvlc(b'\x01\x00' + ack), addr)
