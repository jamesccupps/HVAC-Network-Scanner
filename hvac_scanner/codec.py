"""
Pure-function BACnet packet codec — no socket I/O.

Separating encode/decode from transport makes the parser testable against
captured packet bytes. The original scanner mixed the two, which is why
parser bugs were hard to notice.

Covers:
- BVLC header (Original-Unicast-NPDU, Original-Broadcast-NPDU)
- NPDU with optional DNET/DADR/SNET/SADR
- APDU: Who-Is, I-Am, ReadProperty, ReadProperty-ACK,
  ReadPropertyMultiple, ReadPropertyMultiple-ACK
- Application-tagged value decoding (all common types)
- Context-tagged value skipping (extended-length aware)

References:
- ASHRAE 135 Clauses 20-21 for APDU/property encoding
- ASHRAE 135 Annex J for BVLL/BVLC
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any, Optional

from .constants import BACNET_OBJ_TYPES, BACNET_BVLC_TYPE, PROP_IDS


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class IAmDevice:
    """Result of parsing an I-Am response."""
    ip: str
    port: int
    instance: int
    max_apdu: Optional[int] = None
    segmentation: Optional[str] = None
    vendor_id: Optional[int] = None
    source_network: Optional[int] = None
    source_address: Optional[str] = None
    # Arrived as a Forwarded-NPDU: a BBMD relayed it from another subnet.
    relayed: bool = False


@dataclass
class RpmEntry:
    """One property result inside a ReadPropertyMultiple-ACK.

    `array_index` is None unless the request asked for a specific element of
    an array property. It is what keeps objectList[1] distinct from
    objectList[2] when a single response carries a whole batch.
    """
    obj_type: Optional[int]
    obj_instance: Optional[int]
    prop_id: int
    array_index: Optional[int]
    value: Any
    raw: bytes = b''           # the encoded value; see decode_tagged


@dataclass
class ReadPropertyResult:
    """Decoded ReadProperty ACK."""
    obj_type: int
    obj_instance: int
    prop_id: int
    array_index: Optional[int]
    value: Any


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class BACnetParseError(ValueError):
    """Raised when a packet cannot be parsed. Wraps the underlying cause."""


# ---------------------------------------------------------------------------
# Tag helpers
# ---------------------------------------------------------------------------

def _read_tag(data: bytes, idx: int) -> tuple[int, int, int, int, int]:
    """Decode one BACnet tag header.

    Returns (tag_number, tag_class, length_or_value_type, value_start, next_tag_start).

    Handles:
      - tag numbers >= 15 (extended tag: second byte holds real number)
      - length >= 5 (extended length: additional bytes encode real length)
      - length == 6/7 (opening/closing tags — callers should special-case these)
    """
    if idx >= len(data):
        raise BACnetParseError(f"tag read past EOF at {idx}")

    tag_byte = data[idx]
    tag_class = (tag_byte >> 3) & 0x01  # 0=application, 1=context
    tag_num = (tag_byte >> 4) & 0x0F
    length = tag_byte & 0x07
    idx += 1

    # Extended tag number (tag field == 0xF)
    if tag_num == 0x0F:
        if idx >= len(data):
            raise BACnetParseError("extended tag num past EOF")
        tag_num = data[idx]
        idx += 1

    # Opening/closing tag — no value, caller decides what to do.
    # Only context tags carry these; for an application tag a L/V/T of 6 or 7
    # would be a plain length, but the standard requires lengths above 4 to
    # use the extended form, so 6/7 never appear on an application tag.
    if length in (6, 7):
        return tag_num, tag_class, length, idx, idx

    # Application-tagged Boolean (ASHRAE 135 20.2.3): the value lives in the
    # Length/Value/Type field and there are NO contents octets. Treating the
    # field as a length made a TRUE (0x11) swallow the following byte —
    # usually the closing tag of the enclosing construct. In a single-value
    # ReadProperty-ACK that was harmless luck (the stolen byte was the closing
    # tag and the loop ended anyway), but inside a ReadPropertyMultiple ACK it
    # ate the closing tag and every subsequent property of that object was
    # parsed as more values of the boolean one:
    #     {81: [True, '55', None, 21.5]}   instead of   {81: True, 85: 21.5}
    # Report the value via `length` but consume nothing.
    if tag_class == 0 and tag_num == 1:
        return tag_num, tag_class, length, idx, idx

    # Extended length
    if length == 5:
        if idx >= len(data):
            raise BACnetParseError("extended length byte past EOF")
        ext = data[idx]
        idx += 1
        if ext < 254:
            length = ext
        elif ext == 254:
            if idx + 2 > len(data):
                raise BACnetParseError("extended length u16 past EOF")
            length = struct.unpack('!H', data[idx:idx + 2])[0]
            idx += 2
        else:  # 255
            if idx + 4 > len(data):
                raise BACnetParseError("extended length u32 past EOF")
            length = struct.unpack('!I', data[idx:idx + 4])[0]
            idx += 4

    return tag_num, tag_class, length, idx, idx + length


def _is_opening(tag_class: int, length: int, vstart: int, nxt: int) -> bool:
    """Whether a `_read_tag` result is an opening tag.

    `_read_tag` reports an opening tag as length 6 and a closing tag as 7,
    which a context-tagged value of six or seven octets also reports — a
    B/IP MAC address is six. Only a real opening or closing tag has no
    contents, so that tells them apart.
    """
    return tag_class == 1 and length == 6 and vstart == nxt


def _is_closing(tag_class: int, length: int, vstart: int, nxt: int) -> bool:
    return tag_class == 1 and length == 7 and vstart == nxt


def _skip_tag(data: bytes, idx: int) -> int:
    """Advance past one tag+value. Handles opening/closing tags as zero-length."""
    _, _, length, _, next_idx = _read_tag(data, idx)
    if length in (6, 7):
        return next_idx  # opening/closing: no value bytes
    return next_idx


# ---------------------------------------------------------------------------
# Encoding
# ---------------------------------------------------------------------------

def encode_context_unsigned(tag: int, value: int) -> bytes:
    """Encode an unsigned integer as a context-tagged value."""
    if value < 0x100:
        return bytes([0x08 | (tag << 4) | 1, value & 0xFF])
    elif value < 0x10000:
        return bytes([0x08 | (tag << 4) | 2,
                      (value >> 8) & 0xFF, value & 0xFF])
    elif value < 0x1000000:
        return bytes([0x08 | (tag << 4) | 3,
                      (value >> 16) & 0xFF, (value >> 8) & 0xFF, value & 0xFF])
    else:
        return bytes([0x08 | (tag << 4) | 4,
                      (value >> 24) & 0xFF, (value >> 16) & 0xFF,
                      (value >> 8) & 0xFF, value & 0xFF])


def encode_object_id(obj_type: int | str, obj_instance: int) -> bytes:
    """Encode an Object Identifier as 4 bytes (10 bits type, 22 bits instance)."""
    if isinstance(obj_type, str):
        obj_type = resolve_object_type(obj_type)
    oid = ((obj_type & 0x3FF) << 22) | (obj_instance & 0x3FFFFF)
    return struct.pack('!I', oid)


def resolve_object_type(name: str) -> int:
    """Convert an object type name to its numeric ID. Accepts display names
    ('Analog Input'), camelCase ('analogInput'), lowercase, or 'type-N' syntax."""
    # Reverse map from display names
    for num, display in BACNET_OBJ_TYPES.items():
        if display == name or display.lower() == name.lower():
            return num
    # Common camelCase forms
    camel = {
        'analogInput': 0, 'analogOutput': 1, 'analogValue': 2,
        'binaryInput': 3, 'binaryOutput': 4, 'binaryValue': 5,
        'device': 8, 'multiStateInput': 13, 'multiStateOutput': 14,
        'multiStateValue': 19, 'schedule': 17, 'trendLog': 20,
        'notificationClass': 15, 'loop': 12, 'program': 16,
    }
    if name in camel:
        return camel[name]
    if name.lower() in {k.lower(): v for k, v in camel.items()}:
        return {k.lower(): v for k, v in camel.items()}[name.lower()]
    # type-N fallback
    if name.startswith('type-'):
        try:
            return int(name[5:])
        except ValueError:
            pass
    return 8  # default to device


def resolve_property_id(prop: int | str) -> int:
    """Convert a property name or number to a numeric property ID."""
    if isinstance(prop, int):
        return prop
    if prop in PROP_IDS:
        return PROP_IDS[prop]
    # last-ditch: try numeric
    try:
        return int(prop)
    except (TypeError, ValueError):
        return 85  # presentValue


# BVLL function codes (ASHRAE 135 Annex J.2)
BVLC_RESULT = 0x00
BVLC_WRITE_BDT = 0x01
BVLC_READ_BDT = 0x02
BVLC_READ_BDT_ACK = 0x03
BVLC_FORWARDED_NPDU = 0x04
BVLC_REGISTER_FOREIGN_DEVICE = 0x05
BVLC_READ_FDT = 0x06
BVLC_READ_FDT_ACK = 0x07
BVLC_DELETE_FDT_ENTRY = 0x08
BVLC_DISTRIBUTE_BROADCAST_TO_NETWORK = 0x09
BVLC_ORIGINAL_UNICAST_NPDU = 0x0A
BVLC_ORIGINAL_BROADCAST_NPDU = 0x0B

# BVLC-Result codes (Annex J.2.1.1)
BVLC_RESULT_SUCCESS = 0x0000
BVLC_RESULT_WRITE_BDT_NAK = 0x0010
BVLC_RESULT_READ_BDT_NAK = 0x0020
BVLC_RESULT_REGISTER_FOREIGN_DEVICE_NAK = 0x0030
BVLC_RESULT_READ_FDT_NAK = 0x0040
BVLC_RESULT_DELETE_FDT_NAK = 0x0050
BVLC_RESULT_DISTRIBUTE_BROADCAST_NAK = 0x0060

_BVLC_RESULT_NAMES = {
    BVLC_RESULT_SUCCESS: "success",
    BVLC_RESULT_WRITE_BDT_NAK: "Write-Broadcast-Distribution-Table NAK",
    BVLC_RESULT_READ_BDT_NAK: "Read-Broadcast-Distribution-Table NAK",
    BVLC_RESULT_REGISTER_FOREIGN_DEVICE_NAK: "Register-Foreign-Device NAK",
    BVLC_RESULT_READ_FDT_NAK: "Read-Foreign-Device-Table NAK",
    BVLC_RESULT_DELETE_FDT_NAK: "Delete-Foreign-Device-Table-Entry NAK",
    BVLC_RESULT_DISTRIBUTE_BROADCAST_NAK: "Distribute-Broadcast-To-Network NAK",
}


def bvlc_result_name(code: int) -> str:
    return _BVLC_RESULT_NAMES.get(code, f"unknown BVLC result 0x{code:04X}")


def build_bvlc(function: int, payload: bytes) -> bytes:
    """Wrap an NPDU payload in a BVLC header."""
    total_len = 4 + len(payload)
    return struct.pack('!BBH', BACNET_BVLC_TYPE, function, total_len) + payload


# ---------------------------------------------------------------------------
# NPDU builder and DADR encoder
#
# These are the plumbing for cross-router unicast (BACnet MSTP and routed
# BACnet/IP). The v2.0.2 `build_read_property` hardcoded NPDU = 0x01 0x04
# (version + expecting-reply, no destination specifier), which caused every
# MSTP device behind a router to respond with "Object not found" — the
# router processed the packet as if it were addressed to the router itself
# rather than forwarded across the MSTP link. (Credit: OldAutomator on
# r/BuildingAutomation for the sniff analysis that located this.)
# ---------------------------------------------------------------------------

def _encode_dadr(sadr: "str | int | bytes | None") -> bytes:
    """Encode a destination address (DADR) into its wire bytes.

    Accepts the shapes our `parse_iam` produces for `source_address`:
        - None:            broadcast on the target network (DLEN will be 0)
        - int:             single-byte MSTP MAC (0-255)
        - decimal str:     "5" → single-byte MSTP MAC
        - hex-colon str:   "C0:A8:01:0A:BA:C0" → raw bytes per octet
        - bytes:           passed through
    """
    if sadr is None:
        return b''
    if isinstance(sadr, bytes):
        return sadr
    if isinstance(sadr, int):
        return bytes([sadr & 0xFF])
    if isinstance(sadr, str):
        s = sadr.strip()
        if not s:
            return b''
        if ':' in s:
            return bytes(int(part, 16) for part in s.split(':'))
        # Plain decimal MSTP MAC
        try:
            return bytes([int(s) & 0xFF])
        except ValueError:
            return b''
    return b''


def build_npdu(expecting_reply: bool = True,
               dnet: Optional[int] = None,
               dadr: "str | int | bytes | None" = None,
               hop_count: int = 0xFF) -> bytes:
    """Build an NPDU header.

    Without `dnet`: a plain local NPDU (version + control byte).
    With `dnet`: a routed NPDU (version + control + DNET + DLEN + DADR + hop).

    When `dadr` is None and `dnet` is set, DLEN is 0 (broadcast on that
    remote network). When `dadr` is supplied, DLEN is the encoded length
    and DADR bytes follow — that's a unicast to a specific device on that
    remote network, which is what's required for reading properties from
    MSTP devices behind a router.
    """
    control = 0x04 if expecting_reply else 0x00
    if dnet is None:
        return bytes([0x01, control])

    control |= 0x20  # destination specifier present
    npdu = bytearray([0x01, control])
    npdu += struct.pack('!H', dnet)
    if dadr is None:
        npdu += bytes([0x00])  # broadcast on that DNET
    else:
        dadr_bytes = _encode_dadr(dadr)
        npdu += bytes([len(dadr_bytes)])
        npdu += dadr_bytes
    npdu += bytes([hop_count & 0xFF])
    return bytes(npdu)


# ---------------------------------------------------------------------------
# Who-Is / I-Am / Who-Is-Router
# ---------------------------------------------------------------------------

def build_whois(low: Optional[int] = None, high: Optional[int] = None,
                dnet: Optional[int] = None, unicast: bool = False) -> bytes:
    """Build a Who-Is BVLC packet (Original-Broadcast-NPDU).

    If `dnet` is supplied, targets a specific remote BACnet network for
    MSTP probing (broadcast on that network — DADR is not included).
    If `low`/`high` supplied, filters responders by device instance range.

    `unicast` wraps it as an Original-Unicast-NPDU, for a Who-Is sent straight
    to one router's address. Sent to a BBMD as Original-Broadcast-NPDU, the
    BBMD would pass it on to every peer subnet as a broadcast.
    """
    if dnet is not None:
        # Routed broadcast: dest-specifier set, DADR omitted (DLEN=0).
        # expecting_reply=False because Who-Is is an Unconfirmed-Request.
        npdu = build_npdu(expecting_reply=False, dnet=dnet)
    else:
        # Global broadcast: DNET = 0xFFFF, no DADR.
        npdu = build_npdu(expecting_reply=False, dnet=0xFFFF)

    apdu = bytearray([0x10, 0x08])  # Unconfirmed-Request, service 8 = Who-Is
    if low is not None and high is not None:
        apdu += encode_context_unsigned(0, low)
        apdu += encode_context_unsigned(1, high)

    function = BVLC_ORIGINAL_UNICAST_NPDU if unicast else BVLC_ORIGINAL_BROADCAST_NPDU
    return build_bvlc(function, npdu + bytes(apdu))


def build_whois_router_to_network(dnet: Optional[int] = None,
                                  unicast: bool = False) -> bytes:
    """Who-Is-Router-To-Network (NPDU network message type 0x00)."""
    if dnet is None:
        npdu = b'\x01\x80\x00'  # ver, control(network-msg=1), msg type 0
    else:
        npdu = b'\x01\x80\x00' + struct.pack('!H', dnet)
    function = BVLC_ORIGINAL_UNICAST_NPDU if unicast else BVLC_ORIGINAL_BROADCAST_NPDU
    return build_bvlc(function, npdu)


# ---------------------------------------------------------------------------
# BBMD / Foreign Device registration
#
# A Who-Is is a broadcast, and broadcasts do not cross a router. That confines
# discovery to the subnet the scanner sits on, which is a real limitation for
# anyone responsible for more than one building: you end up running the tool
# once per site.
#
# BACnet's answer is the BBMD. Registering as a Foreign Device with one puts
# the scanner in that BBMD's Foreign Device Table for a TTL; broadcasts the
# scanner then sends as Distribute-Broadcast-To-Network are re-broadcast by
# the BBMD onto its own subnet and forwarded to its peer BBMDs, and the I-Am
# replies come back to the scanner as ordinary unicast.
#
# Registration is a write: it adds an entry to the BBMD's Foreign Device
# Table, the one change the scanner makes anywhere, which is why it is opt-in.
# The entry changes no configuration and expires on its own (TTL plus 30 s);
# the client keeps the TTL to 300 s and re-registers during long scans.
# ---------------------------------------------------------------------------

def build_register_foreign_device(ttl_seconds: int = 60) -> bytes:
    """Build a Register-Foreign-Device request (Annex J.2.6).

    The BBMD holds the registration for `ttl_seconds` plus a 30-second grace
    period. Re-register before it lapses or the BBMD stops forwarding.
    """
    ttl = max(1, min(0xFFFF, int(ttl_seconds)))
    return struct.pack('!BBHH', BACNET_BVLC_TYPE,
                       BVLC_REGISTER_FOREIGN_DEVICE, 6, ttl)


def build_whois_distribute(low: Optional[int] = None,
                           high: Optional[int] = None) -> bytes:
    """Build a Who-Is wrapped in Distribute-Broadcast-To-Network (Annex J.2.10).

    Sent unicast to a BBMD we are registered with; the BBMD re-broadcasts it
    locally and forwards it to its peers. Same APDU as an ordinary Who-Is —
    only the BVLC function differs.
    """
    npdu = build_npdu(expecting_reply=False, dnet=0xFFFF)
    apdu = bytearray([0x10, 0x08])  # Unconfirmed-Request, service 8 = Who-Is
    if low is not None and high is not None:
        apdu += encode_context_unsigned(0, low)
        apdu += encode_context_unsigned(1, high)
    return build_bvlc(BVLC_DISTRIBUTE_BROADCAST_TO_NETWORK, npdu + bytes(apdu))


def parse_bvlc_result(data: bytes) -> Optional[int]:
    """Return the result code from a BVLC-Result packet, or None.

    None means "not a BVLC-Result" — a BBMD that answers a registration with
    silence is indistinguishable from one that is not there, and both are
    handled the same way by the caller.
    """
    if len(data) < 6 or data[0] != BACNET_BVLC_TYPE:
        return None
    if data[1] != BVLC_RESULT:
        return None
    try:
        return struct.unpack('!H', data[4:6])[0]
    except struct.error:
        return None


def forwarded_origin(data: bytes) -> Optional[tuple[str, int]]:
    """The originating device's address in a Forwarded-NPDU, else None.

    A BBMD relays a broadcast to its foreign devices (and its peers) as a
    Forwarded-NPDU (Annex J.2.5): the UDP datagram comes from the BBMD, and
    the device that actually sent the broadcast is named in the six octets
    after the BVLC header — four of IP address, two of port.
    """
    if (len(data) < 10 or data[0] != BACNET_BVLC_TYPE
            or data[1] != BVLC_FORWARDED_NPDU):
        return None
    ip = '.'.join(str(b) for b in data[4:8])
    return ip, struct.unpack('!H', data[8:10])[0]


# ---------------------------------------------------------------------------
# BBMD tables (Annex J.2.2–J.2.4, J.2.7–J.2.8)
#
# Read-Broadcast-Distribution-Table and Read-Foreign-Device-Table are pure
# reads: a BBMD answers with a copy of the table, anything else answers with
# a NAK or not at all. The BDT names every subnet the BBMD links broadcasts
# to — usually the rest of the site's BACnet network — and the FDT names
# every address currently registered to receive them, which is who else is
# listening in.
# ---------------------------------------------------------------------------

def build_read_bdt() -> bytes:
    return struct.pack('!BBH', BACNET_BVLC_TYPE, BVLC_READ_BDT, 4)


def build_read_fdt() -> bytes:
    return struct.pack('!BBH', BACNET_BVLC_TYPE, BVLC_READ_FDT, 4)


def _bvll_body(data: bytes, function: int) -> Optional[bytes]:
    if len(data) < 4 or data[0] != BACNET_BVLC_TYPE or data[1] != function:
        return None
    length = struct.unpack('!H', data[2:4])[0]
    return data[4:max(4, min(length, len(data)))]


def parse_read_bdt_ack(data: bytes) -> Optional[list[dict[str, Any]]]:
    """Entries of a Read-BDT-Ack: ``[{'address': 'ip:port', 'mask': ...}]``.

    None when `data` is not a Read-BDT-Ack. An empty list is a real answer: a
    BBMD with no peers configured.
    """
    body = _bvll_body(data, BVLC_READ_BDT_ACK)
    if body is None:
        return None
    out = []
    for i in range(0, len(body) - 9, 10):
        ip = '.'.join(str(b) for b in body[i:i + 4])
        port = struct.unpack('!H', body[i + 4:i + 6])[0]
        out.append({'address': f"{ip}:{port}",
                    'mask': '.'.join(str(b) for b in body[i + 6:i + 10])})
    return out


def parse_read_fdt_ack(data: bytes) -> Optional[list[dict[str, Any]]]:
    """Entries of a Read-FDT-Ack: address, registered TTL, seconds remaining."""
    body = _bvll_body(data, BVLC_READ_FDT_ACK)
    if body is None:
        return None
    out = []
    for i in range(0, len(body) - 9, 10):
        ip = '.'.join(str(b) for b in body[i:i + 4])
        port, ttl, remaining = struct.unpack('!HHH', body[i + 4:i + 10])
        out.append({'address': f"{ip}:{port}", 'ttl': ttl, 'remaining': remaining})
    return out


def parse_iam(data: bytes, src_addr: tuple[str, int]) -> Optional[IAmDevice]:
    """Parse a received I-Am packet. Returns None if it isn't one."""
    try:
        if len(data) < 4 or data[0] != BACNET_BVLC_TYPE:
            return None
        idx = 4  # skip BVLC header

        # Forwarded-NPDU (Annex J.2.5) inserts the originating device's
        # 6-byte B/IP address between the BVLC header and the NPDU. A BBMD
        # relays broadcasts in this form, so without skipping it every I-Am
        # that arrives through a BBMD fails the NPDU version check below and
        # is silently dropped — which would make foreign-device registration
        # look like it had done nothing.
        #
        # The address is also the device's real one. The datagram itself comes
        # from the BBMD, so taking `src_addr` put every device the BBMD relayed
        # at the BBMD's IP, and the deep scan then asked the BBMD for objects
        # belonging to controllers on another subnet.
        origin = forwarded_origin(data)
        if origin is not None:
            src_addr = origin
            idx += 6
        elif data[1] == BVLC_FORWARDED_NPDU:
            return None

        # NPDU
        if idx + 2 > len(data) or data[idx] != 0x01:
            return None
        npdu_ctrl = data[idx + 1]
        idx += 2

        source_network = None
        source_address = None

        # Destination present
        if npdu_ctrl & 0x20:
            if idx + 3 > len(data):
                return None
            idx += 2  # DNET
            dlen = data[idx]
            idx += 1 + dlen

        # Source present
        if npdu_ctrl & 0x08:
            if idx + 3 > len(data):
                return None
            source_network = struct.unpack('!H', data[idx:idx + 2])[0]
            idx += 2
            slen = data[idx]
            idx += 1
            if slen > 0:
                if idx + slen > len(data):
                    return None
                sadr_bytes = data[idx:idx + slen]
                if slen == 1:
                    source_address = str(sadr_bytes[0])
                else:
                    source_address = ':'.join(f'{b:02X}' for b in sadr_bytes)
                idx += slen

        # Hop count byte if destination was present
        if npdu_ctrl & 0x20:
            if idx >= len(data):
                return None
            idx += 1

        # APDU must be Unconfirmed-Request (0x10) I-Am (service 0x00)
        if idx + 2 > len(data) or data[idx] != 0x10 or data[idx + 1] != 0x00:
            return None
        idx += 2

        # I-Am payload: object ID, max-APDU, segmentation, vendor-id
        # all application-tagged (tag class 0). We iterate rather than
        # assuming tag-byte sequences.
        device = IAmDevice(
            ip=src_addr[0],
            port=src_addr[1],
            instance=-1,
            source_network=source_network,
            source_address=source_address,
            relayed=origin is not None,
        )

        # Tag 12 = Object Identifier, application-class
        tag_num, tag_class, length, vstart, vend = _read_tag(data, idx)
        if tag_class != 0 or tag_num != 12 or length != 4:
            return None
        oid = struct.unpack('!I', data[vstart:vstart + 4])[0]
        device.instance = oid & 0x3FFFFF
        idx = vend

        # The three remaining fields are at most four octets each. A wider
        # one is not an I-Am: an integer of ~1,800 octets cannot even be
        # turned into text (Python's 4,300-digit limit), and one such packet
        # from any host used to end the whole BACnet pass.
        # Tag 2 = Unsigned (max-APDU)
        tag_num, tag_class, length, vstart, vend = _read_tag(data, idx)
        if tag_class == 0 and tag_num == 2:
            if length > 4:
                return None
            device.max_apdu = int.from_bytes(data[vstart:vend], 'big')
            idx = vend
        else:
            return device  # truncated, still return what we have

        # Tag 9 = Enumerated (segmentation)
        tag_num, tag_class, length, vstart, vend = _read_tag(data, idx)
        if tag_class == 0 and tag_num == 9:
            if length > 4:
                return None
            seg_val = int.from_bytes(data[vstart:vend], 'big')
            seg_map = {0: "Both", 1: "Transmit", 2: "Receive", 3: "None"}
            device.segmentation = seg_map.get(seg_val, str(seg_val))
            idx = vend
        else:
            return device

        # Tag 2 = Unsigned (vendor-id)
        tag_num, tag_class, length, vstart, vend = _read_tag(data, idx)
        if tag_class == 0 and tag_num == 2:
            if length > 4:
                return None
            device.vendor_id = int.from_bytes(data[vstart:vend], 'big')

        return device if device.instance >= 0 else None

    except BACnetParseError:
        return None
    except (IndexError, struct.error):
        return None


APDU_ERROR = 5
APDU_REJECT = 6
APDU_ABORT = 7


def apdu_type(data: bytes) -> Optional[int]:
    """The PDU type of a BACnet/IP packet's APDU (0 Confirmed-Request ...
    7 Abort), or None for a network-layer message or anything malformed."""
    try:
        if len(data) < 6 or data[0] != BACNET_BVLC_TYPE or data[4] != 0x01:
            return None
        ctrl = data[5]
        if ctrl & 0x80:
            return None
        idx = 6
        if ctrl & 0x20:
            idx += 3 + data[idx + 2]
        if ctrl & 0x08:
            idx += 3 + data[idx + 2]
        if ctrl & 0x20:
            idx += 1
        return (data[idx] >> 4) & 0x0F if idx < len(data) else None
    except IndexError:
        return None


def _extract_invoke_id(data: bytes, requests: bool = False) -> Optional[int]:
    """Extract the invoke-id byte from a Confirmed-ACK / Error / Reject packet.

    Returns None for packets that don't carry an invoke-id (I-Am broadcasts,
    COV notifications, Who-Is requests, etc.). Those are the packets we want
    to discard when waiting for a specific request's response on a shared socket.

    A Confirmed-Request carries one too, but it is someone asking *us*
    something, never the answer to our request, so it returns None unless
    `requests` is set (a simulated device reading requests sets it).

    This is a lightweight prefix-walk — it doesn't fully parse the APDU, just
    skips past BVLC + NPDU to find the APDU header byte and extracts the
    invoke-id from the expected offset for each PDU type.
    """
    try:
        if len(data) < 4 or data[0] != BACNET_BVLC_TYPE:
            return None
        idx = 4  # skip BVLC

        # NPDU
        if idx + 2 > len(data) or data[idx] != 0x01:
            return None
        npdu_ctrl = data[idx + 1]
        idx += 2

        # Network-layer message (no APDU, no invoke-id)
        if npdu_ctrl & 0x80:
            return None

        # Skip optional destination
        if npdu_ctrl & 0x20:
            if idx + 3 > len(data):
                return None
            idx += 2
            dlen = data[idx]
            idx += 1 + dlen
        # Skip optional source
        if npdu_ctrl & 0x08:
            if idx + 3 > len(data):
                return None
            idx += 2
            slen = data[idx]
            idx += 1 + slen
        # Hop count if dest was present
        if npdu_ctrl & 0x20:
            idx += 1

        if idx >= len(data):
            return None

        pdu_type = (data[idx] >> 4) & 0x0F
        # PDU types that carry invoke-id: Confirmed-Request(0), Simple-ACK(2),
        # Complex-ACK(3), Segment-ACK(4), Error(5), Reject(6), Abort(7).
        # Unconfirmed-Request(1) doesn't — that's I-Am, Who-Is, UnconfirmedCOV, etc.
        if pdu_type == 1:
            return None

        # Invoke ID location depends on PDU type:
        # - Confirmed-Request: byte[2] (after pdu-type+flags, max-segs/apdu, then invoke)
        # - Simple-ACK / Complex-ACK / Error / Reject / Abort: byte[1] (pdu-type, then invoke)
        # - Segment-ACK: byte[1]
        if pdu_type == 0:  # Confirmed-Request
            if not requests or idx + 2 >= len(data):
                return None
            return data[idx + 2]
        # All ACK/Error/Reject/Abort types have invoke-id at idx+1
        if idx + 1 >= len(data):
            return None
        return data[idx + 1]
    except (IndexError, struct.error):
        return None


def parse_iam_router(data: bytes) -> Optional[list[int]]:
    """Parse I-Am-Router-To-Network. Returns list of reachable DNETs, or None.

    The router's address is the datagram source, unless the message was
    relayed by a BBMD — see `forwarded_origin`.
    """
    try:
        if len(data) < 4 or data[0] != BACNET_BVLC_TYPE:
            return None
        idx = 4
        if data[1] == BVLC_FORWARDED_NPDU:
            idx += 6
        if idx + 2 > len(data) or data[idx] != 0x01:
            return None
        npdu_ctrl = data[idx + 1]
        idx += 2

        # Must be a network-layer message
        if not (npdu_ctrl & 0x80):
            return None

        # Skip SNET/SADR if source is present
        if npdu_ctrl & 0x08:
            if idx + 3 > len(data):
                return None
            idx += 2
            slen = data[idx]
            idx += 1 + slen

        if idx >= len(data):
            return None
        msg_type = data[idx]
        idx += 1

        # Message type 0x01 = I-Am-Router-To-Network
        if msg_type != 0x01:
            return None

        networks = []
        while idx + 1 < len(data):
            networks.append(struct.unpack('!H', data[idx:idx + 2])[0])
            idx += 2

        return networks or None
    except (BACnetParseError, IndexError, struct.error):
        return None


# ---------------------------------------------------------------------------
# ReadProperty
# ---------------------------------------------------------------------------

def build_read_property(obj_type: int | str, obj_instance: int,
                        prop_id: int | str,
                        array_index: Optional[int] = None,
                        invoke_id: int = 0,
                        max_apdu: int = 1476,
                        dnet: Optional[int] = None,
                        dadr: "str | int | bytes | None" = None) -> bytes:
    """Build a complete Confirmed-Request ReadProperty BVLC packet.

    max_apdu encoded per ASHRAE 135-5.2.1.4: 0=50, 1=128, 2=206, 3=480, 4=1024, 5=1476.

    For MSTP devices behind a router, supply `dnet` (the MSTP network number
    from the I-Am's SNET) and `dadr` (the MSTP MAC from SADR). The NPDU
    then carries the destination specifier so the router forwards the
    request across the MSTP link instead of trying to answer it itself.
    Omit both for IP-direct devices.
    """
    max_apdu_code = {50: 0, 128: 1, 206: 2, 480: 3, 1024: 4}.get(max_apdu, 5)

    npdu = build_npdu(expecting_reply=True, dnet=dnet, dadr=dadr)

    # Confirmed-Request APDU header: PDU type 0, flags=0, max segments/APDU, invoke-id
    apdu = bytearray([
        0x00,                       # PDU type 0, SEG/MOR/SA flags=0
        max_apdu_code & 0x0F,       # max-segs=0 (none), max-apdu=code
        invoke_id & 0xFF,
        0x0C,                       # Service choice 12 = ReadProperty
    ])

    # Context tag 0: Object Identifier
    apdu += bytes([0x0C]) + encode_object_id(obj_type, obj_instance)

    # Context tag 1: Property Identifier (1 or 2 bytes)
    prop_val = resolve_property_id(prop_id)
    # Property identifiers run to 22 bits: the BACnet/SC properties of a
    # Network Port (4194316 and up) take three octets, which a one-or-two
    # octet encoding silently truncated into a different property.
    apdu += encode_context_unsigned(1, prop_val)

    # Context tag 2: Array Index (optional)
    if array_index is not None:
        if array_index < 0x100:
            apdu += bytes([0x29, array_index])
        elif array_index < 0x10000:
            apdu += bytes([0x2A, (array_index >> 8) & 0xFF, array_index & 0xFF])
        else:
            apdu += bytes([0x2C,
                           (array_index >> 24) & 0xFF,
                           (array_index >> 16) & 0xFF,
                           (array_index >> 8) & 0xFF,
                           array_index & 0xFF])

    return build_bvlc(0x0A, npdu + bytes(apdu))  # 0x0A = Original-Unicast-NPDU


def _rp_ack_value_start(data: bytes) -> Optional[int]:
    """Where the value of a ReadProperty-ACK starts (just past opening tag 3).

    None for anything that is not a ReadProperty-ACK carrying a value: an
    error, reject or abort, a Simple-ACK, another service's ACK.
    """
    try:
        if len(data) < 4 or data[0] != BACNET_BVLC_TYPE:
            return None
        idx = 4  # skip BVLC

        # NPDU
        if idx + 2 > len(data) or data[idx] != 0x01:
            return None
        npdu_ctrl = data[idx + 1]
        idx += 2

        # Skip optional destination
        if npdu_ctrl & 0x20:
            idx += 2
            dlen = data[idx]
            idx += 1 + dlen
        # Skip optional source
        if npdu_ctrl & 0x08:
            idx += 2
            slen = data[idx]
            idx += 1 + slen
        # Hop count if dest was present
        if npdu_ctrl & 0x20:
            idx += 1

        if idx >= len(data):
            return None

        pdu_type = (data[idx] >> 4) & 0x0F

        # Simple-ACK (type 2) carries no value
        if pdu_type == 2:
            return None

        # Error / Reject / Abort (types 5, 6, 7)
        if pdu_type in (5, 6, 7):
            return None

        # Complex-ACK (type 3)
        if pdu_type != 3:
            return None

        idx += 1  # PDU type byte
        idx += 1  # invoke ID
        if idx >= len(data):
            return None
        service = data[idx]
        idx += 1
        if service != 0x0C:  # 12 = ReadProperty
            return None

        # Skip context tag 0 (Object Identifier)
        if idx < len(data) and (data[idx] & 0xF8) == 0x08:  # context class, tag 0
            idx = _skip_tag(data, idx)

        # Skip context tag 1 (Property Identifier)
        if idx < len(data) and (data[idx] & 0xF8) == 0x18:  # context class, tag 1
            idx = _skip_tag(data, idx)

        # Skip optional context tag 2 (Array Index)
        if idx < len(data) and (data[idx] & 0xF8) == 0x28:  # context class, tag 2
            idx = _skip_tag(data, idx)

        # Opening tag 3
        if idx >= len(data) or data[idx] != 0x3E:
            return None
        return idx + 1
    except (BACnetParseError, IndexError, struct.error):
        return None


def parse_read_property_ack(data: bytes) -> Any:
    """Parse a ReadProperty-ACK and return the decoded value.

    Returns None if the packet is an error response or can't be parsed.
    For lists (e.g. objectList without array_index) returns a Python list.
    """
    idx = _rp_ack_value_start(data)
    if idx is None:
        return None
    try:
        # Up to the closing tag 3 that ends the value, found by walking tags:
        # stopping at the first 0x3F byte at a tag position ended a value
        # with a nested construct of its own at that construct's closing tag.
        end = _value_end(data, idx)
        values: list[Any] = []
        while idx < end:
            val, idx = _parse_app_value(data, idx)
            values.append(val)

        if not values:
            return None
        return values[0] if len(values) == 1 else values

    except BACnetParseError:
        return None
    except (IndexError, struct.error):
        return None


def parse_read_property_ack_raw(data: bytes) -> Optional[bytes]:
    """The encoded value of a ReadProperty-ACK, tags and all.

    For constructed values — a trend log's logged property, a schedule's
    weekly program — whose meaning lives in their context tags, which the
    flat decoding of `parse_read_property_ack` drops. See `decode_tagged`.
    """
    start = _rp_ack_value_start(data)
    if start is None:
        return None
    try:
        return data[start:_value_end(data, start)]
    except (BACnetParseError, IndexError, struct.error):
        return None


def _value_end(data: bytes, idx: int) -> int:
    """Index of the closing tag that ends the value starting at `idx`.

    Walks tag by tag, so a closing-tag byte value inside a string or a nested
    construct of its own does not end the value early.
    """
    depth = 0
    while idx < len(data):
        _num, tag_class, length, vstart, nxt = _read_tag(data, idx)
        if _is_opening(tag_class, length, vstart, nxt):
            depth += 1
        elif _is_closing(tag_class, length, vstart, nxt):
            if depth == 0:
                return idx
            depth -= 1
        idx = nxt
    raise BACnetParseError("value has no closing tag")


# ---------------------------------------------------------------------------
# Constructed values
#
# The flat decoding above keeps application-tagged values and reduces context
# tags to bare hex, which is right for a point's present value and loses the
# structure of anything built from context tags. These keep it.
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Ctx:
    """A context-tagged element: `value` is the raw contents of a primitive,
    or the decoded elements of a constructed one."""
    tag: int
    value: Any


def decode_tagged(data: bytes) -> list:
    """Decode an encoded value, keeping context tags. Application-tagged
    elements decode as `_parse_app_value` decodes them."""
    out, _ = _decode_tagged(data, 0, len(data))
    return out


# No real BACnet structure nests deeper than a handful of levels. A value of
# nothing but opening tags would otherwise recurse until RecursionError,
# which the decode wrappers do not catch.
_MAX_NESTING = 32


def _decode_tagged(data: bytes, idx: int, end: int,
                   depth: int = 0) -> tuple[list, int]:
    if depth > _MAX_NESTING:
        raise BACnetParseError("nested too deeply")
    out: list = []
    while idx < end:
        tag_num, tag_class, length, vstart, nxt = _read_tag(data, idx)
        if tag_class == 1:
            if _is_opening(tag_class, length, vstart, nxt):
                close = _value_end(data, nxt)
                children, _ = _decode_tagged(data, nxt, close, depth + 1)
                out.append(Ctx(tag_num, children))
                idx = _read_tag(data, close)[4]
                continue
            if _is_closing(tag_class, length, vstart, nxt):
                raise BACnetParseError("unbalanced closing tag")
            out.append(Ctx(tag_num, data[vstart:nxt]))
            idx = nxt
            continue
        val, idx = _parse_app_value(data, idx)
        out.append(val)
    return out, idx


def _uint(raw: bytes, octets: int = 4) -> Optional[int]:
    """An unsigned of at most `octets` octets, else None. Property numbers,
    array indices, network numbers and the like are 32 bits at most; a wider
    field is malformed, and a huge one cannot be printed."""
    return int.from_bytes(raw, 'big') if len(raw) <= octets else None


def decode_object_id(raw: bytes) -> Optional[tuple[str, int]]:
    if len(raw) != 4:
        return None
    oid = struct.unpack('!I', raw)[0]
    obj_type = (oid >> 22) & 0x3FF
    return BACNET_OBJ_TYPES.get(obj_type, f"type-{obj_type}"), oid & 0x3FFFFF


def decode_property_references(raw: bytes) -> list[dict[str, Any]]:
    """BACnetDeviceObjectPropertyReference values, one or a list of them.

    Each is ``{[0] object, [1] property, [2] array index, [3] device}`` with
    the last two optional. Returns ``[{'object': (type, instance),
    'property': id, 'index': n, 'device': instance}]`` with absent parts left
    out. A trend log's logged property, a Trend Log Multiple's members and a
    schedule's controlled objects all take this shape.
    """
    refs: list[dict[str, Any]] = []
    try:
        items = decode_tagged(raw)
    except (BACnetParseError, IndexError, struct.error, ValueError):
        return refs
    for item in items:
        if not isinstance(item, Ctx) or not isinstance(item.value, bytes):
            continue
        if item.tag == 0:
            obj = decode_object_id(item.value)
            if obj is not None:
                refs.append({'object': obj})
        elif not refs:
            continue
        elif item.tag in (1, 2) and _uint(item.value) is not None:
            refs[-1]['property' if item.tag == 1 else 'index'] = _uint(item.value)
        elif item.tag == 3:
            dev = decode_object_id(item.value)
            if dev is not None:
                refs[-1]['device'] = dev[1]
    return refs


def decode_bits(hex_value: Any) -> list[bool]:
    """A BIT STRING as the flat decoding gives it (hex: one octet of unused
    trailing bits, then the bits, most significant first) as booleans."""
    try:
        data = bytes.fromhex(str(hex_value))
    except ValueError:
        return []
    if not data:
        return []
    bits = [bool(byte & (0x80 >> i)) for byte in data[1:] for i in range(8)]
    return bits[:max(0, len(bits) - data[0])]


def format_bacnet_mac(mac: bytes) -> str:
    """A BACnet MAC address in its own notation: B/IP as ip:port, MS/TP as a
    station number, anything else as hex."""
    if len(mac) == 6:
        return f"{'.'.join(str(b) for b in mac[:4])}:{int.from_bytes(mac[4:], 'big')}"
    if len(mac) == 1:
        return str(mac[0])
    return ':'.join(f"{b:02X}" for b in mac)


_TRANSITIONS = ('to-offnormal', 'to-fault', 'to-normal')
_DAYS = ('Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun')


def decode_recipient_list(raw: bytes) -> list[dict[str, Any]]:
    """A Notification Class's recipientList: who gets its alarms, and when.

    Each BACnetDestination is validDays, fromTime, toTime, recipient (a
    device, [0], or an address, [1] {network, MAC}), processIdentifier,
    issueConfirmedNotifications and transitions, all in that order.
    """
    try:
        items = decode_tagged(raw)
    except (BACnetParseError, IndexError, struct.error, ValueError):
        return []
    out = []
    for i in range(0, len(items) - 6, 7):
        days, start, end, who, process, confirmed, transitions = items[i:i + 7]
        if not isinstance(who, Ctx):
            break                                  # out of step: stop, don't guess
        if who.tag == 0 and isinstance(who.value, bytes):
            obj = decode_object_id(who.value)
            recipient = {'device': obj[1]} if obj else {}
        elif who.tag == 1 and isinstance(who.value, list) and len(who.value) >= 2:
            # Kept only as the types they should be: a network number sent
            # with a context tag came through as a Ctx object, which no
            # export could write, and the HTML report failed for the scan.
            net, mac = who.value[0], who.value[1]
            try:
                mac_text = format_bacnet_mac(bytes.fromhex(mac)) if isinstance(mac, str) else None
            except ValueError:
                mac_text = None
            recipient = {'network': net if type(net) is int else None, 'address': mac_text}
        else:
            recipient = {}
        day_bits = decode_bits(days)
        out.append({
            **recipient,
            'days': [d for d, on in zip(_DAYS, day_bits) if on],
            'from': str(start)[:5], 'to': str(end)[:5],
            'process': process if isinstance(process, int) else None,
            'confirmed': confirmed if isinstance(confirmed, bool) else None,
            'transitions': [t for t, on in zip(_TRANSITIONS, decode_bits(transitions)) if on],
        })
    return out


def decode_ack_required(hex_value: Any) -> list[str]:
    return [t for t, on in zip(_TRANSITIONS, decode_bits(hex_value)) if on]


_ROUTE_STATUS = {0: 'available', 1: 'busy', 2: 'disconnected'}


def decode_routing_table(raw: bytes) -> list[dict[str, Any]]:
    """A Network Port's routingTable: the networks reachable through other
    routers on that port. Each BACnetRouterEntry is [0] network number,
    [1] next-hop MAC, [2] status, [3] performance index (optional)."""
    try:
        items = decode_tagged(raw)
    except (BACnetParseError, IndexError, struct.error, ValueError):
        return []
    out: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, Ctx) or not isinstance(item.value, bytes):
            continue
        if item.tag == 1 and out:
            out[-1]['via'] = format_bacnet_mac(item.value)
            continue
        num = _uint(item.value)
        if num is None:
            continue
        if item.tag == 0:
            out.append({'network': num})
        elif not out:
            continue
        elif item.tag == 2:
            out[-1]['status'] = _ROUTE_STATUS.get(num, str(num))
        elif item.tag == 3:
            out[-1]['performance'] = num
    return out


def decode_weekly_schedule(raw: bytes) -> list[list[tuple[str, Any]]]:
    """A Schedule's weeklySchedule: seven days, Monday first, each a list of
    ``(time, value)`` changes. A value of None is a relinquish (Null)."""
    days: list[list[tuple[str, Any]]] = []
    try:
        items = decode_tagged(raw)
    except (BACnetParseError, IndexError, struct.error, ValueError):
        return days
    for item in items:
        if isinstance(item, Ctx) and item.tag == 0 and isinstance(item.value, list):
            vals = item.value
            days.append([(vals[i], vals[i + 1]) for i in range(0, len(vals) - 1, 2)])
    return days


def _parse_app_value(data: bytes, idx: int) -> tuple[Any, int]:
    """Parse a single application-tagged value. Returns (value, next_idx)."""
    tag_num, tag_class, length, vstart, vend = _read_tag(data, idx)

    if tag_class != 0:
        # Context tag inside opening/closing — unusual here, just skip
        if (_is_opening(tag_class, length, vstart, vend)
                or _is_closing(tag_class, length, vstart, vend)):
            return None, vstart
        return data[vstart:vend].hex(), vend

    value_bytes = data[vstart:vend]
    # A packet that ends early leaves fewer octets than the tag declares: the
    # fixed-size types below check what arrived, not what was promised, so a
    # cut-off Date comes back as hex instead of failing the whole value.
    whole = len(value_bytes) == length

    # Unsigned, Signed and Enumerated values are at most 8 octets here (the
    # standard allows wider, nothing real sends them). A wider one stays hex:
    # as an int it could pass 4,300 digits, which Python refuses to print,
    # and one such value used to end every export of the scan.
    if tag_num in (2, 3, 9) and length > 8:
        return value_bytes.hex(), vend

    if tag_num == 0:  # Null
        return None, vend
    if tag_num == 1:  # Boolean — value is in the length field, no content octets
        return bool(length), vend  # vend == vstart here; see _read_tag
    if tag_num == 2:  # Unsigned
        return int.from_bytes(value_bytes, 'big'), vend
    if tag_num == 3:  # Signed
        return int.from_bytes(value_bytes, 'big', signed=True), vend
    if tag_num == 4:  # Real
        if length == 4 and whole:
            return struct.unpack('!f', value_bytes)[0], vend
        return None, vend
    if tag_num == 5:  # Double
        if length == 8 and whole:
            return struct.unpack('!d', value_bytes)[0], vend
        return None, vend
    if tag_num == 6:  # Octet String
        return value_bytes.hex(), vend
    if tag_num == 7:  # Character String
        if not value_bytes:
            return "", vend
        encoding = value_bytes[0]
        text = value_bytes[1:]
        if encoding == 0:  # UTF-8
            return text.decode('utf-8', errors='replace'), vend
        if encoding == 4:  # UCS-2
            return text.decode('utf-16-be', errors='replace'), vend
        if encoding == 1 and len(text) >= 2:
            # IBM/Microsoft DBCS: two octets of code page, then the text in
            # it. Read as Latin-1 they came out as two stray characters.
            body = text[2:]
            try:
                return body.decode(f"cp{int.from_bytes(text[:2], 'big')}", errors='replace'), vend
            except LookupError:
                return body.decode('latin-1', errors='replace'), vend
        if encoding == 3:  # UCS-4
            return text.decode('utf-32-be', errors='replace'), vend
        # 5 = ISO 8859-1; the DBCS/JIS sets (1, 2) are not decodable without
        # knowing the code page, and Latin-1 at least keeps every byte.
        return text.decode('latin-1', errors='replace'), vend
    if tag_num == 8:  # Bit String
        return value_bytes.hex(), vend
    if tag_num == 9:  # Enumerated
        return int.from_bytes(value_bytes, 'big'), vend
    if tag_num == 10:  # Date
        if length == 4 and whole:
            # 255 in any field means "unspecified" (a schedule's "every
            # year"); printing it as year 2155 or month 255 was nonsense.
            # Calendars also use month 13/14 (odd, even months) and day
            # 32/33/34 (last, odd, even days), which printed as numbers.
            y, m, d, _dow = value_bytes
            year = "*" if y == 255 else f"{1900 + y:04d}"
            month = {13: "odd", 14: "even", 255: "*"}.get(m, f"{m:02d}")
            day = {32: "last", 33: "odd", 34: "even", 255: "*"}.get(d, f"{d:02d}")
            return f"{year}-{month}-{day}", vend
        return value_bytes.hex(), vend
    if tag_num == 11:  # Time
        if length == 4 and whole:
            return ":".join("*" if v == 255 else f"{v:02d}"
                            for v in value_bytes[:3]) + (
                "" if value_bytes[3] == 255 else f".{value_bytes[3]:02d}"), vend
        return value_bytes.hex(), vend
    if tag_num == 12:  # Object Identifier
        if length == 4 and whole:
            oid = struct.unpack('!I', value_bytes)[0]
            obj_type = (oid >> 22) & 0x3FF
            obj_inst = oid & 0x3FFFFF
            type_name = BACNET_OBJ_TYPES.get(obj_type, f"type-{obj_type}")
            return (type_name, obj_inst), vend

    return value_bytes.hex(), vend


# ---------------------------------------------------------------------------
# ReadPropertyMultiple
# ---------------------------------------------------------------------------

def encode_context_array_index(tag: int, index: int) -> bytes:
    """Encode a propertyArrayIndex as a context-tagged unsigned."""
    return encode_context_unsigned(tag, index)


def build_read_property_multiple_objects(
        specs: "list[tuple[int | str, int, list[int | str | tuple[int | str, int]]]]",
        invoke_id: int = 0,
        max_apdu: int = 1476,
        dnet: Optional[int] = None,
        dadr: "str | int | bytes | None" = None) -> bytes:
    """Build a ReadPropertyMultiple for SEVERAL objects in one request.

    `specs` is a list of ``(obj_type, obj_instance, property_references)``.
    The service takes a list of ReadAccessSpecifications, so one exchange can
    read four properties from fifteen objects instead of taking fifteen
    exchanges to do the same thing. Each object carries its own property list,
    so analog points can ask for `units` in the same request where binary
    points do not.

    Response size is the binding constraint and it is not predictable from the
    request — object names and descriptions are free-form strings. Callers
    should size batches adaptively and fall back on failure rather than trying
    to compute a safe batch size up front.
    """
    max_apdu_code = {50: 0, 128: 1, 206: 2, 480: 3, 1024: 4}.get(max_apdu, 5)
    npdu = build_npdu(expecting_reply=True, dnet=dnet, dadr=dadr)
    apdu = bytearray([
        0x00,
        max_apdu_code & 0x0F,
        invoke_id & 0xFF,
        0x0E,  # Service choice 14 = ReadPropertyMultiple
    ])
    for obj_type, obj_instance, prop_refs in specs:
        # Context tag 0 = object identifier
        apdu += bytes([0x0C]) + encode_object_id(obj_type, obj_instance)
        # Opening tag 1 = list of property references
        apdu += bytes([0x1E])
        for entry in prop_refs:
            if isinstance(entry, tuple):
                prop_id, array_index = entry
            else:
                prop_id, array_index = entry, None
            pval = resolve_property_id(prop_id)
            apdu += encode_context_unsigned(0, pval)
            if array_index is not None:
                apdu += encode_context_array_index(1, array_index)
        # Closing tag 1
        apdu += bytes([0x1F])
    return build_bvlc(0x0A, npdu + bytes(apdu))


def build_read_property_multiple(obj_type: int | str, obj_instance: int,
                                 prop_ids: "list[int | str | tuple[int | str, int]]",
                                 invoke_id: int = 0,
                                 max_apdu: int = 1476,
                                 dnet: Optional[int] = None,
                                 dadr: "str | int | bytes | None" = None) -> bytes:
    """Build a ReadPropertyMultiple request for one object, multiple properties.

    This is a huge speedup vs ReadProperty: one round trip reads N properties.

    Each entry in `prop_ids` is either a property (name or number), or a
    ``(property, array_index)`` tuple. BACnetPropertyReference is
    ``{[0] propertyIdentifier, [1] propertyArrayIndex OPTIONAL}``, so one
    request can ask for many indices of the same array property — for example
    ``objectList[1..130]``. That turns object enumeration from one round trip
    per array index into one per batch, which is the difference between ~5,500
    exchanges and ~45 on a large supervisory controller.

    For MSTP devices behind a router, supply `dnet` and `dadr` (same semantics
    as `build_read_property`).
    """
    max_apdu_code = {50: 0, 128: 1, 206: 2, 480: 3, 1024: 4}.get(max_apdu, 5)

    npdu = build_npdu(expecting_reply=True, dnet=dnet, dadr=dadr)
    apdu = bytearray([
        0x00,
        max_apdu_code & 0x0F,
        invoke_id & 0xFF,
        0x0E,  # Service choice 14 = ReadPropertyMultiple
    ])

    # Opening tag 0 (object identifier group)
    # Context tag 0 = object identifier (same as ReadProperty)
    apdu += bytes([0x0C]) + encode_object_id(obj_type, obj_instance)

    # Opening tag 1 (list of property references)
    apdu += bytes([0x1E])

    for entry in prop_ids:
        if isinstance(entry, tuple):
            prop_id, array_index = entry
        else:
            prop_id, array_index = entry, None
        pval = resolve_property_id(prop_id)
        # Context tag 0 = property identifier (within listOfPropertyReferences)
        apdu += encode_context_unsigned(0, pval)
        # Context tag 1 = property array index (optional)
        if array_index is not None:
            apdu += encode_context_array_index(1, array_index)

    # Closing tag 1
    apdu += bytes([0x1F])

    return build_bvlc(0x0A, npdu + bytes(apdu))


def parse_read_property_multiple_ack_full(data: bytes) -> "list[RpmEntry]":
    """Parse a ReadPropertyMultiple-ACK into its full structure.

    Returns one RpmEntry per property result, preserving the object it came
    from and its propertyArrayIndex. The dict-returning
    `parse_read_property_multiple_ack` is a wrapper over this.

    Keeping the array index matters as soon as a request asks for several
    indices of the same array property — objectList[1], objectList[2], ... all
    come back as property 76, so a dict keyed on property id alone would
    collapse the whole batch into one entry.

    Results carrying a propertyAccessError are omitted, same as before.
    """
    out: "list[RpmEntry]" = []
    try:
        if len(data) < 4 or data[0] != BACNET_BVLC_TYPE:
            return out
        idx = 4

        if idx + 2 > len(data) or data[idx] != 0x01:
            return out
        npdu_ctrl = data[idx + 1]
        idx += 2

        if npdu_ctrl & 0x20:
            idx += 2
            dlen = data[idx]
            idx += 1 + dlen
        if npdu_ctrl & 0x08:
            idx += 2
            slen = data[idx]
            idx += 1 + slen
        if npdu_ctrl & 0x20:
            idx += 1

        if idx >= len(data):
            return out

        if (data[idx] >> 4) != 3:  # not complex-ack
            return out

        idx += 1  # pdu type
        idx += 1  # invoke id
        service = data[idx]
        idx += 1
        if service != 0x0E:
            return out

        # listOfReadAccessResults: repeating
        # [object-id, opening-tag-1, results, closing-tag-1]
        while idx < len(data):
            # Context tag 0 = object identifier
            if (data[idx] & 0xF8) != 0x08:
                break
            _, _, olen, ovstart, ovend = _read_tag(data, idx)
            obj_type = obj_instance = None
            if olen == 4:
                raw = struct.unpack('!I', data[ovstart:ovend])[0]
                obj_type = (raw >> 22) & 0x3FF
                obj_instance = raw & 0x3FFFFF
            idx = ovend

            # Opening tag 1
            if idx >= len(data) or data[idx] != 0x1E:
                break
            idx += 1

            # Repeating property results until closing tag 1
            while idx < len(data) and data[idx] != 0x1F:
                # Context tag 2 = property identifier
                if (data[idx] & 0xF8) != 0x28:
                    break
                _, _, plen, pvstart, pvend = _read_tag(data, idx)
                prop_id = _uint(data[pvstart:pvend])
                if prop_id is None:
                    break
                idx = pvend

                # Optional context tag 3 = property array index. Captured
                # rather than skipped: it is what distinguishes objectList[7]
                # from objectList[8] when both arrive in one response.
                array_index = None
                if idx < len(data) and (data[idx] & 0xF8) == 0x38:
                    _, _, _alen, avstart, avend = _read_tag(data, idx)
                    array_index = _uint(data[avstart:avend])
                    if array_index is None:
                        break
                    idx = avend

                # Either opening tag 4 (propertyValue) or 5 (propertyAccessError)
                if idx >= len(data):
                    break

                if data[idx] == 0x4E:  # Opening tag 4
                    start = idx + 1
                    # Found by walking tags, so a nested construct that uses
                    # context tag 4 itself does not end the value early.
                    end = _value_end(data, start)
                    values: list[Any] = []
                    idx = start
                    while idx < end:
                        val, idx = _parse_app_value(data, idx)
                        values.append(val)
                    idx = end + 1  # closing tag 4
                    # An empty value is still an answer: a Notification
                    # Class with no recipients reads as an empty list, and
                    # that is worth knowing rather than treating as unread.
                    out.append(RpmEntry(
                        obj_type=obj_type,
                        obj_instance=obj_instance,
                        prop_id=prop_id,
                        array_index=array_index,
                        value=values[0] if len(values) == 1 else values,
                        raw=data[start:end],
                    ))
                elif data[idx] == 0x5E:  # Opening tag 5 (access error)
                    idx += 1
                    while idx < len(data) and data[idx] != 0x5F:
                        idx = _skip_tag(data, idx)
                    if idx < len(data) and data[idx] == 0x5F:
                        idx += 1
                else:
                    # Unknown marker, bail out of this property
                    break

            # Closing tag 1
            if idx < len(data) and data[idx] == 0x1F:
                idx += 1
            else:
                break

        return out
    except BACnetParseError:
        return out
    except (IndexError, struct.error):
        return out


def parse_read_property_multiple_ack(data: bytes,
                                     prop_ids: list[int | str]) -> dict[int, Any]:
    """Parse a ReadPropertyMultiple-ACK. Returns {prop_id: value}.

    Missing or error-returned properties are omitted from the dict.
    prop_ids is the request order — used to correlate when the ACK omits
    property identifiers that match the request.

    Note this shape cannot represent several indices of the same array
    property; use `parse_read_property_multiple_ack_full` when the request
    carried propertyArrayIndex values.
    """
    return {e.prop_id: e.value for e in parse_read_property_multiple_ack_full(data)}
