"""
BACnet/IP transport layer.

Wraps the pure codec in socket I/O. Key improvements over v1:
- One socket bound per scanner instance, reused across all reads
- ReadPropertyMultiple support (major speedup on deep scans)
- Rate limiting to avoid overwhelming small field controllers
- Proper invoke-id tracking so concurrent-in-flight requests don't confuse replies
- try/finally on every socket — no leaks on exception paths
- Explicit logging at DEBUG level instead of silent except
"""

from __future__ import annotations

import logging
from collections import deque
import socket
import threading
import time
from typing import Any, Callable, Optional

from . import codec
from .codec import IAmDevice, _extract_invoke_id
from .text import clean_text
from .constants import (
    BACNET_OBJ_TYPES,
    BACNET_PORT,
    BACNET_VENDORS,
    DEFAULT_DEVICE_PROPERTIES,
    DEFAULT_POINT_PROPERTIES,
    PROP_IDS,
)

log = logging.getLogger(__name__)

# Longest foreign-device registration asked of a BBMD, in seconds. Renewed at
# two thirds while a scan runs, so this only bounds how long an entry outlives
# a scan that stopped.
MAX_BBMD_TTL = 300

# Devices kept from one Who-Is window: per source address (a router answering
# for the MS/TP trunks behind it legitimately sends hundreds) and in total.
# Past these, an address is flooding I-Ams, and every one kept would become a
# device to deep-scan.
_IAM_PER_IP_LIMIT = 1000
_IAM_TOTAL_LIMIT = 20000

# Consecutive failed individual reads of one property on one device before the
# client stops trying to fill that property from RPM gaps. Low on purpose: the
# cost of being wrong is three wasted round trips per device, and the cost of
# not trying at all is a permanently blank column.
_PARTIAL_FILL_GIVE_UP = 3

# Batched objectList enumeration via ReadPropertyMultiple.
#
# BACnetPropertyReference carries an optional propertyArrayIndex, so one RPM
# request can ask for objectList[1..N]. That collapses object enumeration from
# one round trip per index into one per batch. Sizing is bounded at both ends:
# the REQUEST must fit the device's maxAPDULengthAccepted, and the RESPONSE
# must fit the max APDU we advertise back to it.
_RPM_ELEMENT_REQUEST_BYTES = 8    # ctx0 propId + ctx1 arrayIndex, worst case
_RPM_ELEMENT_RESPONSE_BYTES = 13  # ctx2 propId + ctx3 index + tags + objId
_RPM_FRAMING_OVERHEAD = 60        # BVLC + NPDU + APDU header + objId + tags
_RPM_MAX_BATCH = 100              # keeps the blast radius of one bad batch small
_RPM_OUR_MAX_APDU = 1476          # what build_read_property_multiple advertises
_RPM_MIN_BATCH = 4                # below this a failed batch means "no RPM here"

# Adaptive timeout. The configured timeout is the longest wait, and what a
# device nothing is known about gets. Once it has answered a few requests,
# it gets four times its slowest recent reply, but never under a second:
# a controller that answers in 20 ms and drops one request in two (one site
# had four) then costs a second per drop, not five.
_ADAPT_AFTER = 3            # replies seen before the wait adapts
_ADAPT_FACTOR = 4           # times the slowest recent reply
_ADAPT_FLOOR = 1.0          # seconds, never less
_ADAPT_WINDOW = 16          # recent replies remembered per address

# A window waiting on many addresses at once (the unicast probe, the BBMD
# table reads) ends once answers have stopped: this long after the last one,
# or as long again as that one took if longer. Controllers answer these in
# milliseconds and the silent addresses are asked a second time anyway, so
# waiting out the full timeout on a range of mostly empty addresses (twice)
# was most of a remote subnet's discovery. Nothing heard: the full timeout.
_QUIET_AFTER_S = 1.5

# objectList entries that fail to read one after another before enumeration
# stops. A device reporting a bogus count (a firmware bug, or 4,294,967,295
# from a hostile one) would otherwise be asked for every index it claims.
_OBJECT_LIST_GIVE_UP = 20

# Batched per-point property reads.
#
# Response size here cannot be computed from the request: object names and
# descriptions are free-form strings, so a batch that fits on one controller
# overflows on the next. The batch size is therefore adaptive — start
# conservative, grow on success, halve on failure — rather than derived from
# maxAPDULengthAccepted. Devices that cannot segment simply Abort an oversized
# response, which shows up as a failed batch and shrinks the window.
_POINT_BATCH_INITIAL = 8
_POINT_BATCH_MAX = 24
_POINT_BATCH_MIN = 1


class BACnetClient:
    """Single long-lived socket for all BACnet traffic from this scanner.

    Thread-safe for confirmed requests: several threads may each have a
    request in flight (to different devices) at once. Replies all arrive on
    the one socket, so whichever waiting thread is free reads it and hands
    each reply to the request it belongs to, matched on (source IP, invoke
    ID). See `_request_response`.

    Discovery (Who-Is, router discovery, BBMD registration) reads the socket
    directly and must not overlap with confirmed requests; the engine runs it
    as its own phase.
    """

    def __init__(self, timeout: float = 3.0, callback: Optional[Callable[[str], None]] = None,
                 rate_limit_ms: int = 0):
        self.timeout = timeout
        self.callback = callback or (lambda msg: None)
        self.rate_limit_ms = rate_limit_ms  # min ms between packets to same IP
        self._last_send: dict[str, float] = {}
        # Invoke IDs are allocated per destination: only one request per
        # device is ever in flight, and a per-device counter takes 256 of its
        # own requests to wrap, which keeps a straggling reply to a timed-out
        # request from being mistaken for the answer to a later one.
        self._invoke_ids: dict[str, int] = {}
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        # (ip, invoke_id) -> reply bytes, or None while still waiting.
        self._pending: dict[tuple[str, int], Optional[bytes]] = {}
        self._reader_active = False
        self._sock: Optional[socket.socket] = None
        self._bound_port: Optional[int] = None
        # (ip, dnet, dadr, property_name) -> consecutive individual-read
        # failures, used to stop retrying a property a device clearly will
        # not answer. See read_point_properties.
        self._partial_fill_failures: dict[tuple, int] = {}
        # (ip, device_instance) -> current point-read batch size. Adaptive:
        # see _POINT_BATCH_INITIAL.
        self._point_batch: dict[tuple[str, int], int] = {}
        # (ip, device_instance) -> the largest point batch it has answered.
        self._point_batch_ok: dict[tuple[str, int], int] = {}
        # ip -> [confirmed requests sent, of those never answered]. A device
        # that drops requests costs a timeout for each; the engine reports it.
        self._request_counts: dict[str, list[int]] = {}
        # Per thread: whether its last confirmed request got no reply at all,
        # and (`lost`) the reads given up on after a second try (take_lost_reads).
        self._local = threading.local()
        # Devices that have answered a ReadPropertyMultiple, as
        # (ip, dnet, dadr): for those, an unanswered one is a lost datagram
        # rather than a stack without RPM.
        self._rpm_answered: set[tuple] = set()
        # The last _request_many's (seconds waited, last reply at, replies).
        self.last_wait: tuple = (0.0, None, 0)
        # ip -> recent reply times (seconds), for the adaptive timeout.
        self._reply_times: dict[str, deque] = {}
        # ip -> seconds spent waiting on requests that were never answered.
        self._lost_wait: dict[str, float] = {}
        # (bbmd_ip, ttl) once registered as a Foreign Device, else None.
        self._bbmd: Optional[tuple[str, int]] = None
        self._bbmd_registered_at: float = 0.0

    # -- Lifecycle --------------------------------------------------------

    def open(self) -> int:
        """Bind a UDP socket. Tries 47808 first (some devices hardcode the
        reply target), falls back to ephemeral. Returns the bound port."""
        if self._sock is not None:
            return self._bound_port or 0

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        # Never share 47808. With SO_REUSEADDR the bind succeeded alongside
        # BACnet software already running on this PC (a front-end, YABE, a
        # vendor tool), and the two then split each other's traffic: the
        # front-end lost replies and alarm notifications for as long as the
        # scan ran. On Windows a plain bind can still share the port with a
        # socket that allowed reuse, so ask for it exclusively.
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            # Large I-Am bursts arrive faster than they are read; a small
            # default buffer drops them without a trace.
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        except OSError:
            pass
        sock.settimeout(self.timeout)

        try:
            sock.bind(("", BACNET_PORT))
            self._bound_port = BACNET_PORT
            self._log(f"  Bound to BACnet port {BACNET_PORT}")
        except OSError:
            sock.bind(("", 0))
            self._bound_port = sock.getsockname()[1]
            self._log(f"  Port {BACNET_PORT} is in use by other BACnet software on "
                      f"this PC; using port {self._bound_port}. Devices answer "
                      f"most requests there, but broadcast I-Ams go to {BACNET_PORT}, "
                      f"so discovery may find fewer devices.")

        self._sock = sock
        return self._bound_port

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            finally:
                self._sock = None
                self._bound_port = None

    def __enter__(self) -> "BACnetClient":
        self.open()
        return self

    def __exit__(self, *_args) -> None:
        self.close()

    # -- Helpers ----------------------------------------------------------

    def _log(self, msg: str) -> None:
        log.debug(msg)
        try:
            self.callback(msg)
        except Exception:
            log.exception("log callback failed")

    def _next_invoke_id(self, ip: str = '') -> int:
        with self._lock:
            nxt = self._invoke_ids.get(ip, 0)
            for _ in range(256):
                nxt = (nxt + 1) % 256
                if (ip, nxt) not in self._pending:
                    break
            self._invoke_ids[ip] = nxt
            return nxt

    def request_counts(self, ip: str) -> tuple[int, int]:
        """(confirmed requests sent to `ip`, how many were never answered)."""
        with self._lock:
            sent, lost = self._request_counts.get(ip, (0, 0))
        return sent, lost

    def lost_wait(self, ip: str) -> float:
        """Seconds spent waiting on requests to `ip` that went unanswered."""
        with self._lock:
            return self._lost_wait.get(ip, 0.0)

    def timeout_for(self, ip: str) -> float:
        """How long to wait for `ip`: the configured timeout until it has
        answered a few requests, then _ADAPT_FACTOR times its slowest recent
        reply (at least _ADAPT_FLOOR, never more than the configured one)."""
        with self._lock:
            times = self._reply_times.get(ip)
            slowest = max(times) if times and len(times) >= _ADAPT_AFTER else None
        if slowest is None:
            return self.timeout
        return min(self.timeout, max(_ADAPT_FLOOR, _ADAPT_FACTOR * slowest))

    def last_request_unanswered(self) -> bool:
        """Whether this thread's last confirmed request got no reply at all,
        as opposed to a value, an error or a reject."""
        return getattr(self._local, 'unanswered', False)

    def _note_lost(self, obj_type: int | str, name: str) -> None:
        lost = getattr(self._local, 'lost', None)
        if lost is None:
            lost = self._local.lost = []
        lost.append((str(obj_type), name))

    def take_lost_reads(self) -> list[tuple[str, str]]:
        """[(object type, property name)] this thread gave up on since the
        last call: reads a device that was answering left unanswered twice.
        A property the device refused is not in it. On one site a controller
        dropping half its requests lost its clock and serial number, and
        nothing but the scan log said so."""
        lost = getattr(self._local, 'lost', None) or []
        self._local.lost = []
        return lost

    def _read_each(self, ip: str, obj_type: int | str, instance: int, names: list[str],
                   dnet: Optional[int] = None,
                   dadr: "str | int | bytes | None" = None) -> dict[str, Any]:
        """One ReadProperty per name: {name: value} for those that came back.

        A read the device left unanswered (not one it refused) is asked once
        more, provided the device answered something: a busy controller drops
        a request now and then, and losing modelName misnamed a DXR2 as a
        "Desigo PXC" with the PXC default password (2.14.1). A device that
        answers nothing is not asked twice.
        """
        out: dict[str, Any] = {}
        missed: list[str] = []
        for name in names:
            val = self.read_property(ip, obj_type, instance, name, dnet=dnet, dadr=dadr)
            if val is not None:
                out[name] = val
            elif self.last_request_unanswered():
                missed.append(name)
        if out:
            for name in missed:
                val = self.read_property(ip, obj_type, instance, name, dnet=dnet, dadr=dadr)
                if val is not None:
                    out[name] = val
                elif self.last_request_unanswered():
                    self._note_lost(obj_type, name)
        return out

    def _count_unanswered(self, ip: str) -> None:
        with self._lock:
            self._request_counts.setdefault(ip, [0, 0])[1] += 1

    def _throttle(self, ip: str) -> None:
        """Enforce rate_limit_ms between packets to the same IP."""
        if self.rate_limit_ms <= 0:
            return
        with self._lock:
            now = time.monotonic()
            slot = max(now, self._last_send.get(ip, 0.0) + self.rate_limit_ms / 1000.0)
            self._last_send[ip] = slot
        if slot > now:
            time.sleep(slot - now)

    # -- Broadcast discovery ---------------------------------------------

    def discover_who_is(self, target_ip: str = "255.255.255.255",
                        low: Optional[int] = None, high: Optional[int] = None,
                        dnet: Optional[int] = None,
                        extra_wait: float = 0.0,
                        wait: Optional[float] = None) -> list[dict[str, Any]]:
        """Send a Who-Is broadcast and collect I-Am responses.

        dnet restricts the broadcast to a single remote BACnet network
        (used for MSTP probing through routers). `wait` replaces the timeout
        as the listening window (chunked discovery listens briefly per chunk).
        """
        if self._sock is None:
            raise RuntimeError("BACnetClient not opened")

        pkt = codec.build_whois(low=low, high=high, dnet=dnet)
        try:
            self._sock.sendto(pkt, (target_ip, BACNET_PORT))
            if dnet is not None:
                self._log(f"  -> Who-Is to {target_ip} DNET={dnet}")
            else:
                self._log(f"  -> Who-Is broadcast to {target_ip}")
        except OSError as e:
            self._log(f"  Who-Is send error: {e}")
            return []

        window = self.timeout if wait is None else wait
        return self._collect_iam(deadline=time.time() + window + extra_wait,
                                 what=(None if (low, high) != (None, None) else
                                       "Who-Is" if dnet is None else f"Who-Is to network {dnet}"))

    def discover_who_is_networks(self, target_ip: str, dnets: "list[int]",
                                 extra_wait: float = 0.0,
                                 spacing_s: float = 0.05,
                                 unicast: bool = False) -> list[dict[str, Any]]:
        """Who-Is to several remote networks, collected in one window.

        Each routed I-Am carries the network it came from (SNET), so the
        replies need no per-network wait to tell them apart. `spacing_s`
        keeps the requests from landing on the routers all at once.

        `unicast` is for `target_ip` being one router rather than a
        broadcast address (see `codec.build_whois`).
        """
        if self._sock is None:
            raise RuntimeError("BACnetClient not opened")
        for i, dnet in enumerate(dnets):
            try:
                self._sock.sendto(codec.build_whois(dnet=dnet, unicast=unicast),
                                  (target_ip, BACNET_PORT))
            except OSError as e:
                self._log(f"  Who-Is send error (DNET {dnet}): {e}")
            if spacing_s and i < len(dnets) - 1:
                time.sleep(spacing_s)
        wanted = set(dnets)
        return [d for d in self._collect_iam(deadline=time.time() + self.timeout + extra_wait,
                                             what="routed Who-Is")
                if d.get('source_network') in wanted]

    # -- BBMD / foreign device -------------------------------------------

    def register_foreign_device(self, bbmd_ip: str, ttl: int = 60) -> bool:
        """Register with a BBMD so broadcasts reach beyond the local subnet.

        A Who-Is is a broadcast and broadcasts do not cross a router, so
        discovery is normally confined to the scanner's own subnet. Registering
        as a Foreign Device adds a time-limited entry to the BBMD's Foreign
        Device Table; Distribute-Broadcast-To-Network then reaches that BBMD's
        subnet and its peers, and replies come back as ordinary unicast.

        Returns True on an explicit success result. A BBMD that stays silent is
        treated as a failure — the alternative is a scan that quietly finds
        nothing and looks like an empty network.
        """
        if self._sock is None:
            raise RuntimeError("BACnetClient not opened")

        # Registering writes an entry into the BBMD's foreign-device table,
        # the one change this scanner makes anywhere. Keep it short-lived:
        # renewal (below) keeps a long scan registered, and an entry left by
        # a scan that stopped is gone within minutes, not hours.
        ttl = max(10, min(int(ttl), MAX_BBMD_TTL))
        pkt = codec.build_register_foreign_device(ttl)
        try:
            self._sock.sendto(pkt, (bbmd_ip, BACNET_PORT))
        except OSError as e:
            self._log(f"  BBMD registration send failed: {e}")
            return False

        deadline = time.time() + self.timeout
        old_timeout = self._sock.gettimeout()
        try:
            while time.time() < deadline:
                self._sock.settimeout(max(0.1, deadline - time.time()))
                try:
                    data, addr = self._sock.recvfrom(4096)
                except socket.timeout:
                    break
                except OSError as e:
                    # Windows: an ICMP port-unreachable for an earlier send.
                    log.debug("recvfrom: %s", e)
                    continue
                if addr[0] != bbmd_ip:
                    continue
                code = codec.parse_bvlc_result(data)
                if code is None:
                    continue
                if code == codec.BVLC_RESULT_SUCCESS:
                    self._bbmd = (bbmd_ip, ttl)
                    self._bbmd_registered_at = time.monotonic()
                    self._log(f"  Registered with BBMD {bbmd_ip} (TTL {ttl}s)")
                    return True
                self._log(f"  BBMD {bbmd_ip} refused registration: "
                          f"{codec.bvlc_result_name(code)}")
                return False
        finally:
            self._sock.settimeout(old_timeout)

        self._log(f"  BBMD {bbmd_ip} did not answer the registration request")
        return False

    def _reregister_if_stale(self) -> None:
        """Re-register before the BBMD's TTL lapses.

        A large site can take longer to scan than the TTL, and once the entry
        expires the BBMD stops forwarding — the scan would simply stop finding
        devices partway through, with nothing to say why.
        """
        if not self._bbmd:
            return
        bbmd_ip, ttl = self._bbmd
        # Renew at two thirds of the TTL; the spec grants a 30s grace period
        # on top, so this is comfortably early without being chatty.
        if time.monotonic() - self._bbmd_registered_at < ttl * 2 / 3:
            return
        self._log(f"  Renewing BBMD registration with {bbmd_ip}")
        self.register_foreign_device(bbmd_ip, ttl)

    def discover_who_is_via_bbmd(self, low: Optional[int] = None,
                                 high: Optional[int] = None,
                                 extra_wait: float = 0.0,
                                 wait: Optional[float] = None) -> list[dict[str, Any]]:
        """Who-Is through the registered BBMD instead of a local broadcast."""
        if self._sock is None:
            raise RuntimeError("BACnetClient not opened")
        if not self._bbmd:
            raise RuntimeError("not registered with a BBMD")

        self._reregister_if_stale()
        bbmd_ip, _ttl = self._bbmd
        pkt = codec.build_whois_distribute(low=low, high=high)
        try:
            self._sock.sendto(pkt, (bbmd_ip, BACNET_PORT))
            self._log(f"  -> Who-Is distributed via BBMD {bbmd_ip}")
        except OSError as e:
            self._log(f"  BBMD Who-Is send error: {e}")
            return []
        window = self.timeout if wait is None else wait
        return self._collect_iam(deadline=time.time() + window + extra_wait,
                                 what=None if (low, high) != (None, None) else "Who-Is through the BBMD")

    def discover_routers(self, target_ip: str = "255.255.255.255") -> tuple[list[dict], list[int]]:
        """Send Who-Is-Router-To-Network. Returns (routers, networks)."""
        if self._sock is None:
            raise RuntimeError("BACnetClient not opened")

        pkt = codec.build_whois_router_to_network()
        try:
            self._sock.sendto(pkt, (target_ip, BACNET_PORT))
        except OSError as e:
            self._log(f"  Router discovery send error: {e}")
            return [], []

        routers: list[dict[str, Any]] = []
        networks: set[int] = set()
        started, last = time.time(), None
        deadline = started + self.timeout

        old_timeout = self._sock.gettimeout()
        try:
            while time.time() < deadline:
                # The time left, not the whole timeout: one unrelated datagram
                # just before the end used to stretch the window to twice its
                # length (audit 2026-11-21).
                self._sock.settimeout(max(0.01, deadline - time.time()))
                try:
                    data, addr = self._sock.recvfrom(4096)
                except socket.timeout:
                    break
                except OSError as e:
                    # Windows: an ICMP port-unreachable for an earlier send.
                    log.debug("recvfrom: %s", e)
                    continue
                parsed = codec.parse_iam_router(data)
                if parsed:
                    # Relayed through a BBMD: the router is the origin, not
                    # the BBMD the datagram came from.
                    ip, port = codec.forwarded_origin(data) or addr
                    networks.update(parsed)
                    last = time.time() - started
                    # A router can be heard twice, directly and through a
                    # BBMD: one entry each, its networks merged.
                    known = next((r for r in routers if r['ip'] == ip), None)
                    if known is None:
                        routers.append({'ip': ip, 'port': port, 'networks': list(parsed)})
                        self._log(f"  Router at {ip} -> networks: {parsed}")
                    elif set(parsed) - set(known['networks']):
                        known['networks'] = sorted(set(known['networks']) | set(parsed))
                        self._log(f"  Router at {ip} -> networks: {known['networks']}")
        finally:
            self._sock.settimeout(old_timeout)
        self._log_wait("Who-Is-Router-To-Network", deadline - started, last, len(routers))
        return routers, sorted(networks)

    def discover_routers_unicast(self, ips: "list[str]", pace_s: float = 0.002,
                                 wait: Optional[float] = None) -> list[dict[str, Any]]:
        """Who-Is-Router-To-Network sent to each address directly.

        The standard has a router broadcast its I-Am-Router-To-Network, and a
        broadcast on a remote subnet never reaches the scanner, so most
        routers on another subnet stay quiet here. Some answer the requester
        directly, and for those this is the cheapest way to learn the network
        numbers behind them: one window for every address at once.
        """
        if self._sock is None:
            raise RuntimeError("BACnetClient not opened")
        pkt = codec.build_whois_router_to_network(unicast=True)
        for ip in ips:
            try:
                self._sock.sendto(pkt, (ip, BACNET_PORT))
            except OSError as e:
                log.debug("Who-Is-Router-To-Network to %s: %s", ip, e)
            if pace_s:
                time.sleep(pace_s)
        wanted = set(ips)
        routers: dict[str, set[int]] = {}
        deadline = time.monotonic() + (self.timeout if wait is None else wait)
        for data, addr in self._receive_until(deadline):
            nets = codec.parse_iam_router(data)
            if not nets:
                continue
            ip = (codec.forwarded_origin(data) or addr)[0]
            if ip in wanted:
                routers.setdefault(ip, set()).update(nets)
        return [{'ip': ip, 'port': BACNET_PORT, 'networks': sorted(nets)}
                for ip, nets in routers.items()]

    def read_bbmd_tables(self, ips: "list[str]", stop_fn=None,
                         pace_s: float = 0.002) -> dict[str, dict[str, Any]]:
        """Read the broadcast and foreign-device tables of every BBMD among `ips`.

        Read-Broadcast-Distribution-Table goes to every address; a BBMD
        answers with its table and anything else with a NAK or silence. The
        BBMDs then get Read-Foreign-Device-Table. Both are reads: nothing is
        registered and no table changes. Returns ``{ip: {'bdt': [...],
        'fdt': [...] or None}}`` for the BBMDs only.
        """
        if self._sock is None:
            raise RuntimeError("BACnetClient not opened")
        bdts = self._bvll_query(ips, codec.build_read_bdt(), codec.parse_read_bdt_ack,
                                codec.BVLC_RESULT_READ_BDT_NAK, stop_fn, pace_s)
        fdts = self._bvll_query(list(bdts), codec.build_read_fdt(), codec.parse_read_fdt_ack,
                                codec.BVLC_RESULT_READ_FDT_NAK, stop_fn, pace_s)
        return {ip: {'bdt': bdt, 'fdt': fdts.get(ip)} for ip, bdt in bdts.items()}

    def _bvll_query(self, ips: "list[str]", pkt: bytes, parser, nak: int,
                    stop_fn, pace_s: float) -> dict[str, Any]:
        """Send one BVLL request to each address; collect the acknowledgements.

        Stops listening early once every address has answered one way or the
        other, so a segment of devices that NAK promptly costs milliseconds.
        """
        if not ips:
            return {}
        for ip in ips:
            if stop_fn and stop_fn():
                return {}
            try:
                self._sock.sendto(pkt, (ip, BACNET_PORT))
            except OSError as e:
                log.debug("BVLL query to %s: %s", ip, e)
            if pace_s:
                time.sleep(pace_s)
        pending = set(ips)
        acks: dict[str, Any] = {}
        started = time.monotonic()
        last: list[float] = []                  # when the latest answer came

        def deadline() -> float:
            end = started + self.timeout
            if last:
                end = min(end, last[0] + max(_QUIET_AFTER_S, last[0] - started))
            return end

        for data, addr in self._receive_until(deadline, done=lambda: not pending):
            if addr[0] not in pending:
                continue
            parsed = parser(data)
            if parsed is not None:
                acks[addr[0]] = parsed
                pending.discard(addr[0])
            elif codec.parse_bvlc_result(data) == nak:
                pending.discard(addr[0])
            else:
                continue
            last[:] = [time.monotonic()]
        return acks

    def _receive_until(self, deadline, done=None):
        """Yield ``(data, addr)`` for every datagram until `deadline` (a time,
        or a function giving the time, which may move it), or until `done()`
        says there is nothing left to wait for. Discovery phase only: nothing
        else may be reading the socket."""
        assert self._sock is not None
        old_timeout = self._sock.gettimeout()
        try:
            while not (done and done()):
                remaining = (deadline() if callable(deadline) else deadline) - time.monotonic()
                if remaining <= 0:
                    return
                self._sock.settimeout(remaining)
                try:
                    data, addr = self._sock.recvfrom(4096)
                except socket.timeout:
                    return
                except OSError as e:
                    # Windows: an ICMP port-unreachable for an earlier send.
                    log.debug("recvfrom: %s", e)
                    continue
                yield data, addr
        finally:
            self._sock.settimeout(old_timeout)

    def _log_wait(self, what: Optional[str], waited: float, last: Optional[float],
                  n: int) -> None:
        """When the last answer of a discovery wait came, in the scan log: the
        waits are fixed lengths (`waited` is the planned one), and a site's
        log shows how long each needs to be before any is shortened (audit
        2026-11-21). `what` None says nothing: chunked Who-Is, one wait per
        instance range, would fill the log."""
        if what is None:
            return
        if last is None:
            self._log(f"    ({what}: no answer in the {waited:.1f} s wait)")
        else:
            self._log(f"    ({what}: {n} answer(s), the last {last:.1f} s into the "
                      f"{waited:.1f} s wait)")

    def _collect_iam(self, deadline: float,
                     what: Optional[str] = "Who-Is") -> list[dict[str, Any]]:
        assert self._sock is not None
        out: list[dict[str, Any]] = []
        seen: dict[tuple[str, int], dict[str, Any]] = {}
        per_ip: dict[str, int] = {}
        flooding: set[str] = set()
        old_timeout = self._sock.gettimeout()
        started, last = time.time(), None
        try:
            while time.time() < deadline:
                remaining = max(0.1, deadline - time.time())
                self._sock.settimeout(remaining)
                try:
                    data, addr = self._sock.recvfrom(4096)
                except socket.timeout:
                    break
                except OSError as e:
                    # Windows: an ICMP port-unreachable for an earlier send.
                    log.debug("recvfrom: %s", e)
                    continue
                device = codec.parse_iam(data, addr)
                if device is None:
                    continue
                key = (device.ip, device.instance)
                if key in seen:
                    # Heard both through a BBMD and directly: it is direct.
                    if not device.relayed:
                        seen[key]['relayed'] = False
                    continue
                if per_ip.get(device.ip, 0) >= _IAM_PER_IP_LIMIT:
                    if device.ip not in flooding:
                        flooding.add(device.ip)
                        self._log(f"  [!] {device.ip} sent I-Ams for more than "
                                  f"{_IAM_PER_IP_LIMIT} devices; ignoring the rest "
                                  f"from it")
                    continue
                if len(out) >= _IAM_TOTAL_LIMIT:
                    self._log(f"  [!] More than {_IAM_TOTAL_LIMIT} devices answered "
                              f"one Who-Is; ignoring the rest")
                    break
                per_ip[device.ip] = per_ip.get(device.ip, 0) + 1
                seen[key] = _iam_to_dict(device)
                out.append(seen[key])
                last = time.time() - started
                # v2.1.2: Don't log per-I-Am here. The engine applies a
                # target-spec filter to the results and logs the kept
                # devices (and a summary of how many were dropped).
                # Logging every raw I-Am was misleading because users
                # saw out-of-range IPs in the log and assumed they'd
                # be deep-scanned.
        finally:
            self._sock.settimeout(old_timeout)
        self._log_wait(what, deadline - started, last, len(out))
        return out

    # -- ReadProperty -----------------------------------------------------

    def read_property(self, ip: str, obj_type: int | str, obj_instance: int,
                      prop_id: int | str, array_index: Optional[int] = None,
                      dnet: Optional[int] = None,
                      dadr: "str | int | bytes | None" = None,
                      raw: bool = False) -> Any:
        """Issue a ReadProperty request and return the decoded value.

        For MSTP devices behind a router, pass `dnet`=source_network and
        `dadr`=source_address from the IAm response. `ip` is then the
        router's IP (where UDP unicast goes); the NPDU carries the DNET/DADR
        so the router forwards across the MSTP trunk.

        `raw` returns the encoded value instead (see
        `codec.parse_read_property_ack_raw`).
        """
        self._throttle(ip)
        invoke_id = self._next_invoke_id(ip)
        pkt = codec.build_read_property(obj_type, obj_instance, prop_id,
                                        array_index=array_index, invoke_id=invoke_id,
                                        dnet=dnet, dadr=dadr)
        return self._request_response(
            ip, pkt, invoke_id,
            parser=codec.parse_read_property_ack_raw if raw else codec.parse_read_property_ack)

    def read_property_multiple(self, ip: str, obj_type: int | str, obj_instance: int,
                               prop_ids: list[int | str],
                               dnet: Optional[int] = None,
                               dadr: "str | int | bytes | None" = None) -> dict[int, Any]:
        """Issue a ReadPropertyMultiple request; returns {prop_id: value}.

        See `read_property` for MSTP routing semantics.
        """
        self._throttle(ip)
        invoke_id = self._next_invoke_id(ip)
        pkt = codec.build_read_property_multiple(obj_type, obj_instance, prop_ids,
                                                 invoke_id=invoke_id,
                                                 dnet=dnet, dadr=dadr)
        result = self._request_response(ip, pkt, invoke_id, parser=_rpm_values)
        if result:
            with self._lock:
                self._rpm_answered.add((ip, dnet, str(dadr)))
        return result or {}

    def _request_response(self, ip: str, pkt: bytes, expected_invoke_id: int,
                          parser: Callable[[bytes], Any]) -> Any:
        """Send one packet and wait for the matching response.

        A reply is matched on source IP *and* invoke ID; anything else is
        discarded. This is critical because the socket is shared and bound to
        port 47808, where I-Am broadcasts, COV notifications, and stale
        replies from prior requests regularly arrive. Without this filtering,
        responses from different devices got parsed under the wrong request's
        context, producing column-swapped values in the Points tab (observed on
        Trane Tracer against a busy site segment).

        Several threads may wait at once, each for its own device. There is no
        background receive thread: one waiter at a time reads the socket and
        files every reply it receives under the request it answers, and the
        others wait to be handed theirs (or to take over reading once the
        current reader is done). Until v2.7 a single lock serialized every
        request, so a site's controllers were deep-scanned strictly one after
        another.
        """
        assert self._sock is not None
        key = (ip, expected_invoke_id)
        self._local.unanswered = True
        with self._lock:
            self._pending[key] = None
            counts = self._request_counts.setdefault(ip, [0, 0])
            counts[0] += 1
        try:
            try:
                self._sock.sendto(pkt, (ip, BACNET_PORT))
            except OSError as e:
                self._log(f"  sendto {ip} failed: {e}")
                self._count_unanswered(ip)
                return None

            sent_at = time.monotonic()
            deadline = sent_at + self.timeout_for(ip)
            while True:
                with self._cond:
                    data = self._pending.get(key)
                    if data is None:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            self._request_counts[ip][1] += 1
                            self._lost_wait[ip] = (self._lost_wait.get(ip, 0.0)
                                                   + time.monotonic() - sent_at)
                            return None
                        if self._reader_active:
                            self._cond.wait(remaining)
                            continue
                        self._reader_active = True
                if data is not None:
                    break
                try:
                    timed_out = self._read_and_route(remaining)
                finally:
                    with self._cond:
                        self._reader_active = False
                        self._cond.notify_all()
                with self._lock:
                    if self._pending.get(key) is None and timed_out:
                        self._request_counts[ip][1] += 1
                        self._lost_wait[ip] = (self._lost_wait.get(ip, 0.0)
                                               + time.monotonic() - sent_at)
                        return None
        finally:
            with self._lock:
                self._pending.pop(key, None)

        self._local.unanswered = False
        with self._lock:
            self._reply_times.setdefault(ip, deque(maxlen=_ADAPT_WINDOW)).append(
                time.monotonic() - sent_at)

        # It's our reply — parse and return
        try:
            return parser(data)
        except Exception as e:
            log.debug("parse error from %s: %s", ip, e)
            return None

    def _read_and_route(self, timeout: float) -> bool:
        """Read one datagram and file it under the request it answers.

        Only the thread holding the reader role calls this. Returns True when
        the read timed out, which — since `timeout` is the reader's own
        remaining time — means the reader's request has run out of time.

        A reply is routed on its (source IP, invoke ID). `None` for the invoke
        ID means the packet carries none at all — an Unconfirmed-Request such
        as an I-Am, an unconfirmed COV notification, or an unconfirmed event
        notification. The devices we are polling emit those on their own
        schedule and we are bound to 47808, so they land here routinely on a
        live segment. They are never a reply: drop them. (Before v2.0.3 the
        first such packet aborted the read and silently lost the point.)
        """
        assert self._sock is not None
        old_timeout = self._sock.gettimeout()
        try:
            self._sock.settimeout(max(timeout, 0.001))
            try:
                data, addr = self._sock.recvfrom(4096)
            except socket.timeout:
                return True
            except OSError as e:
                # Windows reports an ICMP port-unreachable from an earlier
                # send as an error on the next receive. It says nothing about
                # the request being waited on.
                log.debug("recvfrom: %s", e)
                return False
        finally:
            self._sock.settimeout(old_timeout)

        got_id = _extract_invoke_id(data)
        if got_id is None:
            return False
        key = (addr[0], got_id)
        with self._cond:
            if key in self._pending and self._pending[key] is None:
                self._pending[key] = data
                self._cond.notify_all()
            else:
                log.debug("discarded unmatched packet from %s (invoke %s)", addr[0], got_id)
        return False

    def _request_many(self, requests: "list[tuple]",
                      parser: Callable[[bytes], Any],
                      stop_fn=None, pace_s: float = 0.002,
                      timeout: Optional[float] = None,
                      quiet: bool = False) -> dict[Any, Any]:
        """Send one request to each of many devices and gather the replies.

        `requests` is ``[(ip, packet, invoke_id)]``, at most one per IP. The
        packets go out back to back (spaced by `pace_s`) and then the replies
        are collected for one timeout period, so probing a few hundred
        addresses costs about one timeout rather than one per address.
        Returns ``{ip: parsed reply}`` for the addresses that answered.

        A fourth element, ``(ip, packet, invoke_id, label)``, keys the result
        by `label` instead — for several requests through one router, told
        apart by their invoke IDs.

        `quiet` ends the wait once answers have stopped (_QUIET_AFTER_S).
        """
        assert self._sock is not None
        keys = {(r[0], r[2]): (r[3] if len(r) > 3 else r[0]) for r in requests}
        with self._lock:
            for key in keys:
                self._pending[key] = None
        try:
            for ip, pkt, _inv, *_label in requests:
                if stop_fn and stop_fn():
                    break
                try:
                    self._sock.sendto(pkt, (ip, BACNET_PORT))
                except OSError as e:
                    log.debug("sendto %s failed: %s", ip, e)
                if pace_s:
                    time.sleep(pace_s)
            started = time.monotonic()
            deadline = started + (self.timeout if timeout is None else timeout)
            heard, last = 0, None
            while time.monotonic() < deadline:
                with self._lock:
                    n = sum(1 for k in keys if self._pending.get(k) is not None)
                if n > heard:
                    heard, last = n, time.monotonic() - started
                if n == len(keys):
                    break
                if stop_fn and stop_fn():
                    break
                elapsed = time.monotonic() - started
                if quiet and last is not None and elapsed - last >= max(_QUIET_AFTER_S, last):
                    break
                self._read_and_route(min(0.25, deadline - time.monotonic()))
            with self._lock:
                n = sum(1 for k in keys if self._pending.get(k) is not None)
            if n > heard:
                heard, last = n, time.monotonic() - started
            # (seconds waited, when the last reply came or None, replies) for
            # callers that log their wait (see _log_wait).
            self.last_wait = (min(time.monotonic(), deadline) - started, last, heard)
            out: dict[str, Any] = {}
            with self._lock:
                answered = {k: self._pending.get(k) for k in keys}
            for key, data in answered.items():
                if data is None:
                    continue
                try:
                    out[keys[key]] = parser(data)
                except Exception as e:
                    log.debug("parse error from %s: %s", key[0], e)
            return out
        finally:
            with self._lock:
                for key in keys:
                    self._pending.pop(key, None)

    # -- Unicast discovery -------------------------------------------------

    def discover_unicast(self, ips: "list[str]", stop_fn=None,
                         batch: int = 256) -> list[dict[str, Any]]:
        """Find BACnet devices by asking each address directly.

        Who-Is is a broadcast and does not cross a router, so a controller on
        another subnet stays invisible to it even when unicast traffic to it
        is routed fine — the usual arrangement when the building system sits
        on its own VLAN. A ReadProperty of the Device object's
        objectIdentifier at the wildcard instance 4194303 is answered by any
        device as if addressed to its own instance, so it returns the device
        instance over plain unicast. Devices that predate the wildcard (it
        arrived with protocol revision 4) answer with an error instead; those
        are counted and reported but cannot be enumerated this way.

        Returns device dicts shaped like I-Am results, with
        ``discovered_via='unicast'``.
        """
        if self._sock is None:
            raise RuntimeError("BACnetClient not opened")
        found: dict[str, int] = {}
        answered: set[str] = set()
        refused = 0
        waits: list[tuple] = []

        def ask(addresses: "list[str]", wait: Optional[float] = None) -> None:
            nonlocal refused
            for i in range(0, len(addresses), batch):
                if stop_fn and stop_fn():
                    break
                reqs = []
                for ip in addresses[i:i + batch]:
                    inv = self._next_invoke_id(ip)
                    reqs.append((ip, codec.build_read_property(
                        'Device', 4194303, 'objectIdentifier', invoke_id=inv), inv))
                replies = self._request_many(reqs, parser=codec.parse_read_property_ack,
                                             stop_fn=stop_fn, quiet=True, timeout=wait)
                waits.append(self.last_wait)
                for ip, value in replies.items():
                    answered.add(ip)
                    if (isinstance(value, tuple) and len(value) == 2
                            and value[0] == 'Device' and isinstance(value[1], int)):
                        found[ip] = value[1]
                    else:
                        refused += 1

        ask(list(ips))
        if waits:
            lasts = [w[1] for w in waits if w[1] is not None]
            self._log_wait("unicast probe", max(w[0] for w in waits),
                           max(lasts) if lasts else None, sum(w[2] for w in waits))
        # Ask the silent addresses once more: a controller on a lossy link
        # can miss one probe (on one site a different controller went
        # missing from each of two scans). Only where something answered,
        # so an empty or unreachable range costs nothing extra.
        silent = [ip for ip in ips if ip not in answered]
        if found and silent and not (stop_fn and stop_fn()):
            before = len(found)
            # The devices here answered within `slowest` the first time: the
            # second ask waits four times that (3 s at least), not the whole
            # timeout, for addresses that are most likely empty.
            slowest = max((w[1] for w in waits if w[1] is not None), default=self.timeout)
            ask(silent, wait=min(self.timeout, max(2 * _QUIET_AFTER_S, 4 * slowest)))
            if len(found) > before:
                self._log(f"  Asked {len(silent)} silent address(es) again; "
                          f"{len(found) - before} answered the second time.")
        if refused:
            self._log(f"  {refused} address(es) answered on 47808 but not at the "
                      f"wildcard device instance (pre-2004 BACnet stacks); they "
                      f"need --bbmd or a scan from their own subnet.")

        devices = self._describe_many(found, stop_fn)
        for dev in devices:
            dev['discovered_via'] = 'unicast'
        return devices

    _DESCRIBE = ['vendorIdentifier', 'maxApduLengthAccepted', 'segmentationSupported']

    def _describe_many(self, found: "dict[str, int]", stop_fn=None) -> list[dict[str, Any]]:
        """`_describe_found` for many devices on their own addresses at once:
        one ReadPropertyMultiple to each, the replies gathered in one window.
        One after another, a remote subnet of a hundred controllers cost a
        round trip each, and a timeout for each one that dropped its request.
        Devices that don't answer it are read one property at a time."""
        if not found:
            return []
        reqs = []
        for ip, instance in found.items():
            inv = self._next_invoke_id(ip)
            reqs.append((ip, codec.build_read_property_multiple(
                'Device', instance, self._DESCRIBE, invoke_id=inv), inv))
        replies = self._request_many(reqs, parser=_rpm_values, stop_fn=stop_fn, quiet=True)
        out = []
        for ip, instance in found.items():
            if stop_fn and stop_fn():
                break
            info = replies.get(ip)
            out.append(self._found_dict(ip, instance, info) if info
                       else self._describe_found(ip, instance))
        return out

    def _found_dict(self, ip: str, instance: int, info: dict, dnet: Optional[int] = None,
                    mac: Optional[int] = None) -> dict[str, Any]:
        vendor_id = info.get(PROP_IDS['vendorIdentifier'])
        seg = info.get(PROP_IDS['segmentationSupported'])
        max_apdu = info.get(PROP_IDS['maxApduLengthAccepted'])
        return _iam_to_dict(IAmDevice(
            ip=ip, port=BACNET_PORT, instance=instance,
            max_apdu=max_apdu if isinstance(max_apdu, int) else None,
            segmentation=({0: "Both", 1: "Transmit", 2: "Receive", 3: "None"}
                          .get(seg, str(seg)) if seg is not None else None),
            vendor_id=vendor_id if isinstance(vendor_id, int) else None,
            source_network=dnet,
            source_address=str(mac) if mac is not None else None,
        ))

    def _describe_found(self, ip: str, instance: int, dnet: Optional[int] = None,
                        mac: Optional[int] = None) -> dict[str, Any]:
        """Fill in what an I-Am would have said about a device found by a read."""
        dadr = mac
        names = self._DESCRIBE
        info = self.read_property_multiple(ip, 'Device', instance, names,
                                           dnet=dnet, dadr=dadr)
        if not info:
            info = {PROP_IDS[name]: val for name, val in self._read_each(
                ip, 'Device', instance, names, dnet=dnet, dadr=dadr).items()}
        return self._found_dict(ip, instance, info, dnet=dnet, mac=mac)

    def probe_mstp_macs(self, router_ip: str, dnet: int, macs: "list[int]",
                        stop_fn=None, in_flight: int = 2,
                        timeout: Optional[float] = None,
                        progress=None) -> list[dict[str, Any]]:
        """Find the devices on one MS/TP network by asking each address.

        For a trunk behind a router on another subnet, where a routed Who-Is
        reaches the devices but their I-Am broadcasts never come back across
        the subnet boundary. The wildcard Device read (see `discover_unicast`)
        is a confirmed request, so its answer is routed back to the scanner
        like any other reply.

        Only `in_flight` addresses are asked at a time (two), each request
        waits at least three seconds for its answer, and the rate limit
        applies between them. An absent MS/TP node costs the trunk a reply
        timeout (about a quarter of a second) on every request, the trunk is
        shared with the building's own traffic, and on a 9,600-baud or busy
        trunk four back-to-back requests filled the router's queue ahead of
        the building's own. Returns device dicts with
        ``discovered_via='mac-probe'``.
        """
        if self._sock is None:
            raise RuntimeError("BACnetClient not opened")
        timeout = max(3.0, timeout or 0.0)
        found: dict[int, int] = {}
        for i in range(0, len(macs), max(1, in_flight)):
            if stop_fn and stop_fn():
                break
            self._throttle(router_ip)
            reqs = []
            for mac in macs[i:i + max(1, in_flight)]:
                inv = self._next_invoke_id(router_ip)
                reqs.append((router_ip, codec.build_read_property(
                    'Device', 4194303, 'objectIdentifier', invoke_id=inv,
                    dnet=dnet, dadr=mac), inv, mac))
            replies = self._request_many(reqs, parser=codec.parse_read_property_ack,
                                         stop_fn=stop_fn, pace_s=0, timeout=timeout)
            for mac, value in replies.items():
                if (isinstance(value, tuple) and len(value) == 2
                        and value[0] == 'Device' and isinstance(value[1], int)):
                    found[mac] = value[1]
            if progress:
                progress(min(i + max(1, in_flight), len(macs)), len(macs))
        devices = []
        for mac, instance in sorted(found.items()):
            if stop_fn and stop_fn():
                break
            dev = self._describe_found(router_ip, instance, dnet=dnet, mac=mac)
            dev['discovered_via'] = 'mac-probe'
            devices.append(dev)
        return devices

    # -- High-level deep scan --------------------------------------------

    def read_device_info(self, ip: str, instance: int,
                         prop_names: Optional[list[str]] = None,
                         prefer_multiple: bool = True,
                         dnet: Optional[int] = None,
                         dadr: "str | int | bytes | None" = None) -> dict[str, str]:
        """Read a bundle of device-level properties. Tries RPM first.

        Pass `dnet`/`dadr` for MSTP devices behind a router (see `read_property`).
        """
        prop_names = prop_names or DEFAULT_DEVICE_PROPERTIES
        prop_num_to_key = {}
        for name in prop_names:
            num = PROP_IDS.get(name)
            if num is not None:
                # map to readable key
                key = name.replace('-', '_').replace(' ', '_')
                prop_num_to_key[num] = key

        props: dict[str, str] = {}

        if prefer_multiple:
            try:
                rpm_result = self.read_property_multiple(
                    ip, 'Device', instance, list(prop_num_to_key.keys()),
                    dnet=dnet, dadr=dadr,
                )
                if rpm_result:
                    for num, val in rpm_result.items():
                        if num in prop_num_to_key and val is not None:
                            props[prop_num_to_key[num]] = _stringify(val)
                    if props:
                        return props
            except Exception as e:
                log.debug("RPM device read failed on %s: %s, falling back", ip, e)

        # Fallback: one ReadProperty per property
        for name, val in self._read_each(ip, 'Device', instance, prop_names,
                                         dnet=dnet, dadr=dadr).items():
            props[name.replace('-', '_').replace(' ', '_')] = _stringify(val)

        return props

    # Device properties that say how a device is doing rather than what it is:
    # read in a request of their own, so a device that refuses one of them
    # (or whose answer would not fit) does not lose its identity read.
    STATUS_PROPERTIES = ['systemStatus', 'databaseRevision', 'serialNumber', 'localDate',
                         'localTime', 'utcOffset', 'daylightSavingsStatus',
                         'lastRestartReason']

    def read_device_status(self, ip: str, instance: int, prefer_multiple: bool = True,
                           dnet: Optional[int] = None,
                           dadr: "str | int | bytes | None" = None) -> dict[str, Any]:
        """{property name: value} for STATUS_PROPERTIES the device answers.

        One ReadPropertyMultiple; a device that won't do that is asked only
        for its status and clock, one property at a time. A device that has
        answered ReadPropertyMultiple before is asked twice before that: one
        lost datagram cost a controller on a lossy link its clock, serial
        number, database revision and last restart.
        """
        raw: dict[int, Any] = {}
        lost_rpm = False
        if prefer_multiple:
            raw = self.read_property_multiple(ip, 'Device', instance, self.STATUS_PROPERTIES,
                                              dnet=dnet, dadr=dadr)
            if (not raw and self.last_request_unanswered()
                    and (ip, dnet, str(dadr)) in self._rpm_answered):
                raw = self.read_property_multiple(ip, 'Device', instance,
                                                  self.STATUS_PROPERTIES, dnet=dnet, dadr=dadr)
                lost_rpm = not raw and self.last_request_unanswered()
        if not raw:
            each = ['systemStatus', 'localDate', 'localTime']
            raw = {PROP_IDS[n]: v for n, v in self._read_each(
                ip, 'Device', instance, each, dnet=dnet, dadr=dadr).items()}
            if lost_rpm:
                # Asked twice in the batched read and not asked again.
                for n in self.STATUS_PROPERTIES:
                    if n not in each:
                        self._note_lost('Device', n)
        names = {PROP_IDS[n]: n for n in self.STATUS_PROPERTIES}
        return {names[k]: v for k, v in raw.items() if k in names and v is not None}

    def read_object_list_count(self, ip: str, instance: int,
                               dnet: Optional[int] = None,
                               dadr: "str | int | bytes | None" = None) -> int:
        """Read just the `objectList` length. Cheap preliminary read so
        callers can classify the device before committing to a full
        enumeration depth. Returns 0 if the device doesn't respond.
        """
        count = self.read_property(ip, 'Device', instance, 'objectList',
                                   array_index=0, dnet=dnet, dadr=dadr)
        return count if isinstance(count, int) and count > 0 else 0

    def read_object_list_entries(self, ip: str, instance: int,
                                 indices: list[int],
                                 dnet: Optional[int] = None,
                                 dadr: "str | int | bytes | None" = None,
                                 stop_fn=None,
                                 max_apdu: Optional[int] = None,
                                 prefer_multiple: bool = True) -> list[tuple[str, int]]:
        """Read specified array indices from `objectList`. Caller decides
        which indices (enables interleaving by object type, see engine).

        `stop_fn`, if given, is called after each read; returning True
        aborts enumeration (plumbing for the STOP button).

        Entries that time out or fail to parse are skipped, so the returned
        list is NOT positionally aligned with `indices`. Callers that need to
        know which array index each entry came from must use
        `read_object_list_entries_indexed` instead — pairing this list back
        against `indices` by position silently misattributes every entry after
        the first failed read.
        """
        return [entry for _idx, entry in self.read_object_list_entries_indexed(
            ip, instance, indices, dnet=dnet, dadr=dadr, stop_fn=stop_fn,
            max_apdu=max_apdu, prefer_multiple=prefer_multiple)]

    def read_object_list_entries_indexed(
            self, ip: str, instance: int,
            indices: list[int],
            dnet: Optional[int] = None,
            dadr: "str | int | bytes | None" = None,
            stop_fn=None,
            max_apdu: Optional[int] = None,
            prefer_multiple: bool = True) -> list[tuple[int, tuple[str, int]]]:
        """As `read_object_list_entries`, but pairs each entry with the array
        index it was actually read from.

        Reads that time out or return an unparseable value are omitted, so the
        result is shorter than `indices` whenever the device drops a request.
        Returning the index alongside the entry is what lets callers stay
        aligned across those gaps.

        With `prefer_multiple`, indices are batched into ReadPropertyMultiple
        requests carrying propertyArrayIndex — one round trip per ~30-100
        objects instead of per object. A batch the device aborts is halved and
        asked again; a device that refuses batched requests outright, or even
        small batches, is read one index at a time.

        A device whose batches have already worked is on a lossy link when
        one goes unanswered, not out of room: that batch is asked for again
        at the same size before it is halved, the size grows back once
        answers return, and it is never switched to one read per index for
        good. On one site three controllers dropped to single reads after a
        burst of lost packets and took minutes each, a 5 s timeout per loss.
        """
        if not prefer_multiple or len(indices) < 2:
            return self._object_list_one_by_one(ip, instance, indices,
                                                dnet, dadr, stop_fn)

        out: list[tuple[int, tuple[str, int]]] = []
        batch_size = self._object_list_batch_size(max_apdu)
        worked = 0           # the largest batch this device has answered
        retried = False      # this batch has already been asked for twice
        misses = 0           # failed exchanges in a row
        pos = 0
        while pos < len(indices):
            if stop_fn and stop_fn():
                break
            batch = indices[pos:pos + batch_size]
            got = self._object_list_rpm_batch(ip, instance, batch, dnet, dadr)
            if got is _REFUSED or (got is None and not worked
                                   and batch_size <= _RPM_MIN_BATCH):
                # Refused (Error, Reject), or silent even to small batches
                # before any worked: no batched reads here.
                self._log("    %s does not answer batched objectList reads; "
                          "falling back to one read per index" % ip)
                out.extend(self._object_list_one_by_one(
                    ip, instance, indices[pos:], dnet, dadr, stop_fn))
                break
            if got is None:
                misses += 1
                if misses >= _OBJECT_LIST_GIVE_UP:
                    self._log(f"    [!] {ip} stopped answering objectList reads; "
                              f"stopping at index {batch[0]}")
                    break
                if batch_size <= worked and not retried:
                    # The answer fits (this size worked): a lost datagram.
                    retried = True
                    continue
                retried = False
                if batch_size > _RPM_MIN_BATCH:
                    # Silence or an Abort: the answer may not fit.
                    batch_size = max(_RPM_MIN_BATCH, batch_size // 2)
                    continue
                # Batches worked here before: a bad patch. Read a few one at
                # a time, then try batches again.
                chunk = indices[pos:pos + _RPM_MIN_BATCH]
                single = self._object_list_one_by_one(ip, instance, chunk,
                                                      dnet, dadr, stop_fn)
                out.extend(single)
                misses += len(chunk) - len(single)
                pos += len(chunk)
                continue
            out.extend(got)
            pos += len(batch)
            misses, retried = 0, False
            worked = max(worked, len(batch))
            batch_size = max(batch_size, min(worked, batch_size * 2))   # back up after a bad patch
        return out

    @staticmethod
    def _object_list_batch_size(device_max_apdu: Optional[int]) -> int:
        """How many array indices fit in one exchange, bounded at both ends.

        The request must fit what the device accepts, and so must the
        answer: the device sends it in one APDU (these requests do not accept
        a segmented reply), so a 480-byte MS/TP controller asked for more than
        480 bytes of objectList aborts, however large our own buffer is.
        """
        # Unknown device APDU: assume the smallest common size rather than
        # guessing high and having the request rejected outright.
        dev = device_max_apdu if device_max_apdu else 480
        reply_limit = min(dev, _RPM_OUR_MAX_APDU)
        by_request = (dev - _RPM_FRAMING_OVERHEAD) // _RPM_ELEMENT_REQUEST_BYTES
        by_response = ((reply_limit - _RPM_FRAMING_OVERHEAD)
                       // _RPM_ELEMENT_RESPONSE_BYTES)
        return max(1, min(by_request, by_response, _RPM_MAX_BATCH))

    def _object_list_rpm_batch(self, ip: str, instance: int, batch: list[int],
                               dnet=None, dadr=None):
        """Read one batch of objectList indices in a single RPM exchange.

        Returns the entries that came back; None if the device aborted or did
        not answer (the batch may simply have been too big); `_REFUSED` if it
        answered with an Error or Reject (it does not do batched reads). The
        caller treats the last two as a signal to shrink or fall back, not as
        an empty object list.
        """
        self._throttle(ip)
        invoke_id = self._next_invoke_id(ip)
        pkt = codec.build_read_property_multiple(
            'Device', instance, [('objectList', i) for i in batch],
            invoke_id=invoke_id, dnet=dnet, dadr=dadr,
        )
        entries = self._request_response(
            ip, pkt, invoke_id, parser=_rpm_full_or_refusal)
        if entries is _REFUSED:
            return _REFUSED
        if not entries:
            return None
        out: list[tuple[int, tuple[str, int]]] = []
        for e in entries:
            if e.array_index is None or e.prop_id != PROP_IDS['objectList']:
                continue
            if isinstance(e.value, tuple) and len(e.value) == 2:
                out.append((e.array_index, e.value))
        # A response that parsed but yielded nothing usable is still a failure
        # of the batched form, not an empty object list.
        return out or None

    def _object_list_one_by_one(self, ip: str, instance: int,
                                indices: list[int],
                                dnet=None, dadr=None, stop_fn=None
                                ) -> list[tuple[int, tuple[str, int]]]:
        out: list[tuple[int, tuple[str, int]]] = []
        misses = 0
        for k, i in enumerate(indices):
            if stop_fn and stop_fn():
                break
            if k and k % 100 == 0:
                # One at a time is slow, and slower still on a lossy link
                # (every lost reply costs a timeout): show it moving.
                self._log(f"    {ip}: {k} of {len(indices)} objectList entries "
                          f"read one at a time ({k - len(out)} unanswered)")
            result = self.read_property(ip, 'Device', instance, 'objectList',
                                        array_index=i, dnet=dnet, dadr=dadr)
            if isinstance(result, tuple) and len(result) == 2:
                out.append((i, result))
                misses = 0
                continue
            misses += 1
            if misses >= _OBJECT_LIST_GIVE_UP:
                self._log(f"    [!] {_OBJECT_LIST_GIVE_UP} objectList entries in a "
                          f"row did not read at {ip}; stopping at index {i}")
                break
        return out

    def read_object_list(self, ip: str, instance: int,
                         max_objects: int = 500,
                         dnet: Optional[int] = None,
                         dadr: "str | int | bytes | None" = None) -> list[tuple[str, int]]:
        """Read the full object list from a device.

        Convenience wrapper that reads count + enumerates in array order,
        capped at max_objects. For classification-aware scans the engine
        uses read_object_list_count + read_object_list_entries directly
        so it can pre-classify and interleave by type.

        Pass `dnet`/`dadr` for MSTP devices behind a router.
        """
        count = self.read_object_list_count(ip, instance, dnet=dnet, dadr=dadr)
        if count == 0:
            return []

        cap = min(count, max_objects)
        self._log(f"    Object list has {count} entries; reading {cap}")
        return self.read_object_list_entries(
            ip, instance, list(range(1, cap + 1)), dnet=dnet, dadr=dadr,
        )

    def read_point_properties(self, ip: str, obj_type: int | str, obj_instance: int,
                              prop_names: Optional[list[str]] = None,
                              prefer_multiple: bool = True,
                              dnet: Optional[int] = None,
                              dadr: "str | int | bytes | None" = None) -> dict[str, Any]:
        """Read per-point properties (presentValue, name, units, description).

        Returns a dict keyed by property NAME (presentValue, objectName, units,
        description). Values are TYPE-VALIDATED at this layer:

        - presentValue: numeric (float or int) or string — never a list, never bytes
        - objectName:   always a string
        - units:        always an int (enum) if present; string if device overrode
        - description:  always a string

        If a device returns something unexpected for a given property (e.g. the
        Trane Tracer quirk where ReadPropertyMultiple responses occasionally
        reorder values at the packet level), we DROP the bad value rather than
        let it leak into the wrong column downstream.

        When RPM returns nothing at all, every property is retried as an
        individual ReadProperty.

        When RPM returns a PARTIAL result, the missing properties are retried
        individually too, but adaptively. A partial result has two causes: the
        device genuinely does not have the property, or its RPM implementation
        is incomplete while single-property reads work fine. The second case is
        common enough to be worth recovering — it is the difference between a
        populated Name column and a blank one — but retrying blindly would cost
        a round trip per missing property per object, which on a
        several-thousand-object supervisory controller is thousands of wasted
        exchanges when the answer is always "no such property".

        So the client remembers, per (ip, property), how many consecutive
        individual reads came back empty and stops retrying that property for
        that device after `_PARTIAL_FILL_GIVE_UP`. A device that simply lacks
        `description` costs three extra reads in total rather than three per
        object; a device with a flaky RPM path gets its data filled in. Any
        success resets the counter.

        Pass `dnet`/`dadr` for MSTP devices behind a router.
        """
        prop_names = prop_names or DEFAULT_POINT_PROPERTIES
        num_to_name = {PROP_IDS[name]: name for name in prop_names if name in PROP_IDS}

        raw: dict[int, Any] = {}
        if prefer_multiple:
            try:
                raw = self.read_property_multiple(ip, obj_type, obj_instance,
                                                  list(num_to_name.keys()),
                                                  dnet=dnet, dadr=dadr) or {}
            except Exception as e:
                log.debug("RPM point read failed on %s %s:%d: %s",
                          ip, obj_type, obj_instance, e)

        # RPM returned nothing at all: retry every property individually.
        if not raw:
            for name in prop_names:
                val = self.read_property(ip, obj_type, obj_instance, name,
                                         dnet=dnet, dadr=dadr,
                                         **_raw_kw(PROP_IDS.get(name)))
                if val is not None:
                    num = PROP_IDS.get(name)
                    if num is not None:
                        raw[num] = val
        else:
            # RPM returned a partial result: fill the gaps individually, but
            # give up on a property once this device has refused it repeatedly.
            # See the docstring for why this is adaptive rather than blind.
            for name in prop_names:
                num = PROP_IDS.get(name)
                if num is None or num in raw:
                    continue
                # Per device, not per address: behind a router every MS/TP
                # device shares the router's IP, and one device lacking a
                # property used to stop gap-filling it for the whole trunk.
                key = (ip, dnet, str(dadr), name)
                if self._partial_fill_failures.get(key, 0) >= _PARTIAL_FILL_GIVE_UP:
                    continue
                val = self.read_property(ip, obj_type, obj_instance, name,
                                         dnet=dnet, dadr=dadr, **_raw_kw(num))
                if val is None:
                    self._partial_fill_failures[key] = (
                        self._partial_fill_failures.get(key, 0) + 1)
                    if self._partial_fill_failures[key] == _PARTIAL_FILL_GIVE_UP:
                        log.debug("%s does not answer %s individually either; "
                                  "stopping per-object retries", ip, name)
                else:
                    self._partial_fill_failures.pop(key, None)
                    raw[num] = val

        # Type-validate and remap to name keys
        out: dict[str, Any] = {}
        for num, val in raw.items():
            name = num_to_name.get(num)
            if name is None:
                continue
            validated = _validate_point_property(name, val)
            if validated is not None:
                out[name] = validated
        return out


    # -- batched point reads ----------------------------------------------

    def read_points_batched(self, ip: str, instance: int,
                            objects: "list[tuple[str, int, list[str]]]",
                            prefer_multiple: bool = True,
                            dnet: Optional[int] = None,
                            dadr: "str | int | bytes | None" = None,
                            stop_fn=None,
                            max_apdu: Optional[int] = None,
                            ) -> "list[tuple[str, int, dict[str, Any]]]":
        """Read per-point properties for many objects, batching where possible.

        `objects` is ``[(obj_type, obj_instance, property_names)]`` — each
        object carries its own property list so a binary point is not asked
        for units. Returns ``[(obj_type, obj_instance, validated_properties)]``
        in the input order, with the same per-property type validation
        `read_point_properties` applies.

        Falls back to one exchange per object for anything a batch does not
        answer, so a device with a partial or absent RPM implementation still
        produces a complete result — just more slowly.

        `max_apdu` is the largest request the device accepts (from its
        I-Am). A batch is trimmed until its request fits: a request bigger
        than a device says it takes is a known way to crash fragile stacks.
        """
        results: "dict[tuple[str, int], dict[str, Any]]" = {}
        if not prefer_multiple:
            for otype, oinst, props in objects:
                if stop_fn and stop_fn():
                    break
                results[(str(otype), oinst)] = self.read_point_properties(
                    ip, otype, oinst, prop_names=props,
                    prefer_multiple=False, dnet=dnet, dadr=dadr)
            return [(t, i, results.get((str(t), i), {})) for t, i, _ in objects]

        key = (ip, instance)
        pos = 0
        retried = False
        while pos < len(objects):
            if stop_fn and stop_fn():
                break
            # 0 = this device has failed even one-object batches: stop
            # sending them, or every object costs a wasted request first.
            size = self._point_batch.get(key, _POINT_BATCH_INITIAL)
            batch = (_fit_request(objects[pos:pos + size], max_apdu, dnet, dadr)
                     if size else [])
            got = self._point_batch_once(ip, batch, dnet, dadr) if batch else None
            worked = self._point_batch_ok.get(key, 0)
            if got is None and batch and len(batch) <= worked and not retried:
                # Batches this size have been answered: likely a lost
                # datagram on a lossy link. Ask once more before shrinking.
                retried = True
                continue
            retried = False
            if got is None and batch and size > _POINT_BATCH_MIN:
                # Shrink and retry the same slice.
                self._point_batch[key] = max(_POINT_BATCH_MIN, size // 2)
                continue
            if got is None:
                # Batches that have worked here stay on (a bad patch, read
                # this object on its own); a device that never answered one
                # is read property by property from now on.
                if batch and not worked:
                    self._point_batch[key] = 0
                else:
                    # Batches are off for this device, not even one object's
                    # request fits, or a one-object batch went unanswered
                    # on a device that answers them: this object, property
                    # by property.
                    batch = objects[pos:pos + 1]
                for otype, oinst, props in batch:
                    if stop_fn and stop_fn():
                        break
                    results[(str(otype), oinst)] = self.read_point_properties(
                        ip, otype, oinst, prop_names=props,
                        prefer_multiple=False, dnet=dnet, dadr=dadr)
            else:
                results.update(got)
                self._point_batch_ok[key] = max(worked, len(batch))
                # Grow slowly while the device keeps up.
                if len(batch) == size and size < _POINT_BATCH_MAX:
                    self._point_batch[key] = size + 1
            pos += len(batch)

        return [(t, i, results.get((str(t), i), {})) for t, i, _ in objects]

    def _point_batch_once(self, ip: str,
                          batch: "list[tuple[str, int, list[str]]]",
                          dnet=None, dadr=None
                          ) -> "Optional[dict[tuple[str, int], dict[str, Any]]]":
        """One batched RPM exchange. None means the device did not answer it."""
        if not batch:
            return {}
        specs = [(otype, oinst, [p for p in props if p in PROP_IDS])
                 for otype, oinst, props in batch]
        self._throttle(ip)
        invoke_id = self._next_invoke_id(ip)
        pkt = codec.build_read_property_multiple_objects(
            specs, invoke_id=invoke_id, dnet=dnet, dadr=dadr)
        entries = self._request_response(
            ip, pkt, invoke_id,
            parser=codec.parse_read_property_multiple_ack_full,
        )
        if not entries:
            return None

        # Map numbers back to the names the CALLER asked for. PROP_IDS carries
        # hyphenated aliases alongside the camelCase names ('object-name' and
        # 'objectName' both map to 77), so inverting the whole dict returns
        # whichever alias happens to be last — 'object-name', which the engine
        # does not recognise, silently blanking every name and value.
        num_to_name: dict[int, str] = {}
        for _t, _i, props in batch:
            for name in props:
                num = PROP_IDS.get(name)
                if num is not None:
                    num_to_name[num] = name
        raw: "dict[tuple[str, int], dict[int, Any]]" = {}
        for e in entries:
            if e.obj_type is None:
                continue
            type_name = BACNET_OBJ_TYPES.get(e.obj_type, f"type-{e.obj_type}")
            raw.setdefault((type_name, e.obj_instance), {})[e.prop_id] = (
                e.raw if e.prop_id in _RAW_PROP_IDS else e.value)

        out: "dict[tuple[str, int], dict[str, Any]]" = {}
        for (type_name, oinst), props in raw.items():
            validated: dict[str, Any] = {}
            for num, val in props.items():
                name = num_to_name.get(num)
                if name is None:
                    continue
                v = _validate_point_property(name, val)
                if v is not None:
                    validated[name] = v
            out[(type_name, oinst)] = validated
        return out or None


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

# Properties whose meaning is in their structure: returned as the encoded
# value, for the caller to decode with codec.decode_property_references or
# codec.decode_weekly_schedule.
_RAW_PROP_IDS = {PROP_IDS[n] for n in ('logDeviceObjectProperty',
                                       'listOfObjectPropertyReferences',
                                       'weeklySchedule', 'recipientList',
                                       'routingTable')}


def _raw_kw(prop_id: Optional[int]) -> dict[str, bool]:
    # Only passed when wanted, so a read_property override that predates
    # `raw` keeps working for every other property.
    return {'raw': True} if prop_id in _RAW_PROP_IDS else {}


def _rpm_values(data: bytes) -> dict[int, Any]:
    """{property: value} from a one-object RPM-ACK, structured properties raw."""
    return {e.prop_id: (e.raw if e.prop_id in _RAW_PROP_IDS else e.value)
            for e in codec.parse_read_property_multiple_ack_full(data)}


def _fit_request(batch: "list[tuple[str, int, list[str]]]",
                 max_apdu: Optional[int], dnet=None, dadr=None
                 ) -> "list[tuple[str, int, list[str]]]":
    """The longest leading part of `batch` whose RPM request fits in
    `max_apdu` (empty if not even one object's does)."""
    if not max_apdu or not batch:
        return batch
    npdu_len = len(codec.build_npdu(expecting_reply=True, dnet=dnet, dadr=dadr))
    n = len(batch)
    while n:
        specs = [(t, i, [p for p in props if p in PROP_IDS])
                 for t, i, props in batch[:n]]
        pkt = codec.build_read_property_multiple_objects(specs, dnet=dnet, dadr=dadr)
        if len(pkt) - 4 - npdu_len <= max_apdu:
            return batch[:n]
        n -= 1
    return []


# A batched request the device answered with an Error or Reject: it does not
# do this kind of request, and a smaller batch will not change its mind (an
# Abort, by contrast, usually means the answer was too big to send).
_REFUSED = object()


def _rpm_full_or_refusal(data: bytes) -> Any:
    if codec.apdu_type(data) in (codec.APDU_ERROR, codec.APDU_REJECT):
        return _REFUSED
    return codec.parse_read_property_multiple_ack_full(data)


def _iam_to_dict(device: IAmDevice) -> dict[str, Any]:
    return {
        'ip':             device.ip,
        'port':           device.port,
        'instance':       device.instance,
        'max_apdu':       device.max_apdu,
        'segmentation':   device.segmentation,
        'vendor_id':      device.vendor_id,
        'vendor_name':    BACNET_VENDORS.get(device.vendor_id, f"Vendor #{device.vendor_id}")
                          if device.vendor_id is not None else "Unknown",
        'source_network': device.source_network,
        'source_address': device.source_address,
        'relayed':        device.relayed,
        'objects':        [],
        'properties':     {},
    }


def _stringify(val: Any) -> str:
    """Stringify a property value for display/export."""
    if isinstance(val, float):
        # Trane VAV sentinel IEEE 754 values
        if abs(val) > 1e30:
            return f"{val:.3e} (unconfigured?)"
        return f"{val:.3f}".rstrip('0').rstrip('.')
    if isinstance(val, tuple) and len(val) == 2:
        return f"{val[0]},{val[1]}"
    # The device's own text (name, model, vendor, location...): without
    # control characters, so a name carrying terminal escapes can't rewrite
    # what `--print table` or a baseline comparison shows.
    return clean_text(str(val))


# Per-property type expectations. Used to filter out values that don't match
# what the spec says the property should hold — protects the UI/CSV from
# column bleed when a non-conforming device emits a weirdly-encoded value.
_POINT_PROPERTY_TYPES = {
    'presentValue': ('numeric_or_str',),   # Real for analog, Enumerated for binary/MS, could be string
    'objectName':   ('string',),
    'units':        ('int_or_str',),       # Enumerated normally; some devices override with text
    'description':  ('string',),
    'vendorName':   ('string',),
    'modelName':    ('string',),
    'firmwareRevision': ('string',),
    'applicationSoftwareVersion': ('string',),
    'statusFlags':  ('string',),           # BIT STRING, decoded to hex by the codec
    'reliability':  ('uint',),             # why a point is in fault
    'stateText':    ('string_list',),      # BACnetARRAY of CharacterString
    # Trend logs, schedules, network ports (METADATA_PROPERTIES_BY_TYPE)
    'enable':                   ('bool',),
    'stopWhenFull':             ('bool',),
    'bbmdAcceptFDRegistrations': ('bool',),
    'logInterval':              ('uint',),
    'recordCount':              ('uint',),
    'bufferSize':               ('uint',),
    'loggingType':              ('uint',),
    'networkType':              ('uint',),
    'networkNumber':            ('uint',),
    'maxMaster':                ('uint',),
    'macAddress':               ('string',),   # OCTET STRING, hex
    'scPrimaryHubUri':          ('string',),
    'scFailoverHubUri':         ('string',),
    'scHubFunctionEnable':      ('bool',),
    'scHubFunctionAcceptUris':  ('string_list',),
    'notificationClass':        ('uint',),
    'priority':                 ('uint_list',),   # [to-offnormal, to-fault, to-normal]
    'ackRequired':              ('string',),      # BIT STRING, hex
    'recipientList':            ('bytes',),
    'routingTable':             ('bytes',),
    'logDeviceObjectProperty':  ('bytes',),
    'listOfObjectPropertyReferences': ('bytes',),
    'weeklySchedule':           ('bytes',),
}


def _validate_point_property(name: str, val: Any) -> Any:
    """Return the value if it matches expectations for `name`, else None.

    This stops things like an objectName string ending up in the units column
    when a device's RPM response doesn't match our property ID expectations.
    """
    expected = _POINT_PROPERTY_TYPES.get(name, ('any',))[0]

    if val is None:
        return None

    if expected == 'numeric_or_str':
        if isinstance(val, (int, float, bool)):
            return val
        if isinstance(val, str):
            return val
        # List/tuple of values — happens occasionally; drop to avoid column bleed
        return None

    if expected == 'string':
        if isinstance(val, str):
            return val
        # Numeric values masquerading as string-typed props are almost always
        # a sign of packet misalignment (vendor RPM quirk) — drop them rather
        # than let them leak into the Name/Description column.
        return None

    if expected == 'string_list':
        # A one-element array decodes as a bare value, not a list of one.
        items = [val] if isinstance(val, str) else val
        if isinstance(items, list) and items and all(isinstance(s, str) for s in items):
            return items
        return None

    if expected == 'bool':
        return val if isinstance(val, bool) else None

    if expected == 'uint':
        if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
            return val
        return None

    if expected == 'bytes':
        return val if isinstance(val, bytes) else None

    if expected == 'uint_list':
        items = [val] if isinstance(val, int) else val
        if (isinstance(items, list) and items
                and all(isinstance(v, int) and not isinstance(v, bool) for v in items)):
            return items
        return None

    if expected == 'int_or_str':
        # NB: bool is a subclass of int — exclude it
        if isinstance(val, bool):
            return None
        if isinstance(val, int):
            return val
        if isinstance(val, str):
            return val
        # Float where an int enum was expected — drop
        return None

    # 'any' fallback
    return val
