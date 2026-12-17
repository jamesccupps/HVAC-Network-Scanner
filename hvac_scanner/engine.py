"""
Scan orchestrator.

Runs a full multi-protocol scan and produces a result set. This is the
shared engine used by both the Tk GUI and the CLI.

Design:
- No UI dependencies — callers pass a logger callback
- ScanOptions is a simple dataclass, decoupled from argparse/tk.Vars
- ScanResult holds devices, points, services; export helpers live here

Parallelism:
- BACnet discovery runs as its own phase on the one bound UDP port
- Deep scans run several devices at once (`bacnet_workers`), one worker per
  IP address, so no device — and no router fronting an MS/TP trunk — ever
  sees more than one request at a time
- Modbus, services, SNMP sweeps use their own concurrency
"""

from __future__ import annotations

import csv
import ipaddress
import json
import logging
import re
import socket
import sys
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Any, Callable, Optional

from . import __version__, codec
from .bacnet import BACnetClient
from .constants import (
    BACNET_DEVICE_STATUS,
    BACNET_LOGGING_TYPES,
    BACNET_NETWORK_TYPES,
    BACNET_RELIABILITY,
    BACNET_RESTART_REASONS,
    BACNET_UNITS,
    DEFAULT_POINT_PROPERTIES,
    METADATA_PROPERTIES_BY_TYPE,
    POINT_PROPERTIES_BY_TYPE,
    PROP_IDS,
    HTTP_FINGERPRINTS,
)
from .fingerprint import fingerprint_device
from .modbus import ModbusScanner
from .knx import KNXScanner
from .lonworks import LonWorksScanner
from .moxa import MoxaScanner
from .p2 import P2Scanner
from .services import HVACServiceScanner
from .snmp import SNMPScanner
from .text import clean_log_line, clean_text, spreadsheet_cell

log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Options and results
# ---------------------------------------------------------------------------

@dataclass
class ScanOptions:
    networks: list[str] = field(default_factory=list)
    timeout: float = 5.0
    scan_bacnet: bool = True
    scan_mstp: bool = True
    scan_modbus: bool = True
    scan_services: bool = True
    scan_snmp: bool = True
    # Siemens APOGEE P2 panels (TCP/5033). Read-only and registration-free;
    # see p2.py for exactly what is sent.
    scan_p2: bool = True
    # KNXnet/IP interfaces and routers (UDP 3671): one description request
    # per target, nothing connected. See knx.py.
    scan_knx: bool = True
    # LonWorks/IP (IP-852) routers and nodes (UDP 1628): one device
    # configuration request per target, nothing joined. See lonworks.py.
    scan_lon: bool = True
    # Serial-to-IP gateways (Moxa NPort / MGate / OnCell, UDP 4800): one
    # identify request per target, never the credential functions. See moxa.py.
    scan_gateways: bool = True
    deep_scan: bool = True
    # v2.1.2: scan depth preset. "devices" reads only each device's identity
    # (the fastest inventory), "quick" samples ~5% of objects per device,
    # "normal" honors vendor-aware caps, "full" reads every object
    # regardless of cap.
    scan_depth: str = "normal"
    # Seconds one device's deep scan may take before the scan keeps what it
    # has and moves on (0 = no limit). A controller that drops requests
    # costs a timeout for each, and one site's took minutes apiece.
    device_time_limit: float = 180.0
    # Performance tuning:
    use_rpm: bool = True                 # ReadPropertyMultiple for deep reads
    rate_limit_ms: int = 0               # per-IP inter-packet delay
    # Hard user ceiling on point enumeration, applied on top of the
    # vendor-aware profile cap. None = no override, use the profile's cap.
    #
    # This defaults to None rather than 500 deliberately. Until v2.2 the CLI
    # set it to 500 and the engine never read it; wiring the old default
    # through would have re-imposed the flat 500-object cap that v2.1.2
    # removed, silently re-truncating supervisory controllers.
    max_objects_per_device: Optional[int] = None
    # Concurrent TCP connection attempts in the Modbus and service sweeps.
    # Attempts are coroutines, not threads (see netsweep), and targets go out
    # port-major, so a high number here does not mean a device sees more
    # than about one connection at a time.
    service_workers: int = 256
    modbus_workers: int = 256
    snmp_workers: int = 50               # unused since v2.7; kept for callers
    # Large-network discovery behavior:
    #   whois_chunk_size=0 → single global broadcast Who-Is (default, fine for /24)
    #   whois_chunk_size>0 → chunked Who-Is by instance range, much gentler on
    #   large sites because each device sees many Who-Is broadcasts but only
    #   I-Ams back for the one chunk its instance falls into (spreads return
    #   traffic over time instead of concentrating it in one storm).
    whois_chunk_size: int = 0
    whois_max_instance: int = 4_194_303  # 2^22 - 1, the BACnet instance max
    whois_chunk_delay_ms: int = 50       # throttle between chunked Who-Is broadcasts
    # v2.1.2: BACnet broadcast override.
    #
    # Why this exists: when a user enters a CIDR narrower than their actual
    # physical subnet (e.g. 10.0.0.0/26 on a /24 network), ipaddress
    # broadcast_address returns 10.0.0.63, which is a valid /26 broadcast
    # address mathematically but is NOT a real Ethernet broadcast on the
    # host's /24 subnet. Windows sends the packet as unicast to whoever
    # owns .63, which is nobody, so it gets dropped and zero I-Am responses
    # come back — silent failure.
    #
    # Set this to the actual physical broadcast address (usually 10.0.0.255
    # or 255.255.255.255 for limited broadcast) to override the per-CIDR
    # broadcast calculation. Blank/None = auto-compute (old behavior).
    bacnet_broadcast: Optional[str] = None
    # BBMD to register with as a Foreign Device. A Who-Is is a broadcast and
    # broadcasts do not cross a router, so without this, discovery only ever
    # sees the scanner's own subnet — one run per building. With it, one host
    # discovers every subnet the BBMD and its peers serve.
    bbmd: Optional[str] = None
    bbmd_ttl: int = 60
    # Devices deep-scanned at the same time. Each worker owns one IP address
    # (so one device, or one router and the MS/TP devices behind it), which
    # keeps the load any single controller sees exactly what it was with a
    # single worker. 1 restores the old strictly sequential behavior.
    bacnet_workers: int = 4
    # Unicast discovery for targets a broadcast cannot reach (another subnet
    # or VLAN). "auto" probes target addresses that are not on a directly
    # attached /24 and did not answer the broadcast; "always" probes every
    # target that did not answer; "off" never probes.
    unicast_discovery: str = "auto"
    snmp_communities: list[str] = field(default_factory=lambda: ["public"])
    # Read the broadcast and foreign-device tables of any BBMD found. Two
    # read-only BVLL requests per BACnet/IP address; nothing is registered.
    read_bbmd_tables: bool = True
    # Trend logs, schedules, calendars and network ports, read as metadata
    # during the deep scan (never trend records).
    read_metadata: bool = True
    # MS/TP networks behind a router on another subnet whose devices do not
    # answer a routed Who-Is: ask each MS/TP address in turn. Off by default —
    # it costs the trunk a reply timeout per empty address and takes a few
    # minutes per network. See BACnetClient.probe_mstp_macs.
    mstp_mac_probe: bool = False


# Hosts "auto" unicast discovery will probe without being told to. A /22's
# worth: past that, the user should ask for it explicitly with "always".
UNICAST_AUTO_LIMIT = 1024

# A device deep scan running this long is named in the progress text.
SLOW_DEVICE_S = 60


def _request_counts(client: Any, ip: str) -> tuple[int, int, float]:
    """(requests sent to `ip`, unanswered, seconds spent waiting on those)
    from a client that keeps count; zeros from one that does not (test
    doubles, older clients)."""
    try:
        sent, lost = client.request_counts(ip)
        waited = client.lost_wait(ip) if hasattr(client, 'lost_wait') else 0.0
        return int(sent), int(lost), float(waited)
    except (AttributeError, TypeError, ValueError):
        return 0, 0, 0.0


_PROPERTY_WORDS = {
    'localDate': 'clock', 'localTime': 'clock', 'local-date': 'clock', 'local-time': 'clock',
    'utcOffset': 'UTC offset', 'daylightSavingsStatus': 'daylight saving',
}


def _lost_property_words(names) -> list[str]:
    """Device property names as words, once each: localTime -> 'clock',
    serialNumber -> 'serial number', protocol-revision -> 'protocol revision'."""
    out: list[str] = []
    for name in names:
        word = _PROPERTY_WORDS.get(name) or re.sub(
            r'(?<=[a-z])(?=[A-Z])', ' ', name).replace('-', ' ').lower()
        if word not in out:
            out.append(word)
    return out


def unread_summary(unread: Any) -> str:
    """'1 object, 2 points; clock, serial number' from a device's `unread`."""
    if not isinstance(unread, dict):
        return ''
    parts = []
    for key, one, many in (('objects', 'object', 'objects'), ('points', 'point', 'points')):
        n = unread.get(key)
        if isinstance(n, int) and n > 0:
            parts.append(f"{n} {one if n == 1 else many}")
    props = [str(p) for p in unread.get('properties') or []]
    return "; ".join(x for x in (", ".join(parts), ", ".join(props)) if x)


def _duration(seconds: float) -> str:
    if seconds < 10:
        return f"{seconds:.1f} s"
    s = int(seconds)
    return f"{s // 60} min {s % 60:02d} s" if s >= 60 else f"{s} s"

# Settings that widen or change a scan beyond what its targets suggest, logged
# at the start of a scan whenever they differ from the defaults.
_ADVANCED_OPTIONS = ('timeout', 'rate_limit_ms', 'bacnet_broadcast', 'bbmd', 'bbmd_ttl',
                     'bacnet_workers', 'unicast_discovery', 'mstp_mac_probe',
                     'whois_chunk_size', 'max_objects_per_device', 'scan_depth',
                     'device_time_limit', 'use_rpm', 'deep_scan', 'snmp_communities')

# Most objects enumerated from one device, whatever its profile allows. The
# largest real supervisory controllers hold a few thousand; past this the
# count is almost certainly wrong. Setting max objects per device higher
# raises it.
OBJECT_CEILING = 20_000


@dataclass
class ScanResult:
    # Local time with its UTC offset. Set again when the scan starts: it was
    # the time the engine was built, without an offset (audit 2026-11-21).
    started_at: str = field(default_factory=lambda: _now_iso())
    elapsed: float = 0.0
    devices: list[dict[str, Any]] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=lambda: {
        'bacnet': 0, 'mstp': 0, 'modbus': 0, 'services': 0, 'snmp': 0, 'p2': 0,
        'knx': 0, 'lon': 0, 'gateways': 0,
        'points': 0,
    })
    # What was asked for, so an export says what it is a survey of.
    targets: list[str] = field(default_factory=list)
    # What was and was not scanned, so an empty section is not read as a
    # clean result: per pass 'scanned', 'off', 'failed', 'skipped: why',
    # 'stopped partway' or 'stopped before it ran'.
    passes: dict[str, str] = field(default_factory=dict)
    stopped: bool = False
    options: dict[str, Any] = field(default_factory=dict)
    # Where the scan ran from, as BACnet saw it: the UDP port it listened on
    # (47808 unless other BACnet software on this PC had it) and the address
    # it reached the targets from.
    bacnet_port: Optional[int] = None
    local_address: Optional[str] = None
    # Devices that answered the Who-Is from outside the targets, by /24.
    # They are not scanned, but they show where the rest of a site is.
    outside_targets: dict[str, int] = field(default_factory=dict)
    # Set when BACnet devices were reached from another subnet and MS/TP
    # devices behind routers there may be missing: {'bbmd': the BBMD to
    # register with, or None; 'networks': network numbers known but silent}.
    remote_mstp: Optional[dict[str, Any]] = None
    # Seconds each pass took (and the BACnet deep scan and MS/TP within it).
    seconds: dict[str, float] = field(default_factory=dict)
    # For a scan read back from a file: the scanner that made it.
    made_by: Optional[str] = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ScanResult":
        """A scan export read back (what write_json writes), to show in the
        window, export again or compare. The identification an export keeps
        at the top level (identified_model, device_type, ...) goes back into
        each device's fingerprint."""
        cov = data.get('coverage') if isinstance(data.get('coverage'), dict) else {}
        r = cls()
        r.started_at = str(data.get('scan_time') or '')
        try:
            r.elapsed = float(data.get('elapsed_seconds') or 0)
        except (TypeError, ValueError):
            r.elapsed = 0.0
        r.targets = [str(t) for t in data.get('targets') or []]
        r.made_by = str(data.get('scanner') or '') or None
        r.passes = {str(k): str(v) for k, v in (cov.get('passes') or {}).items()}
        r.stopped = bool(cov.get('stopped'))
        r.options = dict(cov.get('options') or {})
        r.bacnet_port = cov.get('bacnet_port')
        r.local_address = cov.get('local_address')
        r.outside_targets = dict(cov.get('outside_targets') or {})
        r.remote_mstp = cov.get('remote_mstp')
        r.seconds = {str(k): v for k, v in (cov.get('seconds') or {}).items()
                     if isinstance(v, (int, float))}
        for k, v in (data.get('counts') or {}).items():
            if isinstance(v, int) and not isinstance(v, bool):
                r.counts[str(k)] = v
        for d in data.get('devices') or []:
            if not isinstance(d, dict):
                continue
            dev = dict(d)
            dev['_fingerprint'] = {key: dev.pop(src, '') or '' for key, src in (
                ('model', 'identified_model'), ('device_type', 'device_type'),
                ('web_url', 'web_url'), ('default_creds', 'default_creds'),
                ('description', 'description'))}
            r.devices.append(dev)
        return r

    # -- export helpers -------------------------------------------------

    @property
    def complete(self) -> bool:
        """Whether every pass that was asked for ran to the end."""
        return not self.stopped and all(
            s in ('scanned', 'off') for s in self.passes.values())

    def gaps(self) -> list[str]:
        """"BACnet skipped: ..." for each pass that was asked for and did not
        run to the end."""
        from .diff import pass_gap
        return [pass_gap(k, str(v)) for k, v in self.passes.items()
                if v not in ('scanned', 'off')]

    def to_dict(self) -> dict[str, Any]:
        return {
            'scan_time': self.started_at,
            'elapsed_seconds': round(self.elapsed, 2),
            'scanner': self.made_by or f'HVAC Network Scanner v{__version__}',
            'targets': self.targets,
            'coverage': {'stopped': self.stopped, 'passes': dict(self.passes),
                         'options': dict(self.options),
                         'bacnet_port': self.bacnet_port,
                         'local_address': self.local_address,
                         'outside_targets': dict(self.outside_targets),
                         'remote_mstp': self.remote_mstp,
                         'seconds': {k: round(v, 1) for k, v in self.seconds.items()}},
            'counts': self.counts,
            'devices': [_sanitize_for_json(d) for d in _in_address_order(self.devices)],
        }

    def write_json(self, path: str) -> None:
        # Written beside the target and moved into place, so a crash or a
        # full disk never leaves a truncated file where a good one was (the
        # baseline for --baseline is one of these).
        write_json_atomic(path, self.to_dict())

    def write_csv(self, path: str) -> None:
        with open(path, 'w', newline='', encoding='utf-8-sig') as f:
            writer = _SafeCsvWriter(f)
            writer.writerow([
                'Protocol', 'IP', 'Port', 'Device ID',
                'Object Name',
                'Identified Model', 'Device Type', 'Vendor',
                'Web UI URL', 'Factory Default Login (published, not tried)',
                'Description',
                'MSTP Network', 'MSTP MAC',
                'Max APDU', 'Segmentation', 'Vendor ID',
                'Banner', 'Page Title',
                'TLS Certificate',
                'Flagged Points',
            ])
            for dev in _in_address_order(self.devices):
                fp = dev.get('_fingerprint', {})
                props = dev.get('properties', {}) or {}
                # Device-reported model_name is the ground truth; fall back to
                # our fingerprint heuristic only if the device didn't advertise one.
                model = props.get('model_name') or fp.get('model', '')
                vendor_from_dev = props.get('vendor_name')
                vendor = dev.get('vendor_name') or vendor_from_dev or dev.get('vendor', '')
                desc = props.get('description') or fp.get('description', '')
                # v2.1.2: expose device's BACnet objectName (e.g. "SC-1 +
                # SN00000000"). It's what users recognize their devices by.
                obj_name = props.get('object_name', '') or dev.get('name', '')
                writer.writerow([
                    dev.get('protocol', '?'),
                    dev.get('ip', '?'),
                    dev.get('port', '?'),
                    dev.get('instance', dev.get('unit_id', '')),
                    obj_name,
                    model,
                    fp.get('device_type', ''),
                    vendor,
                    fp.get('web_url', ''),
                    fp.get('default_creds', ''),
                    desc,
                    dev.get('source_network', ''),
                    dev.get('source_address', ''),
                    dev.get('max_apdu', ''),
                    dev.get('segmentation', ''),
                    dev.get('vendor_id', ''),
                    dev.get('banner', ''),
                    dev.get('title', ''),
                    dev.get('tls_summary', ''),
                    ", ".join(f"{n} {f}" for f, n in (dev.get('point_flags') or {}).items()),
                ])

    def write_html(self, path: str) -> None:
        """A self-contained HTML survey report: findings, inventory, flagged
        points and open services. See report.py."""
        from .report import write_html
        write_html(self.to_dict(), path)

    def write_findings(self, path: str) -> None:
        """The report's findings as a table for a ticketing system or a
        spreadsheet: CSV, or JSON when `path` ends in .json. See report.py."""
        from .report import write_findings
        write_findings(self.to_dict(), path)

    def write_points_csv(self, path: str) -> None:
        """One row per BACnet point and Modbus register — a point list.

        The device CSV has one row per device, and the points themselves were
        only reachable through the JSON. A point list is the thing an
        integrator actually takes away from a site survey.
        """
        with open(path, 'w', newline='', encoding='utf-8-sig') as f:
            writer = _SafeCsvWriter(f)
            writer.writerow([
                'Device IP', 'Device ID', 'Device Name', 'MSTP Network', 'MSTP MAC',
                'Object Type', 'Instance', 'Name', 'Present Value', 'Units',
                'Description', 'Status',
            ])
            for dev in _in_address_order(self.devices):
                props = dev.get('properties', {}) or {}
                head = [dev.get('ip', ''), dev.get('instance', ''),
                        props.get('object_name', ''),
                        dev.get('source_network') or '', dev.get('source_address') or '']
                for pt in dev.get('objects', []) or []:
                    writer.writerow(head + [
                        pt.get('type', ''), pt.get('instance', ''), pt.get('name', ''),
                        pt.get('present_value', ''), pt.get('units', ''),
                        pt.get('description', ''), pt.get('status', ''),
                    ])
                if dev.get('protocol') == 'Modbus TCP':
                    mb_head = [dev.get('ip', ''), f"unit {dev.get('unit_id', '')}", '', '', '']
                    for label, key, idx in (('Holding Register', 'holding_registers', 'register'),
                                            ('Input Register', 'input_registers', 'register'),
                                            ('Coil', 'coils', 'coil')):
                        for reg in dev.get(key, []) or []:
                            writer.writerow(mb_head + [label, reg.get(idx, ''), '',
                                                       reg.get('value', ''), '', '', ''])

    def write_classification_report(self, path: str) -> None:
        """Write a plain-text classification report (v2.2).

        This report is intended for users to attach when submitting a
        device-profile contribution on GitHub, which is public. So it holds
        nothing that identifies the site: devices are numbered, not given by
        address, instance or name (object names often carry serials and room
        numbers). What a profile entry needs is vendor, model, firmware,
        object count, the classification path hit and the cap applied.
        """
        with open(path, 'w', encoding='utf-8') as f:
            # Header
            f.write("HVAC Network Scanner — Classification Report\n")
            f.write(f"Scanner: v{__version__}\n")
            f.write("Holds no addresses, device names or instance numbers: devices\n"
                    "are numbered in scan order.\n")
            f.write("=" * 70 + "\n\n")

            # Tally classification paths across devices
            known_count = 0
            substring_count = 0
            rule_count = 0
            heuristic_count = 0
            default_count = 0
            no_class_count = 0  # devices that weren't deep-scanned

            for dev in self.devices:
                if dev.get('protocol', '').startswith('BACnet'):
                    c = dev.get('_classification')
                    if not c:
                        no_class_count += 1
                        continue
                    exp = (c.get('explanation') or '').lower()
                    if 'known device' in exp:
                        known_count += 1
                    elif 'substring' in exp:
                        substring_count += 1
                    elif 'matched rule' in exp:
                        rule_count += 1
                    elif 'heuristic' in exp:
                        heuristic_count += 1
                    else:
                        default_count += 1

            # Per-device detail
            n = 0
            for dev in _in_address_order(self.devices):
                if not dev.get('protocol', '').startswith('BACnet'):
                    continue
                n += 1
                props = dev.get('properties', {}) or {}
                f.write(f"Device {n}  ({dev.get('protocol')}, vendor ID "
                        f"{dev.get('vendor_id', '?')}")
                if props.get('firmware_revision'):
                    f.write(f", firmware {clean_text(props['firmware_revision'])!r}")
                f.write(")\n")

                c = dev.get('_classification')
                if not c:
                    f.write("  (no deep-scan performed — classification not captured)\n\n")
                    continue
                f.write(f"  vendor: {c.get('vendor_name')!r}\n")
                f.write(f"  model:  {c.get('model_name')!r}\n")
                f.write(f"  object_count: {c.get('object_count')}\n")
                f.write(f"  classification: {c.get('explanation')}\n")
                if c.get('depth_note'):
                    f.write(f"  scan_depth:     {c.get('depth_note')}\n")
                f.write(f"  cap_applied:    {c.get('profile_cap')}\n")
                f.write(f"  class_label:    {c.get('profile_class')}\n")
                if c.get('profile_verified_at'):
                    f.write(f"  verified_at:    {c.get('profile_verified_at')}\n")
                points = len(dev.get('objects', []) or [])
                f.write(f"  points_read:    {points}\n")
                f.write("\n")

            # Summary
            f.write("=" * 70 + "\n")
            f.write("Summary\n")
            f.write("=" * 70 + "\n")
            total = known_count + substring_count + rule_count + heuristic_count + default_count
            f.write(f"Total BACnet devices classified: {total}\n")
            f.write(f"  Known device (exact profile):       {known_count}\n")
            f.write(f"  Vendor-substring match:             {substring_count}\n")
            f.write(f"  Family/prefix rule match:           {rule_count}\n")
            f.write(f"  Heuristic fallback (size-based):    {heuristic_count}\n")
            f.write(f"  Conservative default:               {default_count}\n")
            if no_class_count:
                f.write(f"  Not deep-scanned (no classification): {no_class_count}\n")
            f.write("\n")

            # Call to action for unknown gear
            unknown_any = heuristic_count + default_count
            if unknown_any > 0:
                f.write("-" * 70 + "\n")
                f.write(f"{unknown_any} device(s) fell back to heuristic or default.\n")
                f.write("If the scan worked correctly, please consider submitting a\n")
                f.write("device profile to help other users. Open a GitHub issue at:\n\n")
                f.write("  https://github.com/jamesccupps/HVAC-Network-Scanner/issues\n\n")
                f.write("and select the 'Device profile submission' template.\n")
                f.write("Attach this report; it contains everything needed.\n")


# ---------------------------------------------------------------------------
# The orchestrator
# ---------------------------------------------------------------------------

class ScanEngine:
    def __init__(self, options: ScanOptions,
                 callback: Optional[Callable[[str], None]] = None,
                 stop_event: Optional[threading.Event] = None,
                 device_callback: Optional[Callable[[dict[str, Any]], None]] = None,
                 progress_callback: Optional[Callable[[str, int, int], None]] = None):
        # One entry per target spec, so each /24 gets its own broadcast: a
        # comma list given as one entry (a quoted CLI argument) used to be
        # treated as a single multi-subnet target and sent a limited
        # broadcast, which reaches only the local segment.
        from .netrange import split_targets
        options = replace(options, networks=split_targets(options.networks))
        self.opts = options
        # Every pass logs through this, device-chosen text included (names,
        # banners, titles), so control characters and terminal escapes are
        # stripped here once: the CLI prints log lines to a terminal as-is.
        user_callback = callback or (lambda msg: None)
        self.callback = lambda msg: user_callback(clean_log_line(msg))
        # Fired as each device finishes, so a UI can show results while the
        # scan is still running rather than sitting blank until the end. The
        # device dict is the same object stored in result.devices; treat it as
        # read-only.
        self.device_callback = device_callback or (lambda dev: None)
        # (phase, done, total) as the scan moves along; total 0 means the
        # phase cannot say how long it will take.
        self.progress_callback = progress_callback or (lambda phase, done, total: None)
        self.stop_event = stop_event or threading.Event()
        self.result = ScanResult()
        # Deep-scan workers update counts and the device list concurrently.
        self._result_lock = threading.Lock()
        self._log_lock = threading.Lock()
        self._tls = threading.local()           # per-worker log buffer
        self._t0 = time.monotonic()             # reset when run() starts
        self._bcast_cache: dict[str, str] = {}
        self._local_cache: dict[str, bool] = {}

    def _log(self, msg: str) -> None:
        # The callback is how messages reach the user. They also go to the
        # module logger, but at DEBUG: logging them at INFO meant a CLI run
        # (which configures logging and prints the callback) showed every
        # line twice.
        log.debug(msg)
        buf = getattr(self._tls, 'buffer', None)
        if buf is not None:
            buf.append(msg)
            return
        self._emit_log(msg)

    def _emit_log(self, msg: str) -> None:
        try:
            self.callback(msg)
        except Exception:
            log.exception("log callback failed")

    def _progress(self, phase: str, done: int, total: int) -> None:
        try:
            self.progress_callback(phase, done, total)
        except Exception:
            log.exception("progress callback failed")

    def _add_points(self, n: int) -> None:
        with self._result_lock:
            self.result.counts['points'] += n

    def _stopped(self) -> bool:
        return self.stop_event.is_set()

    def _emit_device(self, dev: dict[str, Any]) -> None:
        """Hand a finished device to the consumer. Never let a UI error
        interrupt the scan."""
        try:
            self.device_callback(dev)
        except Exception:
            log.exception("device callback failed")

    # -- main entry ------------------------------------------------------

    def run(self) -> ScanResult:
        start = time.time()
        self._t0 = time.monotonic()
        self.result.started_at = _now_iso()
        self.result.targets = list(self.opts.networks)

        if not self.opts.networks:
            self._log("No networks specified")
            return self.result

        # Reject unparseable targets before any packet goes out.
        #
        # _allowed_ips_for_targets() swallows parse failures and returns None
        # when nothing parsed, and None means "unbounded — do not filter". So a
        # target the parser rejects used to degrade into deep-scanning every
        # device that answered the Who-Is, which is the opposite of what the
        # user asked for. Fail loudly and scan nothing instead.
        bad = self._invalid_targets()
        if bad:
            for target, reason in bad:
                self._log(f"  [!] Invalid target {target!r}: {reason}")
            self._log("Nothing scanned — fix the target list and re-run.")
            self.result.passes['all'] = 'skipped: invalid target'
            return self._finish(start)

        # v2.1.1: MSTP scanning piggybacks on the BACnet client. If the user
        # asked for MSTP without BACnet, they'd get no results and no error.
        # Warn and gracefully enable BACnet discovery to honor their intent.
        if self.opts.scan_mstp and not self.opts.scan_bacnet:
            self._log("  [!] MSTP scanning requires BACnet discovery — "
                      "enabling BACnet for this scan")
            self.opts = replace(self.opts, scan_bacnet=True)

        self._log_non_default_options()
        status = self.result.passes
        if not self.opts.scan_mstp:
            status['mstp'] = 'off'
        try:
            for one in (('bacnet', 'BACnet', self.opts.scan_bacnet, self._scan_bacnet),
                        ('modbus', 'Modbus', self.opts.scan_modbus, self._scan_modbus),
                        ('p2', 'APOGEE P2', self.opts.scan_p2, self._scan_p2)):
                self._run_pass(*one)
            # One request per address each, on ports of their own, and each
            # a fixed wait: side by side, four waits take the time of one.
            self._run_side_by_side((
                ('knx', 'KNXnet/IP', self.opts.scan_knx, self._scan_knx),
                ('lon', 'LonWorks/IP', self.opts.scan_lon, self._scan_lon),
                ('gateways', 'Serial gateways', self.opts.scan_gateways, self._scan_gateways),
                ('snmp', 'SNMP', self.opts.scan_snmp, self._scan_snmp)))
            self._run_pass('services', 'Services', self.opts.scan_services, self._scan_services)
            if self.opts.scan_mstp and 'mstp' not in status:
                status['mstp'] = status.get('bacnet', 'not reached')
        finally:
            # Always fingerprint whatever we collected. Even on stop_event
            # or scan-pass exceptions, partial results are still useful and
            # deserve model/type/creds annotation in the export.
            try:
                self._refingerprint()
            except Exception:
                log.exception("Fingerprint pass failed")

        return self._finish(start)

    def _run_pass(self, key: str, label: str, wanted: bool, run_pass) -> None:
        """Run one pass and record how it ended in result.passes."""
        status = self.result.passes
        if not wanted:
            status[key] = 'off'
            return
        if self._stopped():
            status[key] = 'stopped before it ran'
            return
        began = time.monotonic()
        try:
            run_pass()
        except Exception as e:
            # Logged where the user sees it too: an exception here used to
            # empty a whole pass with nothing in the GUI.
            log.exception("%s scan pass failed", label)
            self._log(f"  [!] {label} pass failed: {clean_text(str(e))[:200]}")
            status[key] = 'failed'
            return
        finally:
            self.result.seconds[key] = time.monotonic() - began
        if key not in status:
            status[key] = 'stopped partway' if self._stopped() else 'scanned'

    def _run_side_by_side(self, passes) -> None:
        """Run several passes at once, each on its own thread. Each pass's log
        is held back and written whole, in the order given, so the scan log
        reads as if they had run one after another."""
        live = [p for p in passes if p[2] and not self._stopped()]
        for p in passes:
            if p not in live:
                self._run_pass(*p)               # off, or stopped before it ran
        if len(live) < 2:
            for p in live:
                self._run_pass(*p)
            return
        logs: dict[str, list[str]] = {}

        def run(p) -> None:
            self._tls.buffer = []
            try:
                self._run_pass(*p)
            finally:
                logs[p[0]], self._tls.buffer = self._tls.buffer, None

        began = time.monotonic()
        with ThreadPoolExecutor(max_workers=len(live), thread_name_prefix="pass") as pool:
            list(pool.map(run, live))
        self.result.seconds['side_by_side'] = time.monotonic() - began
        with self._log_lock:
            for p in live:
                for line in logs.get(p[0], []):
                    self._emit_log(line)

    def _add_found(self, dev: dict[str, Any], count: str) -> None:
        """File a device a pass found and hand it to the consumer."""
        with self._result_lock:
            self.result.devices.append(dev)
            self.result.counts[count] += 1
        self._emit_device(dev)

    def _log_non_default_options(self) -> None:
        """Say which settings differ from the defaults, at the top of the
        scan. Advanced settings persist between sessions while their panel
        stays closed, so a leftover broadcast override, BBMD or 'always'
        unicast would otherwise widen a scan without anyone noticing."""
        defaults = coverage_options(ScanOptions())
        changed = [f"{k}={v}" for k, v in coverage_options(self.opts).items()
                   if k in _ADVANCED_OPTIONS and v != defaults.get(k)]
        if changed:
            self._log("Advanced settings in effect: " + ", ".join(changed))

    def _finish(self, start: float) -> ScanResult:
        self.result.elapsed = time.time() - start
        self.result.stopped = self._stopped()
        self.result.options = coverage_options(self.opts)

        # "Total devices" counts unique IPs across protocols. A single IP with
        # BACnet + HTTPS + FTP is one device, not three.
        unique_ips = {d.get('ip') for d in self.result.devices if d.get('ip')}

        self._log("=" * 65)
        self._log(f"Scan complete in {self.result.elapsed:.1f}s")
        self._log(f"  BACnet/IP:   {self.result.counts['bacnet']}")
        self._log(f"  BACnet/MSTP: {self.result.counts['mstp']}")
        self._log(f"  Modbus TCP:  {self.result.counts['modbus']}")
        self._log(f"  Service ports: {self.result.counts['services']}")
        self._log(f"  SNMP:        {self.result.counts['snmp']}")
        if self.opts.scan_p2:
            self._log(f"  APOGEE P2:   {self.result.counts['p2']}")
        if self.opts.scan_knx:
            self._log(f"  KNXnet/IP:   {self.result.counts['knx']}")
        if self.opts.scan_lon:
            self._log(f"  LonWorks/IP: {self.result.counts['lon']}")
        if self.opts.scan_gateways:
            self._log(f"  Gateways:    {self.result.counts['gateways']}")
        self._log(f"  Total:       {len(unique_ips)} unique IP(s), "
                  f"{self.result.counts['points']} points/registers")
        timing = self._timing_summary()
        if timing:
            self._log(f"  Time:        {timing}")
        self._log("=" * 65)
        return self.result

    def _timing_summary(self) -> str:
        """Where the time went, pass by pass: 'BACnet 9 min 41 s (deep scan
        9 min 12 s, MS/TP 12 s), Modbus 4 s, ...'."""
        s = self.result.seconds
        labels = (('bacnet', 'BACnet'), ('modbus', 'Modbus'), ('p2', 'APOGEE P2'),
                  ('knx', 'KNXnet/IP'), ('lon', 'LonWorks/IP'), ('gateways', 'Gateways'),
                  ('snmp', 'SNMP'), ('services', 'Services'))
        together = {'knx', 'lon', 'gateways', 'snmp'} if 'side_by_side' in s else set()
        parts = []
        for key, label in labels:
            if key not in s:
                continue
            if key in together:
                if key == min(together & set(s), key=[k for k, _ in labels].index):
                    names = [lb for k, lb in labels if k in together and k in s]
                    parts.append(f"{', '.join(names)} side by side "
                                 f"{_duration(s['side_by_side'])}")
                continue
            text = f"{label} {_duration(s[key])}"
            if key == 'bacnet':
                inner = [f"{name} {_duration(s[sub])}"
                         for sub, name in (('bacnet_deep', 'deep scan'), ('mstp', 'MS/TP'))
                         if sub in s]
                if inner:
                    text += f" ({', '.join(inner)})"
            parts.append(text)
        return ", ".join(parts)

    def _title(self, title: str) -> str:
        """A section heading with the clock time and time since the start."""
        return (f"{title}  ·  {time.strftime('%H:%M:%S')}, "
                f"+{_duration(time.monotonic() - self._t0)}")

    # -- BACnet ---------------------------------------------------------

    def _invalid_targets(self) -> list[tuple[str, str]]:
        """Return [(target, reason)] for every target spec that will not parse."""
        from .netrange import parse_targets, InvalidTargetSyntaxError
        bad: list[tuple[str, str]] = []
        for network in self.opts.networks:
            try:
                parse_targets(network)
            except InvalidTargetSyntaxError as e:
                bad.append((network, str(e)))
        return bad

    def _allowed_ips_for_targets(self) -> "set[str] | None":
        """Return the union of IPs across all user target specs.

        Used to filter I-Am responses so we don't deep-scan devices the
        user never asked about. Returns None if the target set is unbounded
        (shouldn't happen in normal use) so callers can short-circuit the
        filter gracefully.
        """
        from .netrange import parse_targets, InvalidTargetSyntaxError
        allowed: set[str] = set()
        for network in self.opts.networks:
            try:
                for ip in parse_targets(network):
                    allowed.add(ip)
            except InvalidTargetSyntaxError:
                log.debug("could not parse target for allowlist: %s", network)
                continue
        return allowed or None

    def _bcast_for(self, network: str) -> str:
        """Broadcast target for `network`, worked out (and logged) once.

        Both the BACnet/IP and the MS/TP passes ask, and computing it twice
        logged the same explanation twice."""
        if network not in self._bcast_cache:
            self._bcast_cache[network] = self._compute_bcast(network)
        return self._bcast_cache[network]

    def _compute_bcast(self, network: str) -> str:
        """Compute the broadcast target for the BACnet Who-Is.

        v2.1.2: Does the right thing automatically for every supported
        target syntax. The user never has to think about this.

        Rules:
        - Explicit override in ScanOptions (advanced/CLI) wins.
        - CIDR /24 or wider: use its own broadcast_address.
        - Narrower CIDR (/25–/31): use the enclosing /24's broadcast.
          (Because the narrow CIDR's math broadcast is not a real
          Ethernet broadcast on a physical /24 — previously a silent
          failure mode.)
        - /32 single host or range/list: if every IP fits in one /24,
          use that /24's broadcast. Otherwise use limited broadcast
          255.255.255.255 and log that we did.
        """
        if self.opts.bacnet_broadcast:
            return self.opts.bacnet_broadcast
        # Try plain CIDR first.
        try:
            net = ipaddress.ip_network(network, strict=False)
            if net.prefixlen < 24 and not net.is_loopback:
                # Wider than a /24. If this PC is on it, its broadcast address
                # (10.0.255.255 for 10.0.0.0/16) is usually not the physical
                # subnet's: sent from a /24 it goes to the gateway as unicast
                # and is dropped. The limited broadcast reaches the whole
                # local segment, whatever its size.
                src = self._source_address(str(net.network_address + 1))
                if src is not None and ipaddress.ip_address(src) in net:
                    self._log(f"  {network} is wider than a /24 and this PC is on it "
                              f"({src}); Who-Is broadcasting to 255.255.255.255, "
                              f"which reaches the whole local segment. Parts of "
                              f"{network} behind a router need unicast discovery "
                              f"or a BBMD.")
                    return "255.255.255.255"
                return str(net.broadcast_address)
            if net.prefixlen <= 24:
                return str(net.broadcast_address)
            if net.prefixlen == 32:
                # Single host — broadcast to the enclosing /24.
                supernet = net.supernet(new_prefix=24)
                self._log(
                    f"  Single-host target {net.network_address}; "
                    f"Who-Is broadcasting to {supernet.broadcast_address} "
                    f"(the enclosing /24)."
                )
                return str(supernet.broadcast_address)
            # /25–/31: narrower than a physical /24.
            supernet = net.supernet(new_prefix=24)
            self._log(
                f"  CIDR {network} is narrower than /24; "
                f"Who-Is broadcasting to {supernet.broadcast_address} "
                f"(the enclosing /24) instead of {net.broadcast_address}, "
                f"which isn't a real broadcast on your physical subnet."
            )
            return str(supernet.broadcast_address)
        except ValueError:
            pass
        # Not a CIDR — parse it as a range/list and see if all IPs fit in
        # a single /24. If yes, use that /24's broadcast; otherwise fall
        # back to limited broadcast.
        from .netrange import parse_targets, InvalidTargetSyntaxError
        try:
            hosts = parse_targets(network)
        except InvalidTargetSyntaxError:
            self._log(
                f"  [!] Target {network!r} is not a CIDR and not a valid "
                f"range; using limited broadcast 255.255.255.255 for Who-Is."
            )
            return "255.255.255.255"
        if not hosts:
            return "255.255.255.255"
        # All-in-one-/24 check: mask every host to /24 network address.
        try:
            subnets_24 = {
                str(ipaddress.ip_interface(f"{h}/24").network.network_address)
                for h in hosts
            }
        except ValueError:
            subnets_24 = set()
        if len(subnets_24) == 1:
            one_subnet = next(iter(subnets_24))
            bcast_24 = str(ipaddress.ip_network(f"{one_subnet}/24").broadcast_address)
            self._log(
                f"  Target is a range within {one_subnet}/24; "
                f"Who-Is broadcasting to {bcast_24}."
            )
            return bcast_24
        # Range crosses multiple /24s — safest choice is limited broadcast.
        self._log(
            f"  Target {network!r} spans multiple /24s "
            f"({len(subnets_24)} subnets); using limited broadcast "
            f"255.255.255.255 for Who-Is."
        )
        return "255.255.255.255"

    def _scan_bacnet(self) -> None:
        self._log("=" * 65)
        self._log(self._title("BACNET/IP DISCOVERY"))
        self._log("=" * 65)

        client = BACnetClient(
            timeout=self.opts.timeout,
            callback=self.callback,
            rate_limit_ms=self.opts.rate_limit_ms,
        )

        try:
            client.open()
            try:
                self.result.bacnet_port = client._sock.getsockname()[1]
            except (AttributeError, OSError):
                self.result.bacnet_port = getattr(client, '_bound_port', None)
            first = parse_first_host(self.opts.networks)
            if first and self.result.local_address is None:
                self.result.local_address = self._source_address(first)

            # v2.1.2: compute the authoritative set of IPs the user asked
            # for, so we can drop I-Am responses from devices outside their
            # target range. A Who-Is broadcast reaches every device on the
            # subnet (that's how BACnet works); the user typed a specific
            # range and we should respect that intent by filtering, not by
            # deep-scanning everything that answered.
            allowed_ips = self._allowed_ips_for_targets()

            # Foreign Device registration, if asked for. Failure is fatal to
            # the BACnet pass rather than silently falling back to a local
            # broadcast: the user named a BBMD because the devices are not on
            # this subnet, so a local sweep would report an empty network and
            # look like a clean result.
            if self.opts.bbmd:
                if not client.register_foreign_device(self.opts.bbmd,
                                                      self.opts.bbmd_ttl):
                    self._log(f"  [!] Could not register with BBMD "
                              f"{self.opts.bbmd}. Check the address, that UDP "
                              f"47808 is reachable, and that the device is "
                              f"configured to accept foreign device "
                              f"registrations. Skipping BACnet discovery.")
                    why = f"skipped: could not register with BBMD {self.opts.bbmd}"
                    self.result.passes['bacnet'] = why
                    if self.opts.scan_mstp:
                        self.result.passes['mstp'] = why
                    return

            # v2.1.2: consolidate broadcasts by unique destination. When the
            # user provides comma-separated targets on the same subnet
            # (e.g. "10.0.0.245, 10.0.0.201, 10.0.0.230, 10.0.0.176"), all
            # four targets resolve to the same /24 broadcast (10.0.0.255).
            # Previously we broadcast once per target token — four identical
            # broadcasts with four identical I-Am storms in response. Now
            # we compute the unique broadcast set and fire once per bcast.
            # Also dedupe discovered devices across any remaining iterations
            # as a belt-and-suspenders safety net for genuinely multi-subnet
            # target sets.
            bcast_to_networks: dict[str, list[str]] = {}
            for network in self.opts.networks:
                bcast = self._bcast_for(network)
                bcast_to_networks.setdefault(bcast, []).append(network)

            if len(self.opts.networks) > len(bcast_to_networks):
                saved = len(self.opts.networks) - len(bcast_to_networks)
                self._log(f"  Consolidated {len(self.opts.networks)} target(s) "
                          f"into {len(bcast_to_networks)} broadcast(s) "
                          f"(saved {saved} redundant Who-Is broadcasts).")

            seen_devices: set[tuple[str, Any]] = set()
            to_scan: list[dict[str, Any]] = []
            heard_any = False

            for bcast, networks_for_bcast in bcast_to_networks.items():
                if self._stopped():
                    break
                # Log which user targets map to this broadcast
                targets_label = ", ".join(networks_for_bcast)
                self._log(f"\nBACnet/IP scan: {targets_label}")
                self._log(f"  Broadcasting Who-Is to {bcast}:47808 "
                          f"(we send Who-Is — we do not send I-Am)")
                self._progress("BACnet discovery", 0, 0)
                devices = self._discover_whois_on(client, bcast)
                if not devices and not self._stopped():
                    alt = self._fallback_bcast(bcast, networks_for_bcast)
                    if alt:
                        self._log(f"  Nothing answered; trying once more with a "
                                  f"broadcast to {alt} (the physical subnet may be "
                                  f"{'larger than a /24' if alt.endswith('255.255.255') else 'reached through another interface'}).")
                        devices = self._discover_whois_on(client, alt)
                heard_any = heard_any or bool(devices)

                # Filter: drop I-Am responses from IPs the user didn't ask for.
                # Also dedupe against devices seen in earlier iterations
                # (in case the user had targets spanning multiple /24s).
                kept = []
                dropped = 0
                duplicates = 0
                outside: dict[str, int] = {}
                for dev in devices:
                    ip = dev.get('ip', '')
                    if allowed_ips is not None and ip not in allowed_ips:
                        dropped += 1
                        try:
                            net = str(ipaddress.ip_network(f"{ip}/24", strict=False))
                        except ValueError:
                            net = str(ip)
                        outside[net] = outside.get(net, 0) + 1
                        continue
                    dedup_key = (ip, dev.get('instance'))
                    if dedup_key in seen_devices:
                        duplicates += 1
                        continue
                    seen_devices.add(dedup_key)
                    kept.append(dev)
                dup_note = f", {duplicates} duplicate(s)" if duplicates else ""
                self._log(f"  Discovered {len(devices)} device(s); "
                          f"kept {len(kept)} in target range "
                          f"(dropped {dropped} out-of-range{dup_note}).")
                if outside:
                    # Where they were: often the rest of the site, reached
                    # through a BBMD, and what to add to the targets.
                    for net, n in outside.items():
                        self.result.outside_targets[net] = (
                            self.result.outside_targets.get(net, 0) + n)
                    shown = sorted(outside.items(), key=lambda kv: -kv[1])
                    self._log("    Answered from outside the targets (not scanned): "
                              + ", ".join(f"{net} ({n})" for net, n in shown[:8])
                              + (f" and {len(shown) - 8} more subnet(s)" if len(shown) > 8 else "")
                              + ". Add them to the targets to scan them.")
                # v2.1.2: if the user had a specific target but got zero
                # matches, the device may be offline, not BACnet/IP, or
                # firewalled. Tell them instead of leaving them guessing.
                if (len(kept) == 0
                        and allowed_ips is not None
                        and len(allowed_ips) > 0
                        and len(devices) > 0):
                    self._explain_no_match(allowed_ips)
                for dev in kept:
                    # A router answers a global Who-Is on behalf of the MS/TP
                    # devices behind it. Those arrive here, not in the MS/TP
                    # pass, and used to be labelled BACnet/IP and counted as
                    # IP devices.
                    dev['protocol'] = ('BACnet/MSTP' if dev.get('source_network')
                                       else 'BACnet/IP')
                    mstp_tag = (f" (MSTP net {dev['source_network']} "
                                f"via {dev['ip']})" if dev.get('source_network') else "")
                    self._log(f"    Device {dev.get('instance','?')} "
                              f"at {dev.get('ip','?')}{mstp_tag}")
                to_scan.extend(kept)

            if not self._stopped():
                found = self._discover_unicast(client, allowed_ips, seen_devices)
                to_scan.extend(found)
                heard_any = heard_any or bool(found)

            if not heard_any and not self.opts.bbmd and not self._stopped():
                self._explain_silence()

            if self.opts.read_bbmd_tables and not self._stopped():
                self._inventory_bbmds(client, to_scan)

            began = time.monotonic()
            try:
                self._deep_scan_devices(client, to_scan)
            finally:
                self.result.seconds['bacnet_deep'] = time.monotonic() - began

            if self.opts.scan_mstp and not self._stopped():
                began = time.monotonic()
                try:
                    self._scan_mstp(client)
                finally:
                    self.result.seconds['mstp'] = time.monotonic() - began

        finally:
            client.close()

    def _explain_no_match(self, allowed_ips: set[str]) -> None:
        missing = sorted(allowed_ips)
        shown = missing[:5]
        more = f" (and {len(missing)-5} more)" if len(missing) > 5 else ""
        self._log(
            f"  Note: target IP(s) {shown}{more} did not "
            f"respond to Who-Is on UDP 47808. This means either "
            f"the device is not running BACnet/IP, or this "
            f"scanner cannot reach it. Possibilities:"
        )
        self._log(
            "    - Device does not have a BACnet/IP stack enabled. "
            "Some devices that support BACnet ship with it disabled "
            "or on non-standard ports, or run a firmware variant "
            "that speaks a proprietary protocol instead. For example, "
            "Siemens APOGEE PXC panels with firmware revision 2.x "
            "speak proprietary P2/Apogee Ethernet. The same "
            "hardware with firmware revision 3.x speaks BACnet/IP "
            "and is scannable with this tool."
        )
        self._log("    - Firewall blocks UDP 47808 between this scanner "
                  "and the target.")
        self._log("    - Device uses a fundamentally different BMS "
                  "protocol (Modbus, LonTalk, JCI N2, etc.).")
        self._log("    - Device is offline or unreachable at the IP layer.")
        self._log(
            "  If the device pings but this message appears, check "
            "its BACnet/IP configuration in its management interface. "
            "Many devices have BACnet disabled by default."
        )

    def _explain_silence(self) -> None:
        """Nothing at all answered. Say what most often causes that."""
        self._log("  [!] No BACnet device answered.")
        if sys.platform.startswith('win'):
            self._log(
                "      On Windows the usual cause is Windows Firewall: replies to "
                "a broadcast come from addresses this program never sent to, "
                "and are dropped unless the program is allowed inbound UDP 47808 "
                "(Windows Defender Firewall > Allow an app, or the prompt shown "
                "the first time it runs). A device on another subnet or VLAN "
                "will not hear a broadcast at all — scan with unicast discovery "
                "set to 'always', or register with a BBMD.")
        else:
            self._log(
                "      Check that a host firewall allows inbound UDP 47808, and "
                "that the devices share this subnet. For another subnet or "
                "VLAN, use unicast discovery ('always') or a BBMD.")

    # -- unicast discovery ------------------------------------------------

    def _discover_unicast(self, client: BACnetClient,
                          allowed_ips: "set[str] | None",
                          seen: set[tuple[str, Any]]) -> list[dict[str, Any]]:
        """Probe target addresses a broadcast cannot have reached.

        Who-Is does not cross a router. When the building system sits on its
        own VLAN and the scanner on another — common, and the right way to
        run a BAS network — broadcast discovery finds nothing even though
        unicast BACnet to every controller works. See
        BACnetClient.discover_unicast for the probe itself.
        """
        mode = (self.opts.unicast_discovery or "auto").lower()
        if mode == "off" or self.opts.bbmd or allowed_ips is None:
            return []
        answered = {ip for ip, _inst in seen}
        candidates = [ip for ip in self._target_ips_in_order() if ip not in answered]
        if mode == "auto":
            # Every silent target on another subnet is probed, whatever
            # answered the broadcast from there. Answers from another subnet
            # say nothing about whether the broadcast covered it: a BBMD's
            # relay passed on none of one site's 112 controllers in one scan
            # and 83 in the next, and the BBMD itself answers directly. Both
            # once made the scanner skip the rest of the subnet. Probing the
            # silent addresses costs one short wait (two at most).
            candidates = [ip for ip in candidates if not self._is_local(ip)]
            if not candidates:
                return []
            if len(candidates) > UNICAST_AUTO_LIMIT:
                self._log(f"  {len(candidates)} target address(es) are on another "
                          f"subnet, where a broadcast does not reach. That is more "
                          f"than auto mode probes ({UNICAST_AUTO_LIMIT}); set "
                          f"unicast discovery to 'always' to probe them.")
                return []
        if not candidates:
            return []

        self._log(f"\nUnicast BACnet discovery: probing {len(candidates)} "
                  f"address(es) a broadcast cannot reach")
        self._progress("BACnet unicast discovery", 0, len(candidates))
        found = client.discover_unicast(candidates, stop_fn=self._stopped)
        kept = []
        for dev in found:
            key = (dev['ip'], dev.get('instance'))
            if key in seen:
                continue
            seen.add(key)
            dev['protocol'] = 'BACnet/IP'
            self._log(f"    Device {dev.get('instance', '?')} at {dev['ip']} "
                      f"(unicast)")
            kept.append(dev)
        self._log(f"  Unicast discovery found {len(kept)} device(s).")
        return kept

    # -- BBMDs --------------------------------------------------------------

    def _inventory_bbmds(self, client: BACnetClient,
                         devices: list[dict[str, Any]]) -> None:
        """Read the tables of every BBMD among the discovered IP devices.

        The broadcast table lists the other subnets a BBMD links into one
        BACnet network — often parts of the site nobody asked the scanner to
        look at — and the foreign-device table lists who has registered to
        hear the site's broadcasts. See BACnetClient.read_bbmd_tables.
        """
        ips = list(dict.fromkeys(d['ip'] for d in devices
                                 if d.get('protocol') == 'BACnet/IP'))
        if self.opts.bbmd and self.opts.bbmd not in ips:
            ips.append(self.opts.bbmd)
        if not ips:
            return
        tables = client.read_bbmd_tables(ips, stop_fn=self._stopped)
        if not tables:
            return
        self._log(f"\nBBMDs: {len(tables)} of {len(ips)} BACnet/IP address(es)")
        targets = set(self._target_ips_in_order())
        outside: set[str] = set()
        for ip, table in tables.items():
            peers = [e['address'].rsplit(':', 1)[0] for e in table['bdt']]
            others = [p for p in peers if p != ip]
            outside.update(p for p in others if p not in targets)
            line = (f"  BBMD at {ip}: links {len(others)} other subnet(s) "
                    f"({', '.join(others)})" if others
                    else f"  BBMD at {ip}: no peer BBMDs")
            fdt = table.get('fdt')
            if fdt is None:
                line += "; foreign device table not readable"
            elif fdt:
                line += (f"; {len(fdt)} foreign device(s) registered: "
                         + ", ".join(f"{e['address']} ({e['remaining']} s left)"
                                     for e in fdt))
            else:
                line += "; no foreign devices registered"
            self._log(line)
            for dev in devices:
                if dev['ip'] == ip and dev.get('protocol') == 'BACnet/IP':
                    dev['bbmd'] = table
        if outside and targets:
            self._log(f"  Peer BBMD(s) outside the scanned targets: "
                      f"{', '.join(sorted(outside, key=_ip_key))} — other BACnet "
                      f"subnets on this site.")

    def _target_ips_in_order(self) -> list[str]:
        from .netrange import parse_targets, InvalidTargetSyntaxError
        try:
            return parse_targets(self.opts.networks)
        except InvalidTargetSyntaxError:
            return []

    def _is_local(self, ip: str) -> bool:
        """Whether `ip` is on a directly attached network, judged the way the
        rest of the engine judges subnets: by /24.

        The interface the OS would route `ip` through is found by
        "connecting" a UDP socket, which sends nothing. If that interface's
        address shares the target's /24, a broadcast reaches it.
        """
        net = str(ipaddress.ip_network(f"{ip}/24", strict=False))
        if net not in self._local_cache:
            local = self._source_address(ip)
            self._local_cache[net] = (
                local is None                      # unroutable: unicast won't help
                or str(ipaddress.ip_network(f"{local}/24", strict=False)) == net)
        return self._local_cache[net]

    def _source_address(self, ip: str) -> Optional[str]:
        """This PC's address on the interface it would use to reach `ip`,
        found by "connecting" a UDP socket (which sends nothing); None if
        there is no route."""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect((ip, 47808))
                return s.getsockname()[0]
        except OSError:
            return None

    def _fallback_bcast(self, bcast: str, networks: list[str]) -> Optional[str]:
        """Another broadcast to try once when `bcast` got no answer at all
        from a subnet this PC is on.

        A /24's broadcast address is an ordinary host on a /23 or wider
        physical subnet, so it reaches nobody there; the limited broadcast
        255.255.255.255 reaches the whole segment whatever its mask. The
        other way round, Windows sends the limited broadcast out of one
        interface only, which on a PC with several may not be the one facing
        the building network; the /24 broadcast of this PC's own address on
        that network goes out the right one.
        """
        if self.opts.bacnet_broadcast or self.opts.bbmd:
            return None
        try:
            first = parse_first_host(networks)
        except ValueError:
            return None
        if first is None or ipaddress.ip_address(first).is_loopback:
            return None
        if bcast != "255.255.255.255":
            return "255.255.255.255" if self._is_local(first) else None
        src = self._source_address(first)
        if src is None or ipaddress.ip_address(src).is_loopback:
            return None
        if not any(_contains(n, src) for n in networks):
            return None
        alt = str(ipaddress.ip_network(f"{src}/24", strict=False).broadcast_address)
        return alt if alt != bcast else None

    # -- deep scan ----------------------------------------------------------

    def _deep_scan_devices(self, client: BACnetClient,
                           devices: list[dict[str, Any]]) -> None:
        """Deep-scan discovered devices, several at a time.

        Devices are grouped by IP address and each group runs on one worker,
        in order. A router and every MS/TP device behind it share the
        router's address, so they share a worker too: an MS/TP trunk at
        38,400 baud is the slowest link on the site and must not be asked to
        carry two conversations at once.
        """
        if not devices:
            return
        groups: "OrderedDict[str, list[dict[str, Any]]]" = OrderedDict()
        for dev in devices:
            groups.setdefault(dev['ip'], []).append(dev)
        workers = max(1, min(self.opts.bacnet_workers or 1, len(groups)))
        total = len(devices)
        done = [0]
        busy: dict[str, float] = {}       # address -> when its current device started
        told = [False]
        self._progress("BACnet deep scan", 0, total)
        if self.opts.deep_scan and workers > 1:
            self._log(f"\nDeep-scanning {total} device(s) on {len(groups)} "
                      f"address(es), {workers} at a time")

        def phase(n: int) -> str:
            """Name the devices holding the scan up: a controller that
            answers slowly otherwise looks like a frozen scan (one site sat
            at 180 / 183 for minutes with nothing on screen saying why)."""
            now = time.monotonic()
            with self._result_lock:
                flight = sorted(busy.items(), key=lambda kv: kv[1])
            only_these = total - n - len(flight) <= 0
            slow = [(ip, now - t0) for ip, t0 in flight
                    if only_these or now - t0 >= SLOW_DEVICE_S]
            if not slow:
                return "BACnet deep scan"
            if only_these and not told[0]:
                told[0] = True
                self._log("  Still reading " + ", ".join(
                    f"{ip} ({_duration(s)})" for ip, s in slow) + "; the rest are done.")
            shown = ", ".join(ip for ip, _s in slow[:3])
            more = f" and {len(slow) - 3} more" if len(slow) > 3 else ""
            return f"BACnet deep scan · still reading {shown}{more}"

        def finish(dev: dict[str, Any]) -> None:
            proto_key = 'mstp' if dev.get('protocol') == 'BACnet/MSTP' else 'bacnet'
            with self._result_lock:
                self.result.devices.append(dev)
                self.result.counts[proto_key] += 1
                done[0] += 1
                n = done[0]
            self._emit_device(dev)
            self._progress(phase(n), n, total)

        def run_group(group: list[dict[str, Any]]) -> None:
            for dev in group:
                if self._stopped():
                    # Found but not read: kept with what its I-Am said. Until
                    # 2.17 Stop dropped every device not yet deep-scanned,
                    # though discovery had found it.
                    if self.opts.deep_scan:
                        dev['cut_short'] = "the scan was stopped before it was read"
                    finish(dev)
                    continue
                if self.opts.deep_scan:
                    with self._result_lock:
                        busy[dev['ip']] = time.monotonic()
                    try:
                        self._deep_read(client, dev, buffered=workers > 1)
                    except Exception:
                        log.exception("deep read of %s failed", dev.get('ip'))
                    finally:
                        with self._result_lock:
                            busy.pop(dev['ip'], None)
                finish(dev)

        if workers == 1:
            for group in groups.values():
                run_group(group)
        else:
            with ThreadPoolExecutor(max_workers=workers,
                                    thread_name_prefix="bacnet-deep") as pool:
                list(pool.map(run_group, groups.values()))

        # Keep the result in discovery order, whatever order workers finished.
        order = {id(d): i for i, d in enumerate(devices)}
        with self._result_lock:
            scanned = [d for d in self.result.devices if id(d) in order]
            others = [d for d in self.result.devices if id(d) not in order]
            self.result.devices = others + sorted(scanned, key=lambda d: order[id(d)])

    def _discover_whois_on(self, client: BACnetClient, bcast: str) -> list[dict]:
        """Discover devices on a subnet. Chunked by instance range if configured.

        Single-broadcast mode (default): one Who-Is to the subnet, collect all
        I-Ams. Fine for /24s and small sites.

        Chunked mode (`whois_chunk_size > 0`): Who-Is low=N high=N+chunk-1 in a
        loop from 0 to `whois_max_instance`. Intended for large/busy sites where
        a global Who-Is would produce a damaging I-Am storm. Each chunk sleeps
        `whois_chunk_delay_ms` between broadcasts.

        Across an empty stretch the range doubles with each empty chunk, and
        drops back to the chunk size at the first answer. That covers all
        4,194,303 instances in a dozen or so requests past the last device,
        where stopping after ten empty chunks (as until 2.9.1) never asked
        about a site numbered 1-500 and 100,001 upward.
        """
        via_bbmd = bool(self.opts.bbmd)
        chunk = self.opts.whois_chunk_size
        if chunk <= 0:
            if via_bbmd:
                return client.discover_who_is_via_bbmd()
            return client.discover_who_is(target_ip=bcast)

        # Chunked discovery
        self._log(f"  Chunked Who-Is: range 0–{self.opts.whois_max_instance} "
                  f"in steps of {chunk}")
        seen: set[tuple[str, int]] = set()
        out: list[dict] = []
        # Listen briefly per chunk: replies to a narrow range come quickly,
        # and a full timeout per chunk made a large site's discovery crawl.
        wait = min(self.opts.timeout, 3.0)
        size = chunk
        low = 0
        while low <= self.opts.whois_max_instance and not self._stopped():
            high = min(low + size - 1, self.opts.whois_max_instance)
            if via_bbmd:
                batch = client.discover_who_is_via_bbmd(low=low, high=high, wait=wait)
            else:
                batch = client.discover_who_is(target_ip=bcast, low=low, high=high,
                                               wait=wait)
            new_in_batch = 0
            for dev in batch:
                key = (dev['ip'], dev.get('instance'))
                if key in seen:
                    continue
                seen.add(key)
                out.append(dev)
                new_in_batch += 1
            if new_in_batch:
                self._log(f"    {low}–{high}: +{new_in_batch} device(s) "
                          f"(total {len(out)})")
                size = chunk
            else:
                size *= 2
            if self.opts.whois_chunk_delay_ms > 0:
                time.sleep(self.opts.whois_chunk_delay_ms / 1000.0)
            low = high + 1
        return out

    def _scan_mstp(self, client: BACnetClient) -> None:
        self._log("\n" + "=" * 65)
        self._log(self._title("BACNET MSTP / REMOTE NETWORK DISCOVERY"))
        self._log("=" * 65)

        existing = {(d['ip'], d.get('instance')) for d in self.result.devices
                    if str(d.get('protocol', '')).startswith('BACnet')}

        # v2.1.2: apply the same target-IP filter to MSTP. An MSTP device
        # discovered behind a router whose IP is outside the user's target
        # range should not be enumerated or deep-scanned. The user typed a
        # range; respect it.
        allowed_ips = self._allowed_ips_for_targets()

        # v2.1.2: consolidate MSTP discovery broadcasts the same way the
        # BACnet/IP scan does — one Who-Is-Router-To-Network per unique
        # broadcast address, not per target token.
        bcast_set: set[str] = set()
        for network in self.opts.networks:
            bcast_set.add(self._bcast_for(network))

        for bcast in sorted(bcast_set):
            if self._stopped():
                break

            self._log(f"  Asking {bcast} for routers (Who-Is-Router-To-Network)")
            routers, dnets = client.discover_routers(target_ip=bcast)

            # Filter routers to ones in the user's target range BEFORE we
            # enumerate anything behind them. Otherwise we'd still send
            # Who-Is to each DNET (which could trip out-of-range MSTP
            # devices even though we wouldn't keep the results).
            if allowed_ips is not None:
                in_range_routers = [r for r in routers if r.get('ip') in allowed_ips]
                in_range_router_ips = {r['ip'] for r in in_range_routers}
                in_range_dnets = [dn for dn in dnets
                                   if any(dn in r.get('networks', [])
                                          for r in in_range_routers)]
                if len(routers) != len(in_range_routers):
                    self._log(
                        f"  Found {len(routers)} router(s); "
                        f"{len(in_range_routers)} in target range "
                        f"({sorted(in_range_router_ips) or 'none'}). "
                        f"Skipping MSTP enumeration behind the rest."
                    )
                else:
                    self._log(f"  Found {len(routers)} router(s), "
                              f"{len(in_range_dnets)} remote network(s) in range")
                dnets_to_scan = in_range_dnets
            else:
                self._log(f"  Found {len(routers)} router(s), "
                          f"{len(dnets)} remote network(s)")
                dnets_to_scan = dnets

            # A router passes a global Who-Is on to its MS/TP side, so the
            # BACnet/IP pass has usually heard from every network already.
            # Asking those again costs a timeout plus the MS/TP allowance and
            # turns up the same devices.
            heard = {d.get('source_network') for d in self.result.devices
                     if d.get('source_network') is not None}
            already = [dn for dn in dnets_to_scan if dn in heard]
            if already:
                self._log(f"  Network(s) {', '.join(str(d) for d in already)} already "
                          f"answered the global Who-Is; not asking again.")
            dnets_to_scan = [dn for dn in dnets_to_scan if dn not in heard]
            if not dnets_to_scan or self._stopped():
                continue
            # One directed Who-Is per remote network, all sent before any
            # reply is awaited: each I-Am names its network (SNET), so one
            # collection window serves them all. One at a time, every network
            # cost a full timeout plus the MS/TP allowance on its own.
            self._log(f"  -> Who-Is to DNET(s) {', '.join(str(d) for d in dnets_to_scan)}...")
            mstp_devs = client.discover_who_is_networks(
                target_ip=bcast, dnets=dnets_to_scan, extra_wait=2.0)

            # Second filter: the routed Who-Is on the wire is a broadcast
            # that hits all routers on the segment; a router not in our
            # target could still proxy an I-Am back. Drop those.
            kept_mstp = []
            dropped_mstp = 0
            for dev in mstp_devs:
                ip = dev.get('ip', '')
                if allowed_ips is None or ip in allowed_ips:
                    kept_mstp.append(dev)
                else:
                    dropped_mstp += 1
            if dropped_mstp:
                self._log(f"    Dropped {dropped_mstp} MSTP response(s) "
                          f"from routers outside target range. "
                          f"Kept {len(kept_mstp)}.")

            new_devs = []
            for dev in kept_mstp:
                key = (dev['ip'], dev.get('instance'))
                if key in existing:
                    continue
                existing.add(key)
                dev['protocol'] = 'BACnet/MSTP'
                self._log(f"    Device {dev.get('instance', '?')} on MSTP net "
                          f"{dev.get('source_network')} via {dev['ip']}")
                new_devs.append(dev)
            if not new_devs:
                self._log("    No MS/TP devices beyond those already found.")
            self._deep_scan_devices(client, new_devs)

        if not self._stopped():
            self._scan_remote_mstp(client)

    def _scan_remote_mstp(self, client: BACnetClient) -> None:
        """MS/TP networks behind routers on another subnet, without a BBMD.

        Broadcast router discovery cannot see these routers, and the routers
        and the devices behind them broadcast their answers on their own
        subnet, where the scanner is not. So, for the routers unicast
        discovery found:

        1. Network numbers come from the routers' Network Port objects (read
           in the deep scan), or from routers that answer a Who-Is-Router-To-
           Network sent to them directly.
        2. A routed Who-Is goes to each router for each network. Devices that
           answer the requester directly are found here.
        3. A network that stays silent is, with `mstp_mac_probe`, asked one
           MS/TP address at a time with a confirmed read, whose reply is
           always routed back. Without it, the log says how to reach it.
        """
        remote = [d for d in self.result.devices
                  if d.get('discovered_via') == 'unicast'
                  and d.get('protocol') == 'BACnet/IP']
        if not remote:
            return
        heard = {d.get('source_network') for d in self.result.devices
                 if d.get('source_network') is not None}
        routes: dict[int, dict[str, Any]] = {}
        ip_nets: set[int] = set()
        for dev in remote:
            for port in dev.get('network_ports') or []:
                net = port.get('network')
                if not net:
                    continue
                if port.get('type') == 'MS/TP':
                    routes.setdefault(net, {'ip': dev['ip'], 'type': 'MS/TP',
                                            'mac': port.get('mac'),
                                            'max_master': port.get('max_master')})
                else:
                    ip_nets.add(net)
        # A router's routing table names networks further on, through other
        # routers. A Who-Is routed to this router reaches them as well.
        for dev in remote:
            for port in dev.get('network_ports') or []:
                for route in port.get('routes') or []:
                    if route.get('network') and route.get('status') != 'disconnected':
                        routes.setdefault(route['network'], {
                            'ip': dev['ip'], 'type': None, 'via': route.get('via')})
        # Only devices whose Network Ports were not read need asking: the
        # ports already say which networks a router serves, and that a plain
        # controller serves none. A router that answers does so at once.
        unknown = list(dict.fromkeys(d['ip'] for d in remote if not d.get('network_ports')))
        for router in (client.discover_routers_unicast(
                unknown, wait=min(self.opts.timeout, 2.0)) if unknown else []):
            for net in router['networks']:
                routes.setdefault(net, {'ip': router['ip'], 'type': None})
        todo = {n: r for n, r in sorted(routes.items())
                if n not in heard and n not in ip_nets}
        if self._stopped():
            return
        bbmd = _foreign_device_bbmd(self.result.devices)
        via = (f"register with the BBMD at {bbmd} (BBMD in Advanced settings, or "
               f"--bbmd {bbmd})" if bbmd else
               "register with a BBMD on that subnet (BBMD in Advanced settings, or --bbmd)")
        if not routes and unknown and not self.opts.bbmd:
            # Subnets where nothing answered a broadcast: the scanner is not on
            # them and no BBMD relays their broadcasts here. A router there
            # announces its networks by broadcast, few answer a direct
            # question, and the devices' Network Ports were not read (a
            # devices-only scan reads none), so nothing says what is behind
            # them. Until 2.14.1 this was silent: a scan from another subnet
            # just had no MS/TP devices.
            by_broadcast = {_net24(d['ip']) for d in self.result.devices
                            if d.get('protocol') == 'BACnet/IP'
                            and d.get('discovered_via') != 'unicast'}
            dark = sorted({_net24(d['ip']) for d in remote} - by_broadcast,
                          key=lambda n: _ip_key(n.split('/')[0]))
            if dark:
                self._log("\nMS/TP behind routers on other subnets")
                self._log(f"  BACnet devices on {', '.join(dark)} answered only when "
                          f"asked directly. Routers there announce their networks, and "
                          f"MS/TP devices their I-Am, by broadcast on that subnet, which "
                          f"does not reach this computer, so any MS/TP devices behind "
                          f"them are not in this scan. To include them, {via}, or scan "
                          f"from that subnet.")
                self.result.remote_mstp = {'bbmd': bbmd, 'subnets': dark, 'networks': []}
            return
        if not todo:
            return

        self._log("\nMS/TP behind routers on other subnets")
        by_router: "OrderedDict[str, list[int]]" = OrderedDict()
        for net, route in todo.items():
            by_router.setdefault(route['ip'], []).append(net)
        found: list[dict[str, Any]] = []
        for ip, nets in by_router.items():
            if self._stopped():
                return
            self._log(f"  Router {ip}: routed Who-Is to network(s) "
                      f"{', '.join(str(n) for n in nets)}")
            for dev in client.discover_who_is_networks(
                    target_ip=ip, dnets=nets, extra_wait=2.0, unicast=True):
                if dev['ip'] == ip:
                    dev['discovered_via'] = 'routed who-is'
                    found.append(dev)
        answered = {d.get('source_network') for d in found}
        silent = [n for n in todo if n not in answered]
        # With the probe on, every network gets it: a network where some
        # devices answered the routed Who-Is may still hold devices that only
        # ever broadcast.
        for net, route in (todo.items() if self.opts.mstp_mac_probe else ()):
            if self._stopped():
                return
            if route.get('type') != 'MS/TP':
                self._log(f"  Network {net} via {route['ip']}: not known to be "
                          f"MS/TP (the router has no Network Port for it), so its "
                          f"addresses are not probed.")
                continue
            top = route.get('max_master')
            top = top if isinstance(top, int) and 0 <= top <= 127 else 127
            known = {_mac_int(route.get('mac'))} | {
                _mac_int(d.get('source_address')) for d in found
                if d.get('source_network') == net}
            macs = [m for m in range(top + 1) if m not in known]
            self._log(f"  Network {net} via {route['ip']}: asking MS/TP addresses "
                      f"0–{top} two at a time...")
            self._progress(f"MS/TP address probe (network {net})", 0, len(macs))
            devs = client.probe_mstp_macs(
                route['ip'], net, macs, stop_fn=self._stopped,
                timeout=3.0,
                progress=lambda done, total, net=net: self._progress(
                    f"MS/TP address probe (network {net})", done, total))
            if not devs:
                self._log(f"    No further devices on network {net}.")
            found.extend(devs)
        if not self.opts.mstp_mac_probe:
            how = (f"turn on the MS/TP address probe (--mstp-probe; a few minutes "
                   f"per network) or {via}")
            if silent:
                self._log(f"  Network(s) {', '.join(str(n) for n in silent)} did not "
                          f"answer a routed Who-Is: their devices broadcast I-Am on "
                          f"the router's subnet, which this scanner is not on. To "
                          f"list them, {how}.")
                self.result.remote_mstp = {
                    'bbmd': bbmd, 'networks': sorted(silent),
                    'subnets': sorted({_net24(todo[n]['ip']) for n in silent},
                                      key=lambda s: _ip_key(s.split('/')[0]))}
            if answered:
                self._log(f"  Devices on network(s) {', '.join(str(n) for n in sorted(answered))} "
                          f"that only broadcast their I-Am cannot answer from here; "
                          f"to be sure of finding every one, {how}.")

        existing = {(d['ip'], d.get('instance')) for d in self.result.devices}
        new_devs = []
        for dev in found:
            key = (dev['ip'], dev.get('instance'))
            if key in existing:
                continue
            existing.add(key)
            dev['protocol'] = 'BACnet/MSTP'
            self._log(f"    Device {dev.get('instance', '?')} on MSTP net "
                      f"{dev.get('source_network')} mac {dev.get('source_address')} "
                      f"via {dev['ip']} ({dev['discovered_via']})")
            new_devs.append(dev)
        self._deep_scan_devices(client, new_devs)

    def _stride_sample_indices(self, total_count: int, cap: int) -> list[int]:
        """Evenly spaced indices across the whole objectList, no reads needed.

        Object types occupy contiguous runs of the array on the controllers
        this matters for, so an even stride hits every run in proportion to
        its length — the same "representative mix" the full-map path buys,
        without paying `total_count` round trips to find out where the runs
        are. Used when the cap is small relative to the device, where that
        probe would dominate the scan.
        """
        if cap <= 0 or total_count <= 0:
            return []
        if cap >= total_count:
            return list(range(1, total_count + 1))
        step = total_count / cap
        chosen = sorted({min(total_count, int(i * step) + 1) for i in range(cap)})
        self._log(f"    Sampling {len(chosen)} of {total_count} objects by "
                  f"stride (every ~{step:.0f}th) — no full-layout probe needed.")
        return chosen

    def _object_list_with_retry(self, client, ip: str, instance: int, indices,
                                dnet=None, dadr=None, max_apdu=None,
                                stop_fn=None) -> list[tuple[int, tuple[str, int]]]:
        """objectList entries for `indices` as [(index, (type, instance))] in
        index order. Entries a lossy link lost are asked for once more at the
        end: a controller dropping half its requests lost a loop object its
        identical neighbours listed, and nothing but the scan log said so."""
        indices = list(indices)
        got = client.read_object_list_entries_indexed(
            ip, instance, indices, dnet=dnet, dadr=dadr, stop_fn=stop_fn,
            max_apdu=max_apdu, prefer_multiple=self.opts.use_rpm)
        have = {i for i, _ in got}
        missing = [i for i in indices if i not in have]
        if missing and got and not (stop_fn and stop_fn()):
            again = client.read_object_list_entries_indexed(
                ip, instance, missing, dnet=dnet, dadr=dadr, stop_fn=stop_fn,
                max_apdu=max_apdu, prefer_multiple=self.opts.use_rpm)
            self._log(f"    Asked again for {len(missing)} objectList "
                      f"entr{'y' if len(missing) == 1 else 'ies'} that did not "
                      f"read; {len(again)} came back.")
            got = sorted(got + again, key=lambda x: x[0])
        return got

    def _interleave_indices(self, client, ip: str, instance: int,
                            total_count: int, cap: int,
                            dnet=None, dadr=None,
                            max_apdu=None,
                            mapped: Optional[dict] = None) -> list[int]:
        """When a device has more objects than our cap, return a sample of
        array indices spread across object types rather than the first `cap`.

        This prevents the "all Analog Inputs, no Binaries" failure mode on
        Tracer SC+ and similar devices that enumerate by-type in array order.

        Two strategies, picked by how aggressive the sampling is:

        * Mild truncation (cap is at least half the object count) — read the
          full type layout and interleave precisely. The map costs at most
          2x what we were going to read anyway, and it guarantees minority
          types get sampled even if they hold only a handful of objects.

        * Deep sampling (`total_count` > 2x cap) — stride across the array
          instead. Devices lay object types out in contiguous blocks, so an
          even stride lands in every block in proportion to its size, and it
          costs `cap` reads instead of `total_count + cap`.

          The second path exists because "Quick" depth was not quick: it
          reduced the cap to 5% but still walked the entire objectList first,
          so a 5,476-object controller cost 5,476 enumeration round trips to
          sample 250 points. At a 50 ms rate limit that is four and a half
          minutes for what is advertised as a rapid site-recon mode.

        Returns the chosen indices (1-based). When the full layout was read,
        `mapped` (if given) receives it, {index: (type, instance)}, so the
        caller need not read the chosen entries a second time.
        """
        from collections import defaultdict

        if total_count > cap * 2:
            return self._stride_sample_indices(total_count, cap)

        # Fetch the full type/instance map. Each read is small; what's
        # expensive is the per-point property reads later.
        self._log(f"    Probing full object type layout "
                  f"({total_count} entries)...")
        all_indices = range(1, total_count + 1)
        full_map = self._object_list_with_retry(
            client, ip, instance, all_indices, dnet=dnet, dadr=dadr,
            max_apdu=max_apdu, stop_fn=self._stopped)
        if not full_map:
            return []
        if mapped is not None:
            mapped.update(full_map)

        # Bucket by type, preserving array-index order within each type.
        #
        # This used to zip(all_indices, entries) against the non-indexed reader,
        # which drops failed reads: one timeout mid-enumeration shifted every
        # later pairing by one, so indices were attributed to the wrong object
        # type for the rest of the device. Only the sampling distribution was
        # affected (the chosen indices are re-read afterwards, so object
        # identity was still correct), but on a flaky link the "representative
        # mix across types" guarantee quietly stopped holding.
        by_type: dict[str, list[int]] = defaultdict(list)
        for idx, (obj_type, _inst) in full_map:
            by_type[str(obj_type)].append(idx)

        if len(full_map) < total_count:
            self._log(f"    [!] {total_count - len(full_map)} objectList "
                      f"entr(ies) did not read back; sampling from the "
                      f"{len(full_map)} that did.")

        type_counts = {t: len(v) for t, v in by_type.items()}
        self._log("    Object types found: "
                  + ", ".join(f"{t}={n}" for t, n in sorted(type_counts.items())))

        # Interleave: round-robin through types. Take from each type in
        # proportion to its share of the total — so if 80% of objects are
        # AIs, 80% of our cap comes from AIs, but every other type still
        # gets at least a few samples.
        chosen: list[int] = []
        per_type_quota: dict[str, int] = {}
        # Shares are over what actually mapped, not the device's reported
        # count — otherwise dropped reads make every share undershoot and the
        # quotas silently allocate less than `cap`.
        mapped_total = sum(len(v) for v in by_type.values()) or 1
        for t, idxs in by_type.items():
            share = len(idxs) / mapped_total
            quota = max(5, int(cap * share))  # at least 5 per type if available
            per_type_quota[t] = min(quota, len(idxs))

        # Truncate to cap if needed
        total_alloc = sum(per_type_quota.values())
        if total_alloc > cap:
            # Scale down proportionally
            scale = cap / total_alloc
            for t in per_type_quota:
                per_type_quota[t] = max(
                    min(len(by_type[t]), 2),
                    int(per_type_quota[t] * scale),
                )

        # Emit indices by round-robin — takes first N from each type,
        # interleaved so types alternate in enumeration order.
        taken_counts = {t: 0 for t in by_type}
        while len(chosen) < cap:
            progress = False
            for t, idxs in sorted(by_type.items()):
                if taken_counts[t] < per_type_quota[t]:
                    chosen.append(idxs[taken_counts[t]])
                    taken_counts[t] += 1
                    progress = True
                    if len(chosen) >= cap:
                        break
            if not progress:
                break

        self._log(f"    Interleaved sample: {len(chosen)} indices across "
                  f"{len(by_type)} object type(s).")
        return chosen

    def _deep_read(self, client: BACnetClient, dev: dict[str, Any],
                   buffered: bool = False) -> None:
        """Read device-level properties + object list + per-point properties.

        For MSTP devices (those with a `source_network` from a routed I-Am),
        the ReadProperty packets include DNET/DADR routing info so the router
        forwards requests across the MSTP trunk. Without this, IP-to-IP works
        but every MSTP device returns 'Object not found' because the router
        tries to answer as itself. (Root cause: v2.0.2 `build_read_property`
        hardcoded an unrouted NPDU. Fix: v2.1.0, credit OldAutomator/Reddit.)

        With `buffered`, everything after the opening line is held back and
        written as one block when the device finishes, so devices scanned in
        parallel do not interleave their detail line by line.
        """
        ip = dev['ip']
        instance = dev.get('instance')
        if instance is None:
            return

        dnet = dev.get('source_network')
        dadr = dev.get('source_address')
        route_suffix = (f" (MSTP net={dnet} mac={dadr})"
                        if dnet is not None else "")
        self._log(f"  Deep scan device {instance} at {ip}{route_suffix}...")
        if buffered:
            self._tls.buffer = [f"  Device {instance} at {ip}{route_suffix}:"]
        limit = float(self.opts.device_time_limit or 0)
        self._tls.deadline = time.monotonic() + limit if limit > 0 else None
        self._tls.cut = False
        before = _request_counts(client, ip)
        began = time.monotonic()
        try:
            self._deep_read_device(client, dev)
            try:
                self._device_footer(dev, time.monotonic() - began,
                                    _request_counts(client, ip), before, limit)
            except Exception:                     # reporting must not end a scan
                log.exception("device footer for %s failed", ip)
        finally:
            self._tls.deadline = None
            if buffered:
                lines, self._tls.buffer = self._tls.buffer, None
                with self._log_lock:
                    for line in lines:
                        self._emit_log(line)

    def _device_stopped(self) -> bool:
        """Stop for this device: the scan was stopped, or the device has had
        its time (ScanOptions.device_time_limit)."""
        if self._stopped():
            return True
        deadline = getattr(self._tls, 'deadline', None)
        if deadline is not None and time.monotonic() > deadline:
            self._tls.cut = True
            return True
        return False

    def _device_footer(self, dev: dict[str, Any], took: float,
                       after: tuple[int, int, float], before: tuple[int, int, float],
                       limit: float) -> None:
        """How long a device took and how many requests it left unanswered:
        on one site four controllers took minutes each because they dropped
        about one request in ten, each a full timeout, and nothing said so."""
        sent, lost = after[0] - before[0], after[1] - before[1]
        waited = max(0.0, after[2] - before[2])
        dev['scan_seconds'] = round(took, 1)
        dev['requests'] = {'sent': sent, 'unanswered': lost}
        note = f"    Took {_duration(took)}"
        if lost:
            note += (f"; {lost} of {sent} requests went unanswered "
                     f"({round(100 * lost / max(sent, 1))}%), {_duration(waited)} "
                     f"spent waiting on them")
        missing = unread_summary(dev.get('unread'))
        if missing:
            note += f". [!] Not read even when asked again: {missing}"
        if getattr(self._tls, 'cut', False):
            dev['cut_short'] = f"stopped at the per-device time limit ({_duration(limit)})"
            note += (f". [!] Stopped at the per-device time limit ({_duration(limit)}); "
                     f"kept what was read")
        self._log(note)

    def _deep_read_device(self, client: BACnetClient, dev: dict[str, Any]) -> None:
        ip = dev['ip']
        instance = dev['instance']
        # If this device was discovered behind a router, the router's IP is
        # still where we send UDP — but the NPDU must carry the MSTP route.
        dnet = dev.get('source_network')
        dadr = dev.get('source_address')

        client.take_lost_reads()      # only this device's count below
        # Device-level properties (uses RPM if supported)
        try:
            props = client.read_device_info(ip, instance,
                                            prefer_multiple=self.opts.use_rpm,
                                            dnet=dnet, dadr=dadr)
        except Exception as e:
            log.debug("read_device_info %s failed: %s", ip, e)
            props = {}

        if props:
            preview = ', '.join(f"{k}={v[:30]}" for k, v in props.items())
            self._log(f"    Device props: {preview}")
        else:
            self._log("    No device properties returned (ReadProperty may be failing)")

        # How it is doing: status, database revision, serial number, clock,
        # last restart. Read at every depth; a device that answers none of it
        # loses nothing else.
        if props and not self._device_stopped():
            read_at = datetime.now()
            try:
                raw = client.read_device_status(ip, instance, prefer_multiple=self.opts.use_rpm,
                                                dnet=dnet, dadr=dadr)
            except Exception as e:
                log.debug("read_device_status %s failed: %s", ip, e)
                raw = {}
            status = device_status(raw, read_at)
            if status:
                props.update(status)
                self._log("    Status: " + status_summary(status))
        lost = _lost_property_words(n for t, n in client.take_lost_reads()
                                    if t in ('Device', '8'))
        if lost:
            dev['unread'] = {'properties': lost}

        if self.opts.scan_depth == "devices":
            # Identity only: no object list, points, trend logs or schedules.
            dev['properties'] = props
            dev['objects'] = []
            return

        # v2.1.2: Classify the device based on vendor/model and objectList
        # length, then apply the appropriate cap. Prevents silent truncation
        # on supervisory controllers (Trane SC+ has ~3000 objects, previously
        # capped at 500 and user only got Analog Inputs).
        try:
            total_count = client.read_object_list_count(
                ip, instance, dnet=dnet, dadr=dadr,
            )
        except Exception as e:
            log.debug("object list count %s failed: %s", ip, e)
            total_count = 0

        if total_count == 0:
            self._log("    Object list is empty or unreadable.")
            obj_list: list[tuple[str, int]] = []
        else:
            from .device_profiles import (
                classify_device, apply_scan_depth, apply_max_objects_override,
            )
            # v2.1.2: some devices return a short vendor_name via ReadProperty
            # that doesn't match the canonical ASHRAE registry string
            # (e.g. a Trane SC+ reports vendor_name="Trane" via Device object,
            # but the I-Am vendor_id=2 maps to "The Trane Company" in the
            # official registry). Prefer the registry lookup as the primary
            # classification key since that's what our DEVICE_PROFILES table
            # is built against; fall back to whatever the device reported.
            canonical_vendor = dev.get('vendor_name') or props.get('vendor_name')
            profile, explanation = classify_device(
                vendor_name=canonical_vendor,
                model_name=props.get('model_name'),
                object_list_count=total_count,
            )
            profile, depth_note = apply_scan_depth(profile, self.opts.scan_depth)
            profile, override_note = apply_max_objects_override(
                profile, self.opts.max_objects_per_device)
            # Whatever the profile says, no device is enumerated past the
            # ceiling unless the user raised it by setting max objects. The
            # count is the device's own claim: 4,294,967,295 from a broken or
            # hostile one used to mean a list that size, then days of reads.
            ceiling = max(OBJECT_CEILING, self.opts.max_objects_per_device or 0)
            if profile.object_cap > ceiling:
                profile = replace(profile, object_cap=ceiling)
                if total_count > ceiling:
                    override_note = " | ".join(n for n in (
                        override_note, f"capped at {ceiling:,} objects "
                        f"(raise with max objects per device)") if n)
            notes = " | ".join(n for n in (depth_note, override_note) if n)
            self._log(f"    Classified: {explanation}"
                      + (f" | {notes}" if notes else ""))

            # v2.2: stash classification info for --export-classification.
            # Lets users submit this verbatim when reporting unknown gear.
            dev['_classification'] = {
                'vendor_name': canonical_vendor,
                'model_name': props.get('model_name'),
                'object_count': total_count,
                'profile_class': profile.class_label,
                'profile_cap': profile.object_cap,
                'profile_verified_at': profile.verified_at,
                'explanation': explanation,
                'depth_note': depth_note,
            }

            mapped: dict[int, Any] = {}
            if total_count > profile.object_cap:
                self._log(
                    f"    [!] Device has {total_count} objects; "
                    f"scan cap is {profile.object_cap}. Enumerating a "
                    f"type-interleaved sample."
                )
                indices = self._interleave_indices(
                    client, ip, instance, total_count, profile.object_cap,
                    dnet=dnet, dadr=dadr, max_apdu=dev.get('max_apdu'),
                    mapped=mapped,
                )
            else:
                indices = range(1, total_count + 1)

            try:
                # The sample was chosen from the whole layout, already read:
                # its entries are known (until 2.17 they were read again).
                obj_list = ([mapped[i] for i in indices if i in mapped] if mapped else
                            [entry for _i, entry in self._object_list_with_retry(
                                client, ip, instance, indices, dnet=dnet, dadr=dadr,
                                max_apdu=dev.get('max_apdu'),
                                stop_fn=self._device_stopped)])
                self._log(f"    Object list has {total_count} entries; "
                          f"read {len(obj_list)}.")
                if (obj_list and len(obj_list) < len(indices)
                        and not self._device_stopped()):
                    dev.setdefault('unread', {})['objects'] = len(indices) - len(obj_list)
            except Exception as e:
                log.debug("object list entries %s failed: %s", ip, e)
                obj_list = []

        objects = []
        # Object types that aren't "points" in the data sense — they're
        # navigational groupings or metadata containers. Enumerating them
        # clutters the Points tab with junk (no presentValue, no units).
        # Per ASHRAE 135:
        #   8=Device, 10=File, 17=Schedule, 6=Calendar, 15=Notification Class,
        #   20=Trend Log, 27=Trend Log Multiple, 25=Event Log, 29=Structured View
        _NON_POINT_TYPES = {
            'Device', 'File', 'Schedule', 'Calendar',
            'Notification Class', 'Trend Log', 'Trend Log Multiple',
            'Event Log', 'Structured View', 'Program', 'Network Port',
        }

        # v2.1.1: choose properties that actually exist for this object type.
        # Previously asked units/presentValue on every object, flooding the log
        # with "unknown property" errors from binary/calendar/etc. and wasting
        # 2-3x the scan time.
        wanted = [
            (obj_type, obj_inst,
             POINT_PROPERTIES_BY_TYPE.get(str(obj_type), DEFAULT_POINT_PROPERTIES))
            for obj_type, obj_inst in obj_list
            if str(obj_type) not in _NON_POINT_TYPES
        ]

        # One RPM exchange covers several objects, so a 1000-point controller
        # costs tens of exchanges rather than a thousand. The client sizes the
        # batch adaptively and falls back per object where a device will not
        # answer the batched form.
        try:
            read_back = client.read_points_batched(
                ip, instance, wanted,
                prefer_multiple=self.opts.use_rpm,
                dnet=dnet, dadr=dadr,
                stop_fn=self._device_stopped,
                max_apdu=dev.get('max_apdu'),
            )
        except Exception as e:
            log.debug("batched point read %s failed: %s", ip, e)
            read_back = [(t, i, {}) for t, i, _ in wanted]

        # At the time limit or Stop, every point that was read is kept and
        # only what never came back is left out. Until 2.16 this loop ended at
        # its first item once the limit had passed, so a device that spent its
        # whole time reading points was filed with none (four controllers on
        # one site, three minutes each).
        cut = self._device_stopped()
        empty = 0
        for obj_type, obj_inst, raw in read_back:
            if cut and not raw:
                continue
            if not raw:
                empty += 1
            obj_type_str = str(obj_type)
            point = {'type': obj_type_str, 'instance': int(obj_inst),
                     'name': '', 'present_value': '', 'units': '', 'description': '',
                     'status': ''}
            for key, val in raw.items():
                if key == 'units':
                    # BACnet units enum → label. Anything weird gets stringified.
                    if isinstance(val, int):
                        point['units'] = BACNET_UNITS.get(val, f"unit-{val}")
                    else:
                        point['units'] = _safe_str(val)
                elif key == 'presentValue':
                    # BACnetBinaryPV is an enumeration: 0 inactive, 1 active.
                    # Shown as a bare 0/1 it reads like an analog value.
                    if (obj_type_str.startswith('Binary') and isinstance(val, int)
                            and not isinstance(val, bool) and val in (0, 1)):
                        point['present_value'] = ('inactive', 'active')[val]
                    else:
                        point['present_value'] = _format_present_value(val)
                elif key == 'objectName':
                    point['name'] = _safe_str(val)
                elif key == 'description':
                    point['description'] = _safe_str(val)
                elif key == 'statusFlags':
                    point['status'] = ", ".join(_status_flags(val))
                # Any other returned property is intentionally dropped from
                # the point row — we don't want it spilling into labeled slots.
            # Multi-state values are 1-based indexes into stateText.
            states = raw.get('stateText')
            pv = raw.get('presentValue')
            if (states and isinstance(pv, int) and not isinstance(pv, bool)
                    and 1 <= pv <= len(states)):
                point['present_value'] = _safe_str(states[pv - 1]) or str(pv)
                point['state_number'] = pv
            objects.append(point)
        if empty and empty < len(read_back):
            # Some answered and these did not: lost, not a silent device.
            dev.setdefault('unread', {})['points'] = empty
        self._explain_faults(client, dev, objects)
        self._add_points(len(objects))

        # The points are in dev['objects'] only. Until 2.16 they were also in
        # properties['object_list'], which nothing read: each point twice in
        # the JSON export (28 MB instead of 15 MB for one site's scan).
        dev['properties'] = props
        dev['objects'] = objects
        flagged = {f: sum(1 for o in objects if f in o.get('status', ''))
                   for f in STATUS_FLAG_NAMES}
        flagged = {f: n for f, n in flagged.items() if n}
        if flagged:
            dev['point_flags'] = flagged
        note = ("; " + ", ".join(f"{n} {f}" for f, n in flagged.items())) if flagged else ""
        self._log(f"    Read {len(objects)} points from device {instance}{note}")

        if self.opts.read_metadata and not self._device_stopped():
            meta_wanted = [(t, i, METADATA_PROPERTIES_BY_TYPE[str(t)])
                           for t, i in obj_list if str(t) in METADATA_PROPERTIES_BY_TYPE]
            if meta_wanted:
                try:
                    meta = client.read_points_batched(
                        ip, instance, meta_wanted,
                        prefer_multiple=self.opts.use_rpm,
                        dnet=dnet, dadr=dadr, stop_fn=self._device_stopped,
                        max_apdu=dev.get('max_apdu'))
                except Exception as e:
                    log.debug("metadata read %s failed: %s", ip, e)
                    meta = []
                self._apply_metadata(dev, meta)

    def _explain_faults(self, client: BACnetClient, dev: dict[str, Any],
                        objects: list[dict[str, Any]]) -> None:
        """Why each faulted point is in fault: its `reliability` (no sensor,
        open loop, over range...), read for those points only and added to
        their status: "fault (no sensor)". A fault flag alone said nothing
        about whether a point is broken or just unused."""
        faulted = [o for o in objects if 'fault' in o.get('status', '')]
        if not faulted or self._device_stopped():
            return
        try:
            got = client.read_points_batched(
                dev['ip'], dev['instance'],
                [(o['type'], o['instance'], ['reliability']) for o in faulted],
                prefer_multiple=self.opts.use_rpm,
                dnet=dev.get('source_network'), dadr=dev.get('source_address'),
                stop_fn=self._device_stopped, max_apdu=dev.get('max_apdu'))
        except Exception as e:
            log.debug("reliability read %s failed: %s", dev.get('ip'), e)
            return
        why = {(str(t), i): p.get('reliability') for t, i, p in got}
        for o in faulted:
            r = why.get((o['type'], o['instance']))
            if isinstance(r, int) and not isinstance(r, bool) and r:   # 0: no fault detected
                o['reliability'] = BACNET_RELIABILITY.get(r, f"reliability {r}")
                o['status'] = o['status'].replace(
                    'fault', f"fault ({o['reliability'].replace('-', ' ')})", 1)

    def _apply_metadata(self, dev: dict[str, Any],
                        meta: "list[tuple[str, int, dict[str, Any]]]") -> None:
        """File trend logs, schedules, calendars, notification classes and
        network ports on `dev`."""
        names = {(o['type'], o['instance']): o['name'] for o in dev.get('objects', [])}
        own = dev.get('instance')
        trends, schedules, ports, alarms = [], [], [], []
        skipped = 0
        for obj_type, inst, raw in meta:
            try:
                obj_type = str(obj_type)
                name = _safe_str(raw.get('objectName', ''))
                if obj_type == 'Network Port':
                    ntype = raw.get('networkType')
                    ports.append({
                        'instance': inst, 'name': name,
                        'type': (BACNET_NETWORK_TYPES.get(ntype, f"type {ntype}")
                                 if ntype is not None else ''),
                        'network': raw.get('networkNumber'),
                        'mac': _format_mac(raw.get('macAddress'), ntype),
                        'max_master': raw.get('maxMaster'),
                        'accepts_fd_registrations': raw.get('bbmdAcceptFDRegistrations'),
                        # BACnet/SC: where this device's hub is, and whether it
                        # is a hub itself (and on which URIs it accepts nodes).
                        'sc_primary_hub': raw.get('scPrimaryHubUri', ''),
                        'sc_failover_hub': raw.get('scFailoverHubUri', ''),
                        'sc_hub_function': raw.get('scHubFunctionEnable'),
                        'sc_accept_uris': raw.get('scHubFunctionAcceptUris') or [],
                        # Networks reachable through other routers on this port.
                        'routes': codec.decode_routing_table(raw.get('routingTable') or b''),
                    })
                elif obj_type == 'Notification Class':
                    priority = raw.get('priority')
                    alarms.append({
                        'instance': inst, 'name': name,
                        'description': _safe_str(raw.get('description', '')),
                        'number': raw.get('notificationClass', inst),
                        'priority': (dict(zip(('to-offnormal', 'to-fault', 'to-normal'), priority))
                                     if isinstance(priority, list) else {}),
                        'ack_required': codec.decode_ack_required(raw.get('ackRequired')),
                        # None when the list could not be read; [] is a class
                        # that sends its alarms to no one.
                        'recipients': (codec.decode_recipient_list(raw['recipientList'])
                                       if isinstance(raw.get('recipientList'), bytes) else None),
                    })
                elif obj_type.startswith('Trend Log'):
                    refs = codec.decode_property_references(
                        raw.get('logDeviceObjectProperty') or b'')
                    interval = raw.get('logInterval')
                    ltype = raw.get('loggingType')
                    trends.append({
                        'type': obj_type, 'instance': inst, 'name': name,
                        'description': _safe_str(raw.get('description', '')),
                        'logs': [_describe_reference(r, names, own) for r in refs],
                        'interval_s': interval / 100 if interval else None,
                        'logging_type': (BACNET_LOGGING_TYPES.get(ltype, str(ltype))
                                         if ltype is not None else ''),
                        'enabled': raw.get('enable'),
                        'records': raw.get('recordCount'),
                        'buffer_size': raw.get('bufferSize'),
                        'stop_when_full': raw.get('stopWhenFull'),
                        'status': ", ".join(_status_flags(raw.get('statusFlags'))),
                    })
                elif obj_type in ('Schedule', 'Calendar'):
                    refs = codec.decode_property_references(
                        raw.get('listOfObjectPropertyReferences') or b'')
                    binary = bool(refs) and all(
                        r['object'][0].startswith('Binary') for r in refs)
                    entry = {
                        'type': obj_type, 'instance': inst, 'name': name,
                        'description': _safe_str(raw.get('description', '')),
                        'present_value': _schedule_value(raw.get('presentValue'), binary),
                        'status': ", ".join(_status_flags(raw.get('statusFlags'))),
                    }
                    if obj_type == 'Schedule':
                        period = raw.get('effectivePeriod')
                        weekly = codec.decode_weekly_schedule(raw.get('weeklySchedule') or b'')
                        entry.update({
                            'default': (_schedule_value(raw['scheduleDefault'], binary)
                                        if 'scheduleDefault' in raw else ''),
                            'effective': _date_range(period),
                            'controls': [_describe_reference(r, names, own) for r in refs],
                            'weekly': {day: ", ".join(f"{str(t)[:5]} {_schedule_value(v, binary)}"
                                                      for t, v in changes)
                                       for day, changes in zip(_WEEKDAYS, weekly) if changes},
                        })
                    schedules.append(entry)
            except Exception as e:             # one bad value costs only its object
                skipped += 1
                log.debug("metadata %s %s on %s: %s", obj_type, inst, dev.get('ip'), e)
        if ports:
            dev['network_ports'] = ports
        if trends:
            dev['trend_logs'] = trends
        if schedules:
            dev['schedules'] = schedules
        if alarms:
            dev['notification_classes'] = alarms
        parts = []
        if trends:
            off = sum(1 for t in trends if t['enabled'] is False)
            # Imported here: the package importing report.py made
            # `python -m hvac_scanner.report` warn on every run.
            from .report import trend_stopped_full
            full = sum(1 for t in trends if trend_stopped_full(t))
            extra = ", ".join(x for x in (f"{off} disabled" if off else "",
                                          f"{full} full and stopped" if full else "") if x)
            parts.append(f"{len(trends)} trend log(s)" + (f" ({extra})" if extra else ""))
        if schedules:
            parts.append(f"{len(schedules)} schedule(s)/calendar(s)")
        if alarms:
            nobody = sum(1 for a in alarms if a['recipients'] == [])
            parts.append(f"{len(alarms)} notification class(es)"
                         + (f" ({nobody} with no recipients)" if nobody else ""))
        if ports:
            parts.append("network ports: " + ", ".join(
                f"{p['type'] or '?'}" + (f" net {p['network']}" if p['network'] else "")
                for p in ports))
        if parts:
            self._log("    " + "; ".join(parts))
        if skipped:
            self._log(f"    Could not decode {skipped} trend log, schedule, alarm or port "
                      f"object(s) of device {own}: left out, the rest are listed")

    # -- Modbus ---------------------------------------------------------

    def _all_targets(self) -> str:
        """Every target as one spec. The sweeps used to run once per target
        token, so twenty single hosts typed into the target box meant twenty
        separate sweeps, each with its own thread pool and its own wait."""
        return ", ".join(self.opts.networks)

    def _scan_modbus(self) -> None:
        self._log("\n" + "=" * 65)
        self._log(self._title("MODBUS TCP DISCOVERY"))
        self._log("=" * 65)

        scanner = ModbusScanner(callback=self.callback,
                                timeout=min(self.opts.timeout, 2.0))
        targets = self._all_targets()
        self._log(f"\nModbus scan: {targets}")
        devices = scanner.scan_network(
            targets,
            max_workers=self.opts.modbus_workers,
            stop_event=self.stop_event,
            progress=lambda done, total: self._progress("Modbus TCP", done, total),
        )

        for n, dev in enumerate(devices, 1):
            if self._stopped():
                break
            dev['protocol'] = 'Modbus TCP'
            dev['instance'] = dev.get('unit_id')

            if self.opts.deep_scan and self.opts.scan_depth != "devices":
                self._log(f"  Reading registers from {dev['ip']} unit={dev['unit_id']}...")
                try:
                    dev.update(scanner.read_points(dev['ip'], dev['port'], dev['unit_id']))
                    self._add_points(len(dev.get('holding_registers', []))
                                     + len(dev.get('input_registers', []))
                                     + len(dev.get('coils', [])))
                except Exception as e:
                    log.debug("modbus deep read failed: %s", e)

            self.result.devices.append(dev)
            self.result.counts['modbus'] += 1
            self._emit_device(dev)

    # -- KNXnet/IP -------------------------------------------------------

    def _scan_knx(self) -> None:
        self._log("\n" + "=" * 65)
        self._log(self._title("KNXNET/IP DISCOVERY"))
        self._log("=" * 65)
        # self._log: held back with the rest of this pass's lines (see
        # _run_side_by_side).
        scanner = KNXScanner(callback=self._log, timeout=min(self.opts.timeout, 2.0))
        for dev in scanner.scan_network(
                self._all_targets(), stop_event=self.stop_event,
                progress=lambda done, total: self._progress("KNXnet/IP", done, total)):
            if self._stopped():
                break
            self._add_found(dev, 'knx')

    # -- LonWorks/IP -----------------------------------------------------

    def _scan_lon(self) -> None:
        self._log("\n" + "=" * 65)
        self._log(self._title("LONWORKS/IP (IP-852) DISCOVERY"))
        self._log("=" * 65)
        # self._log: held back with the rest of this pass's lines (see
        # _run_side_by_side).
        scanner = LonWorksScanner(callback=self._log, timeout=min(self.opts.timeout, 2.0))
        for dev in scanner.scan_network(
                self._all_targets(), stop_event=self.stop_event,
                progress=lambda done, total: self._progress("LonWorks/IP", done, total)):
            if self._stopped():
                break
            self._add_found(dev, 'lon')

    # -- Serial gateways -------------------------------------------------

    def _scan_gateways(self) -> None:
        self._log("\n" + "=" * 65)
        self._log(self._title("SERIAL GATEWAY DISCOVERY"))
        self._log("=" * 65)
        # self._log: held back with the rest of this pass's lines (see
        # _run_side_by_side).
        scanner = MoxaScanner(callback=self._log, timeout=min(self.opts.timeout, 2.0))
        for dev in scanner.scan_network(
                self._all_targets(), stop_event=self.stop_event,
                progress=lambda done, total: self._progress("Serial gateways", done, total)):
            if self._stopped():
                break
            self._add_found(dev, 'gateways')

    # -- APOGEE P2 ------------------------------------------------------

    def _scan_p2(self) -> None:
        self._log("\n" + "=" * 65)
        self._log(self._title("SIEMENS APOGEE P2 DISCOVERY"))
        self._log("=" * 65)
        scanner = P2Scanner(callback=self.callback, timeout=min(self.opts.timeout, 2.0))
        bacnet_ips = {d.get('ip') for d in self.result.devices
                      if str(d.get('protocol', '')).startswith('BACnet')}
        for dev in scanner.scan_network(
                self._all_targets(), max_workers=self.opts.modbus_workers,
                stop_event=self.stop_event,
                progress=lambda done, total: self._progress("APOGEE P2", done, total)):
            if self._stopped():
                break
            if dev['p2_role'] == 'field panel' and dev['ip'] not in bacnet_ips:
                self._log(f"    {dev['ip']} answers like P2 and not BACnet/IP: likely an "
                          f"APOGEE panel on firmware 2.x (3.x adds BACnet/IP).")
            self.result.devices.append(dev)
            self.result.counts['p2'] += 1
            self._emit_device(dev)

    # -- Services -------------------------------------------------------

    def _scan_services(self) -> None:
        self._log("\n" + "=" * 65)
        self._log(self._title("HVAC SERVICE DISCOVERY"))
        self._log("=" * 65)

        scanner = HVACServiceScanner(callback=self.callback,
                                     timeout=min(self.opts.timeout, 2.0))
        targets = self._all_targets()
        self._log(f"\nService scan: {targets}")
        services = scanner.scan_network(
            targets,
            max_workers=self.opts.service_workers,
            stop_event=self.stop_event,
            progress=lambda done, total: self._progress("Services", done, total),
        )
        services.extend(self._probe_named_sc_hubs(scanner, services))
        for svc in services:
            if self._stopped():
                break
            self.result.devices.append(svc)
            self.result.counts['services'] += 1
            self._emit_device(svc)

    def _probe_named_sc_hubs(self, scanner: HVACServiceScanner,
                             services: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """BACnet/SC hubs that devices name in their Network Ports.

        A BACnet/SC hub can listen on any port. A device that also has a
        BACnet/IP port says where its hub is (and a hub says where it accepts
        nodes), so those addresses are probed even when the port is not one
        the sweep covers. Only hosts among the targets are probed.
        """
        from urllib.parse import urlsplit
        targets = set(self._target_ips_in_order())
        seen = {(s.get('ip'), s.get('port')) for s in services}
        named: dict[tuple[str, int], str] = {}
        for dev in self.result.devices:
            for port in dev.get('network_ports') or []:
                for uri in ([port.get('sc_primary_hub'), port.get('sc_failover_hub')]
                            + list(port.get('sc_accept_uris') or [])):
                    try:
                        parts = urlsplit(str(uri or ''))
                        host, num = parts.hostname, parts.port or 443
                    except ValueError:
                        continue
                    if host in targets and (host, num) not in seen:
                        named.setdefault((host, num), str(uri))
        out = []
        for (host, num), uri in named.items():
            if self._stopped():
                break
            info = scanner.probe_bacnet_sc(host, num)
            if info:
                info['sc_named_by'] = uri
                self._log(f"  {host}:{num} - {info.get('product')} (named by a "
                          f"device as {uri})")
                out.append(info)
        return out

    # -- SNMP -----------------------------------------------------------

    def _scan_snmp(self) -> None:
        self._log("\n" + "=" * 65)
        self._log(self._title("SNMP DISCOVERY"))
        self._log("=" * 65)

        scanner = SNMPScanner(callback=self._log, timeout=min(self.opts.timeout, 2.0))
        targets = self._all_targets()
        self._log(f"\nSNMP scan: {targets}")
        snmp_devs = scanner.scan_network(
            targets,
            stop_event=self.stop_event,
            communities=self.opts.snmp_communities or ["public"],
            progress=lambda done, total: self._progress("SNMP", done, total),
        )

        for dev in snmp_devs:
            if self._stopped():
                break
            dev['protocol'] = 'SNMP'
            dev['vendor'] = ''
            dev['product'] = dev.get('sys_descr', '')[:80]
            descr = (dev.get('sys_descr') or '').lower()
            for pattern, vendor in HTTP_FINGERPRINTS:
                if re.search(pattern, descr):
                    dev['vendor'] = vendor
                    break
            self._add_found(dev, 'snmp')

    # -- final pass -----------------------------------------------------

    def _refingerprint(self) -> None:
        self._log("\nRe-fingerprinting devices with full service data...")
        self._progress("Fingerprinting", 0, len(self.result.devices))
        # Index services by IP once. Passing the whole device list made each
        # device scan every other device: quadratic, and noticeable on a
        # campus-sized result.
        services_by_ip: dict[str, list[dict[str, Any]]] = {}
        for d in self.result.devices:
            if d.get('protocol') == 'Service':
                services_by_ip.setdefault(d.get('ip'), []).append(d)
        for dev in self.result.devices:
            dev['_fingerprint'] = fingerprint_device(
                dev, services_by_ip.get(dev.get('ip'), []))
        self._progress("Fingerprinting", len(self.result.devices),
                       len(self.result.devices))
        self._log("  Fingerprinting complete")


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

_MAX_CELL_LEN = 200  # cap any single cell so one rogue value can't eat the UI

# BACnetStatusFlags, in bit order (ASHRAE 135 clause 21).
STATUS_FLAG_NAMES = ('in-alarm', 'fault', 'overridden', 'out-of-service')


def _status_flags(val: Any) -> list[str]:
    """Names of the set flags in a statusFlags BIT STRING.

    The codec hands bit strings over as hex of their contents: one octet
    giving the number of unused trailing bits, then the bits, most
    significant first. Anything unexpected yields no flags rather than a
    guess.
    """
    if not isinstance(val, str):
        return []
    try:
        data = bytes.fromhex(val)
    except ValueError:
        return []
    if len(data) < 2:
        return []
    bits = data[1]
    return [name for i, name in enumerate(STATUS_FLAG_NAMES) if bits & (0x80 >> i)]


_WEEKDAYS = ('Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun')
_PROP_NAMES = {num: name for name, num in PROP_IDS.items() if '-' not in name}


def _describe_reference(ref: dict[str, Any], names: dict, own_instance: Any) -> str:
    """'AHU-1:SA-T (Analog Input 3) presentValue' for a decoded
    BACnetDeviceObjectPropertyReference. `names` maps this device's
    (type, instance) to object names; a reference into another device is
    shown by number, since its names are not known here."""
    obj = ref.get('object')
    if not obj:
        return ''
    obj_type, inst = obj
    dev = ref.get('device')
    elsewhere = dev is not None and dev != own_instance
    label = None if elsewhere else names.get((obj_type, inst))
    text = f"{label} ({obj_type} {inst})" if label else f"{obj_type} {inst}"
    if elsewhere:
        text = f"device {dev} {text}"
    if 'property' in ref:
        text += " " + _PROP_NAMES.get(ref['property'], f"property {ref['property']}")
    if 'index' in ref:
        text += f"[{ref['index']}]"
    return text


def _schedule_value(val: Any, binary: bool) -> str:
    """A scheduled value as the controlled object would show it."""
    if val is None:
        return 'relinquish'
    if (binary and isinstance(val, int) and not isinstance(val, bool)
            and val in (0, 1)):
        return ('inactive', 'active')[val]
    return _format_present_value(val)


def _date_range(period: Any) -> str:
    """A BACnetDateRange as words; an all-wildcard date is an open end."""
    if not (isinstance(period, list) and len(period) == 2):
        return ''
    start, end = (None if str(d) == '*-*-*' else str(d) for d in period)
    if start and end:
        return f"{start} to {end}"
    if start:
        return f"from {start}"
    if end:
        return f"until {end}"
    return 'always'


def _bacnet_datetime(date: Any, tod: Any) -> Optional[datetime]:
    """A BACnet Date and Time, as the codec gives them ("2026-12-16",
    "13:24:20.15"), as a datetime; None with any field unspecified."""
    try:
        y, m, d = (int(x) for x in str(date).split('-'))
        parts = str(tod).split(':')
        h, mi = int(parts[0]), int(parts[1])
        s = float(parts[2]) if len(parts) > 2 else 0.0
        return datetime(y, m, d, h, mi, int(s))
    except (ValueError, IndexError, TypeError):
        return None


def device_status(raw: dict[str, Any], read_at: datetime) -> dict[str, Any]:
    """The answers of BACnetClient.read_device_status as device properties:
    system_status, database_revision, serial_number, last_restart_reason,
    and the device clock (local_time, clock_offset_s: how far it is from
    this PC's clock, positive when fast; utc_offset_min; dst)."""
    out: dict[str, Any] = {}

    def uint(v: Any) -> bool:
        return isinstance(v, int) and not isinstance(v, bool) and v >= 0

    if uint(raw.get('systemStatus')):
        out['system_status'] = BACNET_DEVICE_STATUS.get(raw['systemStatus'],
                                                        f"status {raw['systemStatus']}")
    if uint(raw.get('databaseRevision')) and raw['databaseRevision'] < 1 << 32:
        out['database_revision'] = raw['databaseRevision']
    serial = raw.get('serialNumber')
    if isinstance(serial, str) and serial.strip():
        out['serial_number'] = clean_text(serial).strip()[:64]
    if uint(raw.get('lastRestartReason')):
        out['last_restart_reason'] = BACNET_RESTART_REASONS.get(
            raw['lastRestartReason'], f"reason {raw['lastRestartReason']}")
    clock = _bacnet_datetime(raw.get('localDate'), raw.get('localTime'))
    if clock is not None:
        out['local_time'] = clock.isoformat(sep=' ', timespec='seconds')
        out['clock_offset_s'] = round((clock - read_at).total_seconds())
    utc = raw.get('utcOffset')
    if isinstance(utc, int) and not isinstance(utc, bool) and -1440 <= utc <= 1440:
        out['utc_offset_min'] = utc
    if isinstance(raw.get('daylightSavingsStatus'), bool):
        out['dst'] = raw['daylightSavingsStatus']
    return out


def status_summary(status: dict[str, Any]) -> str:
    """One line for the scan log and the window."""
    from .report import clock_difference
    bits = [status.get('system_status', '')]
    if 'database_revision' in status:
        bits.append(f"database revision {status['database_revision']}")
    if 'clock_offset_s' in status:
        bits.append(f"clock {status['local_time']} ({clock_difference(status['clock_offset_s'])})")
    if status.get('last_restart_reason'):
        bits.append(f"last restart: {status['last_restart_reason']}")
    return ", ".join(b for b in bits if b)


def _format_mac(mac: Any, network_type: Any) -> str:
    """A Network Port macAddress (hex from the codec) in its network's own
    notation: an MS/TP station number, an IPv4 address:port, else hex."""
    if not isinstance(mac, str) or not mac:
        return ''
    try:
        data = bytes.fromhex(mac)
    except ValueError:
        return mac
    if network_type == 2 and len(data) == 1:
        return str(data[0])
    if network_type == 5 and len(data) == 6:
        return f"{'.'.join(str(b) for b in data[:4])}:{int.from_bytes(data[4:], 'big')}"
    return ':'.join(f"{b:02X}" for b in data)


def _mac_int(mac: Any) -> Optional[int]:
    try:
        return int(mac)
    except (TypeError, ValueError):
        return None


def parse_first_host(networks: list[str]) -> Optional[str]:
    """The first address any of `networks` covers, without expanding them."""
    from .netrange import parse_targets, InvalidTargetSyntaxError
    for n in networks:
        try:
            net = ipaddress.ip_network(n, strict=False)
            return str(net.network_address + (1 if net.num_addresses > 2 else 0))
        except ValueError:
            pass
        try:
            hosts = parse_targets(n)
        except InvalidTargetSyntaxError:
            continue
        if hosts:
            return hosts[0]
    return None


def _contains(network: str, ip: str) -> bool:
    """Whether target spec `network` covers `ip`."""
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(network, strict=False)
    except ValueError:
        pass
    from .netrange import parse_targets, InvalidTargetSyntaxError
    try:
        return ip in parse_targets(network)
    except InvalidTargetSyntaxError:
        return False


def _now_iso() -> str:
    """Local time to the second, with its UTC offset: 2026-11-21T14:05:49-05:00."""
    return datetime.now().astimezone().isoformat(timespec='seconds')


def _in_address_order(devices: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Devices by address, then protocol, port and instance or unit ID.

    Exports followed the order devices answered, so two scans of one site
    gave files that differed line by line (audit 2026-11-21). A router comes
    before the MS/TP devices behind it, as in the window.
    """
    def key(d: dict[str, Any]) -> tuple:
        inst = d.get('instance', d.get('unit_id'))
        port = d.get('port')
        return (_ip_key(str(d.get('ip', ''))), str(d.get('protocol', '')),
                port if isinstance(port, int) else 0, inst if isinstance(inst, int) else -1)
    return sorted(devices, key=key)


def _ip_key(ip: str) -> tuple:
    try:
        return tuple(int(p) for p in ip.split('.'))
    except ValueError:
        return (999, ip)


def _net24(ip: str) -> str:
    try:
        return str(ipaddress.ip_network(f"{ip}/24", strict=False))
    except ValueError:
        return str(ip)


def _foreign_device_bbmd(devices: list[dict[str, Any]]) -> Optional[str]:
    """The BBMD to suggest registering with as a foreign device, or None.

    One that answered Read-Foreign-Device-Table (it keeps a table, so it takes
    foreign devices) beats one that did not; then the one whose broadcast
    table names the most other BBMDs found in this scan, since a registration
    there reaches their subnets too; then the lowest address. Until 2.14.1
    the hint named the first BBMD by address, which on one site had answered
    no FDT read, while a BBMD on the other subnet took foreign devices and
    reached both.
    """
    tables = {d['ip']: d['bbmd'] for d in devices
              if isinstance(d.get('bbmd'), dict) and d.get('ip')}
    if not tables:
        return None

    def rank(ip: str) -> tuple:
        table = tables[ip]
        peers = {str(e.get('address', '')).rsplit(':', 1)[0]
                 for e in table.get('bdt') or [] if isinstance(e, dict)}
        peers.discard(ip)
        return (not isinstance(table.get('fdt'), list), -len(peers & set(tables)), _ip_key(ip))
    return min(tables, key=rank)


def _safe_str(val: Any) -> str:
    """Stringify a single cell value with a hard length cap.

    Lists/tuples get collapsed so they don't bleed into neighboring columns.
    """
    if val is None:
        return ""
    if isinstance(val, str):
        s = val
    elif isinstance(val, (list, tuple)):
        # Collapse multi-value responses onto one line
        s = " | ".join(_safe_str(v) for v in val)
    elif isinstance(val, bytes):
        s = val.hex()
    else:
        s = _str(val)
    # Strip control chars that break TreeView rendering
    s = ''.join(c for c in s if c.isprintable() or c in ' \t')
    if len(s) > _MAX_CELL_LEN:
        s = s[:_MAX_CELL_LEN - 1] + '\u2026'
    return s.strip()


def _format_present_value(val: Any) -> str:
    """Format a presentValue for display. Handles Trane IEEE 754 sentinels."""
    if val is None:
        return ""
    if isinstance(val, float):
        if abs(val) > 1e30:
            return f"{val:.3e} (unconfigured)"
        return f"{val:.3f}".rstrip('0').rstrip('.')
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (list, tuple)):
        # Some devices return an array — show count, not contents
        return f"[{len(val)} values]"
    return _safe_str(val)


_COMMON_COMMUNITIES = ('public', 'private')


def coverage_options(opts: "ScanOptions") -> dict[str, Any]:
    """The options a scan ran with, as an export records them.

    SNMP community strings other than the well-known defaults are a site's
    credential, so an export keeps only that one was set, not what it was.
    """
    from dataclasses import asdict
    out = asdict(opts)
    out.pop('networks', None)
    out['snmp_communities'] = [c if c in _COMMON_COMMUNITIES else '(custom)'
                               for c in (opts.snmp_communities or [])]
    return out


def write_json_atomic(path: str, data: Any) -> None:
    """json.dump to a temporary file beside `path`, then move it into place."""
    import os
    tmp = f"{path}.tmp-{os.getpid()}"
    try:
        # One json.dumps then one write: json.dump streams through the
        # pure-Python encoder piece by piece, and took eight times as long.
        text = json.dumps(data, indent=2, default=_str)
        with open(tmp, 'w', encoding='utf-8') as f:
            f.write(text)
        os.replace(tmp, path)
    except OSError as e:
        # Name the file that was asked for, not the temporary one beside it
        # ("No such file or directory: '...x.json.tmp-28604'").
        raise type(e)(e.errno, e.strerror, path) from None
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass


class _SafeCsvWriter:
    """csv.writer whose cells cannot start a spreadsheet formula.

    Device names, descriptions, banners and page titles are chosen by
    whoever controls the device (BACnet names are writable by anyone on the
    network). A point renamed to ``=HYPERLINK(...)`` would otherwise run as a
    formula when the integrator opens the point list. See
    text.spreadsheet_cell.
    """

    def __init__(self, f):
        self._w = csv.writer(f)

    def writerow(self, row: list[Any]) -> None:
        self._w.writerow([spreadsheet_cell(_str(v) if isinstance(v, int)
                                           and not isinstance(v, bool) else v)
                          for v in row])


def _str(val: Any) -> str:
    """str() that cannot raise: Python refuses to print an integer of more
    than 4,300 digits, and one from a device used to end every export."""
    try:
        return str(val)
    except ValueError:
        return f"<{type(val).__name__} too large to show>"


def _json_safe(v: Any, depth: int = 0) -> Any:
    """`v` with whatever JSON can't hold turned into text, leaf by leaf, so
    one odd value costs one field. The whole key used to become one string:
    a device's notification classes as text, which the HTML report then
    read character by character and failed on."""
    if isinstance(v, int) and not isinstance(v, bool):
        try:
            str(v)                                   # over 4,300 digits can't be written
            return v
        except ValueError:
            return _str(v)
    if v is None or isinstance(v, (str, float, bool)):
        return v
    if depth > 40:                                   # a cycle, or absurd nesting
        return _str(v)
    if isinstance(v, dict):
        return {(k if k is None or isinstance(k, (str, int, float, bool)) else _str(k)):
                _json_safe(x, depth + 1) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_json_safe(x, depth + 1) for x in v]
    return _str(v)


def _sanitize_for_json(dev: dict[str, Any]) -> dict[str, Any]:
    """Strip un-serializable private fields and stringify anything weird."""
    out: dict[str, Any] = {}
    for k, v in dev.items():
        if k.startswith('_'):
            continue
        if k == 'community' and v not in _COMMON_COMMUNITIES:
            # The SNMP community that worked. A site's own one is a
            # credential; say only that it was not a default.
            out[k] = '(custom)'
            continue
        try:
            json.dumps(v)
            out[k] = v
        except (TypeError, ValueError):
            out[k] = _json_safe(v)

    fp = dev.get('_fingerprint', {})
    if fp:
        out['identified_model'] = fp.get('model', '')
        out['device_type'] = fp.get('device_type', '')
        out['web_url'] = fp.get('web_url', '')
        out['default_creds'] = fp.get('default_creds', '')
        out['description'] = fp.get('description', '')
    return out
