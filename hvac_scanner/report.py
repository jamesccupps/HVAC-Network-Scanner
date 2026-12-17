"""HTML survey report.

One self-contained HTML file — no scripts, no external files — that can be
emailed to a building owner or printed: what was scanned, what was found,
and the things worth acting on first.

Built from the scan's JSON form (`ScanResult.to_dict()`), so it can be
produced straight after a scan or later from a saved export:

    hvac-scanner 10.0.0.0/24 --html survey.html
    python -m hvac_scanner.report scan.json -o survey.html

The findings are prompts for a person who knows the site, not verdicts. A
listed default credential means the product ships with one, not that it is
still set; an override may be deliberate. Each finding says which.
"""

from __future__ import annotations

import argparse
import html
import ipaddress
import json
import logging
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from . import __version__
from .fingerprint import shown_model

log = logging.getLogger(__name__)

SEVERITIES = ("high", "medium", "low", "info")
_PRIMARY = ('BACnet/IP', 'BACnet/MSTP', 'Modbus TCP', 'SNMP', 'APOGEE P2', 'KNXnet/IP',
            'LonWorks/IP', 'Moxa')
_CLEARTEXT = {21: "FTP", 23: "Telnet"}
_HTTPS_PORTS = {443, 8443}
_HTTP_PORTS = {80, 8080, 8000, 8888, 9090}


@dataclass
class Finding:
    severity: str
    title: str
    why: str
    columns: list[str] = field(default_factory=list)
    rows: list[list[str]] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------

def _took(seconds: Any) -> str:
    if not isinstance(seconds, (int, float)):
        return ""
    s = int(seconds)
    return f"{s // 60} min {s % 60:02d} s" if s >= 60 else f"{s} s"


def _label(dev: dict[str, Any]) -> str:
    props = dev.get('properties') or {}
    name = props.get('object_name') or ''
    model = shown_model(dev) or dev.get('identified_model') or ''
    return " · ".join(x for x in (name, model) if x) or dev.get('protocol', '')


def _concrete_default(creds: str) -> bool:
    """Whether a credentials entry names an actual factory password.

    Entries like "admin / (set at install)" or "Application login
    (site-configured)" describe where the password comes from; there is
    nothing to check them against.
    """
    for alt in creds.split('|'):
        user, sep, password = alt.partition('/')
        if sep and user.strip() and password.strip() and not password.strip().startswith('('):
            return True
    return False


# ---------------------------------------------------------------------------
# Trend logs and schedules, as words (shared with the GUI)
# ---------------------------------------------------------------------------

_DAYS = ('Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun')


def week_summary(weekly: Optional[dict[str, str]]) -> str:
    """'Mon–Fri 06:00 active, 18:00 inactive; Sat 08:00 active' from a
    schedule's per-day programme, running identical consecutive days together."""
    runs: list[list[str]] = []
    for i, day in enumerate(_DAYS):
        text = (weekly or {}).get(day)
        if not text:
            continue
        if runs and runs[-1][2] == text and _DAYS.index(runs[-1][1]) == i - 1:
            runs[-1][1] = day
        else:
            runs.append([day, day, text])
    return "; ".join(f"{a if a == b else f'{a}–{b}'} {t}" for a, b, t in runs)


# A controller clock further than this from the scanning PC's is reported.
CLOCK_TOLERANCE_S = 300


def clock_difference(seconds: Any) -> str:
    """'4 min fast', '1 h 2 min slow', '12 days fast', 'about 12 years slow',
    'matches this PC' (within a minute). A drive whose clock was never set
    read '104844 h 43 min slow'."""
    if not isinstance(seconds, (int, float)) or isinstance(seconds, bool):
        return ''
    s = abs(int(seconds))
    if s < 60:
        return "matches this PC"
    days = s / 86400
    if days >= 365:
        years = max(1, round(days / 365.25))
        amount = f"about {years} year{'s' if years != 1 else ''}"
    elif days >= 2:
        amount = f"{int(days)} days"
    else:
        h, m = divmod(s // 60, 60)
        amount = f"{h} h {m} min" if h and m else f"{h} h" if h else f"{m} min"
    return f"{amount} {'fast' if seconds > 0 else 'slow'}"


# A clock this far off was never set, or the device does not keep time.
CLOCK_NOT_SET_S = 365 * 86400


def trend_stopped_full(trend: dict[str, Any]) -> bool:
    """A trend log that has filled its buffer and is set to stop when full:
    it is recording nothing, whatever its enable says."""
    records, size = trend.get('records'), trend.get('buffer_size')
    return bool(trend.get('stop_when_full') and isinstance(records, int)
                and isinstance(size, int) and size > 0 and records >= size)


def trend_interval(trend: dict[str, Any]) -> str:
    kind = trend.get('logging_type') or ''
    if kind == 'COV':
        return 'on change (COV)'
    if kind == 'triggered':
        return 'when triggered'
    seconds = trend.get('interval_s')
    if not seconds:
        return kind
    for unit, size in (('h', 3600), ('min', 60)):
        if seconds >= size and seconds % size == 0:
            return f"every {int(seconds // size)} {unit}"
    return f"every {seconds:g} s"


def trend_state(trend: dict[str, Any]) -> str:
    if trend.get('enabled') is False:
        return 'disabled'
    if trend_stopped_full(trend):
        return 'full, stopped'
    return 'logging' if trend.get('enabled') else ''


def trend_records(trend: dict[str, Any]) -> str:
    records, size = trend.get('records'), trend.get('buffer_size')
    if records is None:
        return ''
    return f"{records:,} / {size:,}" if isinstance(size, int) else f"{records:,}"


def recipient_summary(r: dict[str, Any]) -> str:
    """'device 1100, Mon–Fri 07:00–18:00, to-offnormal + to-fault' for one
    alarm recipient; the parts that are 'always' are left out."""
    who = (f"device {r['device']}" if 'device' in r
           else (f"{r.get('address') or '?'}" + (f" (network {r['network']})" if r.get('network')
                                                 else "")))
    parts = [who]
    days = r.get('days') or []
    if days and len(days) < 7:
        parts.append(week_summary({d: '·' for d in days}).replace(' ·', ''))
    if (r.get('from'), r.get('to')) not in (('00:00', '23:59'), ('00:00', '00:00'),
                                            (None, None), ('', '')):
        parts.append(f"{r.get('from')}–{r.get('to')}")
    transitions = r.get('transitions') or []
    if transitions and len(transitions) < 3:
        parts.append(" + ".join(transitions))
    return ", ".join(parts)


def _days_left(tls: dict[str, Any], now: datetime) -> Optional[int]:
    raw = tls.get('not_after')
    if not raw:
        return tls.get('days_until_expiry')
    try:
        when = datetime.fromisoformat(raw)
    except ValueError:
        return tls.get('days_until_expiry')
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return (when - now).days


# Rows repeated this many times or more (the same point on identical
# controllers, identical KNX gateways) are shown as one.
_GROUP_MIN = 3
# A device with more rows than this in one finding gets one row per status
# instead: two supervisory controllers and a field panel made the faults table
# 3,095 rows long on one site, and 784 disabled trend logs on two panels did
# the same to theirs. The Points and Trends tabs still list every one.
_PER_DEVICE_MAX = 10


def _examples(names: list[str], shown: int = 3) -> str:
    """'e.g. A, B, C and 725 more'."""
    names = [n for n in names if n]
    if not names:
        return ''
    more = len(names) - shown
    return "e.g. " + ", ".join(names[:shown]) + (f" and {more} more" if more > 0 else "")


def _name_tail(name: str) -> str:
    """The last part of a hierarchical point name (Desigo separates the
    parts with an apostrophe): the same loop on a hundred room controllers
    is named B_01'Flr_02'R_RM201_VAV_1'RHvacCoo'TCtlC'VavTRCtrC on one
    and ...'R_RM202_VAV_2'... on the next."""
    return name.rsplit("'", 1)[-1]


def _common_tail(names: list[str]) -> str:
    """The trailing parts all `names` share, '…' where they differ."""
    parts = [n.split("'") for n in names]
    tail: list[str] = []
    for segs in zip(*(list(reversed(p)) for p in parts)):
        if len(set(segs)) != 1:
            break
        tail.insert(0, segs[0])
    if not tail:
        return names[0] if names else ''
    return ("…'" if any(len(p) > len(tail) for p in parts) else "") + "'".join(tail)


def _per_device(items: list[tuple[dict, list, str, str]], summary) -> list[list]:
    """Rows for one finding from [(device, row, status, example name)]: a
    device with more than _PER_DEVICE_MAX keeps one row per status, made by
    summary(device, status, [example names]); the others keep theirs."""
    by_dev: dict[int, tuple[dict, list]] = {}
    for d, row, status, name in items:
        by_dev.setdefault(id(d), (d, []))[1].append((row, status, name))
    out: list[list] = []
    for d, rows in by_dev.values():
        if len(rows) <= _PER_DEVICE_MAX:
            out.extend(row for row, _s, _n in rows)
            continue
        by_status: dict[str, list[str]] = {}
        for _row, status, name in rows:
            by_status.setdefault(status, []).append(name)
        for status, names in sorted(by_status.items(), key=lambda kv: -len(kv[1])):
            out.append(summary(d, status, names))
    return out


def _addresses(ips) -> str:
    """A list of addresses, short: the first three and how many more."""
    ips = sorted({str(i) for i in ips}, key=_ip_key)
    return ", ".join(ips[:3]) + (f" and {len(ips) - 3} more" if len(ips) > 3 else "")


def _net24(ip: str) -> str:
    try:
        return str(ipaddress.ip_network(f"{ip}/24", strict=False))
    except ValueError:
        return ""


def _in_targets(ip: str, targets: list) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    from .netrange import InvalidTargetSyntaxError, parse_targets
    for t in targets:
        if not isinstance(t, str):
            continue
        try:
            if addr in ipaddress.ip_network(t.strip(), strict=False):
                return True
            continue
        except ValueError:
            pass
        try:
            if ip in parse_targets(t):
                return True
        except (InvalidTargetSyntaxError, ValueError):
            continue
    return False


def bbmd_problems(bbmds: list[dict[str, Any]], targets: list) -> list[list[str]]:
    """[BBMD, problem] rows for broadcast tables that disagree (2.15).

    Three checks, each from the tables the scan read: more than one BBMD on a
    subnet, which forwards every broadcast more than once; a peer whose own
    table doesn't list this BBMD back, so the far subnet's broadcasts don't
    come this way (and some BBMDs drop what an unlisted peer forwards); and a
    peer inside the scanned range that never answered as a BBMD. A peer
    outside the targets can't be judged from here.
    """
    tables: dict[str, list[str]] = {}
    for d in bbmds:
        ip = d.get('ip')
        if not ip:
            continue
        peers = [str(e.get('address', '')).rsplit(':', 1)[0]
                 for e in (d['bbmd'].get('bdt') or []) if isinstance(e, dict)]
        tables[ip] = [p for p in dict.fromkeys(peers) if p and p != ip]
    rows: list[list[str]] = []
    by_subnet: dict[str, list[str]] = {}
    for ip in tables:
        if _net24(ip):
            by_subnet.setdefault(_net24(ip), []).append(ip)
    for net, ips in sorted(by_subnet.items(), key=lambda kv: _ip_key(kv[0].split('/')[0])):
        if len(ips) > 1:
            ips = sorted(ips, key=_ip_key)
            listed: dict[str, list[str]] = {}
            for ip in ips:
                for peer in tables[ip]:
                    listed.setdefault(peer, []).append(ip)
            shared = [f"{peer} gets each of them {len(by)} times (listed by "
                      f"{', '.join(by)})" for peer, by in sorted(
                          listed.items(), key=lambda kv: _ip_key(kv[0])) if len(by) > 1]
            rows.append([", ".join(ips),
                         f"{len(ips)} BBMDs on {net}. A subnet should have one per BACnet "
                         f"network: each forwards the subnet's broadcasts to its own peers"
                         + (f", so {'; '.join(shared)}." if shared else ".")])
    for ip in sorted(tables, key=_ip_key):
        for peer in tables[ip]:
            if peer in tables:
                if ip not in tables[peer]:
                    rows.append([ip, f"Lists {peer} as a peer, but {peer}'s table doesn't list "
                                     f"{ip}: broadcasts on {peer}'s subnet don't come back "
                                     f"this way, and {peer} may drop what {ip} forwards."])
            elif _in_targets(peer, targets):
                rows.append([ip, f"Lists {peer} as a peer, which is in the scanned range but "
                                 f"didn't answer as a BBMD: a stale entry, or a BBMD that is "
                                 f"down or unreachable."])
    return rows


def build_findings(scan: dict[str, Any], now: Optional[datetime] = None) -> list[Finding]:
    """Findings, most severe first, from a scan in its JSON form."""
    now = now or datetime.now(timezone.utc)
    devices = scan.get('devices', [])
    services = [d for d in devices if d.get('protocol') == 'Service']
    primary = [d for d in devices if d.get('protocol') in _PRIMARY]
    ports_by_ip: dict[str, set[int]] = {}
    for s in services:
        ports_by_ip.setdefault(s.get('ip'), set()).add(s.get('port'))
    out: list[Finding] = []

    # Default credentials on something with a reachable management interface
    rows = []
    seen = set()
    for d in primary + services:
        creds = d.get('default_creds') or ''
        ip = d.get('ip')
        if not creds or ip in seen or not _concrete_default(creds):
            continue
        mgmt = sorted(p for p in ports_by_ip.get(ip, ()) if p in _HTTP_PORTS | _HTTPS_PORTS
                      | set(_CLEARTEXT) | {22})
        if not (mgmt or d.get('web_url')):
            continue
        seen.add(ip)
        rows.append([ip, _label(d), d.get('web_url') or ", ".join(map(str, mgmt)), creds])
    if rows:
        out.append(Finding(
            "high", "Products with published default credentials and a reachable login",
            "These products ship with the factory credentials shown, and the scan "
            "reached a web or management login on them. Confirm the defaults were "
            "changed — anyone on this network can try them.",
            ["Address", "Device", "Login", "Factory default"], rows))

    # Cleartext management
    rows = []
    for ip, ports in sorted(ports_by_ip.items(), key=lambda kv: _ip_key(kv[0])):
        for port, name in _CLEARTEXT.items():
            if port in ports:
                rows.append([ip, f"{name} (TCP {port})",
                             "credentials and commands cross the network unencrypted"])
        http = sorted(ports & _HTTP_PORTS)
        if http and not (ports & _HTTPS_PORTS):
            rows.append([ip, f"HTTP only (TCP {', '.join(map(str, http))})",
                         "web login without an HTTPS alternative"])
    if rows:
        out.append(Finding(
            "medium", "Management interfaces without encryption",
            "Logins over these protocols can be read by anyone able to capture "
            "traffic on the path. Disable them where the device offers an encrypted "
            "alternative, or keep them on an isolated BAS network.",
            ["Address", "Interface", "Issue"], rows))

    # SNMP with a default community
    rows = [[d.get('ip'), d.get('community', 'public'), (d.get('sys_descr') or '')[:90]]
            for d in devices if d.get('protocol') == 'SNMP'
            and (d.get('community') or 'public') in ('public', 'private')]
    if rows:
        out.append(Finding(
            "medium", "SNMP answering a default community string",
            "Default communities let anyone on the network read the device's "
            "configuration, and 'private' is commonly writable. Change the community "
            "or move to SNMPv3.",
            ["Address", "Community", "sysDescr"], rows))

    # Certificates
    expired, expiring = [], []
    for s in services:
        tls = s.get('tls') or {}
        days = _days_left(tls, now) if tls else None
        if days is None:
            continue
        row = [s.get('ip'), str(s.get('port')), tls.get('subject_cn') or '',
               (tls.get('not_after') or '')[:10],
               f"expired {-days} days ago" if days < 0 else f"{days} days left"]
        if days < 0:
            expired.append(row)
        elif days < 30:
            expiring.append(row)
    if expired:
        out.append(Finding(
            "medium", "Expired TLS certificates",
            "Browsers warn on these, which trains operators to click through "
            "certificate warnings — the habit an attacker relies on.",
            ["Address", "Port", "Subject CN", "Expires", "Status"], expired))
    if expiring:
        out.append(Finding(
            "low", "TLS certificates expiring within 30 days", "Renew before they lapse.",
            ["Address", "Port", "Subject CN", "Expires", "Status"], expiring))

    # Point status. The same point flagged on several controllers of one
    # model is one row: 51 identical room controllers each reporting an
    # unused input as faulted made a table of 1,224 rows that said one thing.
    alarm_rows, override_rows = [], []
    alarm_one: list[tuple] = []       # one device's points, for _per_device
    override_one: list[tuple] = []
    flagged: dict[tuple, list] = {}
    for d in primary:
        model = (shown_model(d)
                 or d.get('identified_model') or '')
        for p in d.get('objects') or []:
            status = p.get('status') or ''
            if not status:
                continue
            key = (model, p.get('type'), p.get('instance'), _name_tail(p.get('name', '')),
                   status)
            flagged.setdefault(key, []).append((d, p))
    for (model, otype, inst, _tail, status), hits in sorted(
            flagged.items(), key=lambda kv: -len(kv[1])):
        alarm = 'alarm' in status or 'fault' in status
        if len(hits) >= _GROUP_MIN and model:
            values = {f"{p.get('present_value', '')} {p.get('units', '')}".strip()
                      for _d, p in hits}
            name = _common_tail([p.get('name', '') for _d, p in hits])
            row = [_addresses(d.get('ip') for d, _p in hits), f"{model} ({len(hits)} devices)",
                   f"{otype} {inst}", name, values.pop() if len(values) == 1 else "varies", status]
            (alarm_rows if alarm else override_rows).append(row)
        else:
            (alarm_one if alarm else override_one).extend(
                (d, [d.get('ip'), _label(d), f"{otype} {inst}", p.get('name', ''),
                     f"{p.get('present_value', '')} {p.get('units', '')}".strip(), status],
                 status, p.get('name', '') or f"{otype} {inst}")
                for d, p in hits)

    def points_summary(d, status, names):
        return [d.get('ip'), _label(d), f"{len(names)} points", _examples(names), "", status]

    alarm_rows += _per_device(alarm_one, points_summary)
    override_rows += _per_device(override_one, points_summary)
    cols = ["Address", "Device", "Object", "Name", "Value", "Status"]
    if alarm_rows:
        out.append(Finding(
            "medium", "Points in alarm or fault",
            "The controller itself reports these points as in alarm or faulted. The same "
            "point faulted on many identical controllers is usually a function they "
            "don't use (an input with no sensor), not a failure; a point faulted on one "
            "controller is the one to look at. A controller with more than ten is one "
            "row per status, with how many and a few names: the BACnet Points tab lists "
            "every one.",
            cols, alarm_rows))
    if override_rows:
        out.append(Finding(
            "low", "Points overridden or out of service",
            "Overrides and out-of-service points are often left in place after "
            "commissioning or a service call. Confirm each is intended. A controller "
            "with more than ten is one row per status, with how many and a few names: "
            "the BACnet Points tab lists every one.",
            cols, override_rows))

    # APOGEE P2 has no authentication either
    rows = [[d.get('ip'), d.get('p2_role', ''), d.get('p2_evidence', '')]
            for d in devices if d.get('protocol') == 'APOGEE P2']
    if rows:
        out.append(Finding(
            "medium", "Siemens APOGEE P2 nodes",
            "P2 has no authentication or encryption. Its only admission check is the "
            "network (BLN) name, which travels in cleartext in every frame, and a peer "
            "past it can read, command and reprogram panels. Keep P2 on an isolated "
            "automation network. Firmware 3.x panels can move to BACnet/IP.",
            ["Address", "Role", "Evidence"], rows))

    # KNX gateways that let anyone onto the bus; identical ones (every room
    # controller of a model) as one row.
    knx: dict[tuple, list] = {}
    for d in devices:
        if (d.get('protocol') == 'KNXnet/IP' and (d.get('tunnelling') or d.get('routing'))
                and not d.get('secure')):
            offers = ", ".join(f for f, on in (("tunnelling", d.get('tunnelling')),
                                               ("routing", d.get('routing'))) if on)
            knx.setdefault((d.get('name', ''), d.get('knx_address', ''), offers), []).append(d)
    rows = []
    for (name, kaddr, offers), ds in sorted(knx.items(), key=lambda kv: -len(kv[1])):
        if len(ds) >= _GROUP_MIN:
            rows.append([_addresses(d.get('ip') for d in ds), f"{name} ({len(ds)} gateways)",
                         kaddr, offers])
        else:
            rows.extend([d.get('ip'), name, kaddr, offers] for d in ds)
    if rows:
        out.append(Finding(
            "medium", "KNXnet/IP gateways without KNX Secure",
            "Tunnelling and routing put telegrams on the KNX bus for any host "
            "that can reach the gateway: lights, blinds, heating and anything else "
            "on the bus can be switched, with no password. These gateways do not "
            "offer KNX IP Secure. Restrict who can reach UDP 3671, or move to "
            "secure gateways.",
            ["Address", "Name", "KNX address", "Offers"], rows))

    # Offering KNX Secure does not mean plain access is off: a gateway can
    # list the Security family and still accept unsecured tunnels.
    rows = [[d.get('ip'), d.get('name', ''), d.get('knx_address', '')]
            for d in devices if d.get('protocol') == 'KNXnet/IP'
            and (d.get('tunnelling') or d.get('routing')) and d.get('secure')]
    if rows:
        out.append(Finding(
            "info", "KNXnet/IP gateways offering KNX Secure",
            "These gateways list KNX IP Secure. That shows it is available, not "
            "that it is enforced: check in ETS that unsecured tunnelling and "
            "routing are turned off.",
            ["Address", "Name", "KNX address"], rows))

    # Niagara AX is past end of support
    rows = [[d.get('ip'), str(d.get('port')), (d.get('fox') or {}).get('station.name', ''),
             (d.get('fox') or {}).get('app.version', '')]
            for d in services
            if str((d.get('fox') or {}).get('app.version', '')).startswith('3.')]
    if rows:
        out.append(Finding(
            "medium", "Niagara AX stations past end of support",
            "Niagara AX (3.x) reached end of life: Tridium's fixes for defects and "
            "security issues have ended, so known vulnerabilities in these stations "
            "will not be patched. Plan the move to Niagara 4, and keep these "
            "stations off any network that is not strictly the BAS.",
            ["Address", "Port", "Station", "Niagara version"], rows))

    # Modbus has no authentication
    rows = [[d.get('ip'), f"unit {d.get('unit_id')}",
             " ".join(x for x in (d.get('vendor'), d.get('product')) if x and x != 'Unknown')]
            for d in devices if d.get('protocol') == 'Modbus TCP']
    if rows:
        out.append(Finding(
            "low", "Modbus TCP devices",
            "Modbus has no authentication: anything that can reach TCP 502 can read "
            "and, on most devices, write registers. Keep these on a network only the "
            "BAS can reach.",
            ["Address", "Unit", "Identity"], rows))

    # BACnet/SC that lets anyone in
    rows = [[d.get('ip'), str(d.get('port')), d.get('sc_role', ''), d.get('tls_summary', '')]
            for d in services if d.get('sc_role') and d.get('tls_client_cert_required') is False]
    if rows:
        out.append(Finding(
            "high", "BACnet/SC accepting connections without a client certificate",
            "BACnet Secure Connect's protection is the mutual TLS handshake: only "
            "devices with a certificate from the site's CA should get a connection. "
            "These accepted a BACnet/SC WebSocket from the scanner, which has none, "
            "so anything on the network can join the secure BACnet network. Require "
            "client certificates on the hub.",
            ["Address", "Port", "Role", "Certificate"], rows))

    # Who is registered to hear the site's broadcasts
    bbmds = [d for d in primary if isinstance(d.get('bbmd'), dict)]
    rows = [[d.get('ip'), e.get('address', ''), str(e.get('ttl', '')),
             str(e.get('remaining', ''))]
            for d in bbmds for e in (d['bbmd'].get('fdt') or [])]
    if rows:
        out.append(Finding(
            "low", "Foreign devices registered with a BBMD",
            "Each address here is registered to receive every BACnet broadcast the "
            "BBMD distributes, and to send broadcasts into the network — typically a "
            "remote workstation or a supervisor on another subnet. Confirm each one "
            "is known.",
            ["BBMD", "Registered address", "TTL (s)", "Seconds left"], rows))

    # Trend logs that are recording nothing
    idle = [(d, [d.get('ip'), _label(d), t.get('name', ''), "; ".join(t.get('logs') or []),
                 trend_state(t)], trend_state(t), t.get('name', ''))
            for d in primary for t in d.get('trend_logs') or []
            if trend_state(t) in ('disabled', 'full, stopped')]

    def trends_summary(d, state, names):
        total = len(d.get('trend_logs') or [])
        return [d.get('ip'), _label(d), f"{len(names)} of its {total} trend logs",
                _examples(names), state]

    rows = _per_device(idle, trends_summary)
    if rows:
        out.append(Finding(
            "low", "Trend logs not recording",
            "These trend logs are disabled, or have filled their buffer and are set "
            "to stop when full. Whatever they were set up to capture is not being "
            "recorded. A device with more than ten is one row per state, with how many "
            "and a few names: the Trends, Schedules & Alarms tab lists every one.",
            ["Address", "Device", "Trend log", "Logs", "State"], rows))

    # Alarm routing
    classes = [(d, n) for d in primary for n in d.get('notification_classes') or []]
    rows = [[d.get('ip'), _label(d), str(n.get('number', '')), n.get('name', '')]
            for d, n in classes if n.get('recipients') == []]
    if rows:
        out.append(Finding(
            "low", "Notification classes with no recipients",
            "Alarms and events routed through these notification classes are sent to "
            "no one. Either nothing uses them, or something that should alarm does "
            "not.",
            ["Address", "Device", "Class", "Name"], rows))
    found = {d.get('instance') for d in devices if str(d.get('protocol', '')).startswith('BACnet')}
    # One row per device and missing recipient: four panels sending all
    # their classes to one old workstation made 18 rows of the same thing.
    gone: dict[tuple, tuple[dict, list]] = {}
    for d, n in classes:
        for r in n.get('recipients') or []:
            if 'device' in r and r['device'] not in found:
                entry = gone.setdefault((id(d), r['device']), (d, []))[1]
                if n not in entry:
                    entry.append(n)
    rows = []
    for (_i, recipient), (d, ns) in gone.items():
        names = [n.get('name', '') for n in ns if n.get('name')]
        rows.append([d.get('ip'), _label(d), ", ".join(str(n.get('number', '')) for n in ns),
                     ", ".join(names[:3]) + (f" and {len(names) - 3} more" if len(names) > 3 else ""),
                     f"device {recipient}"])
    if rows:
        out.append(Finding(
            "low", "Alarm recipients this scan did not find",
            "These notification classes send alarms to devices that did not answer "
            "this scan. A recipient may sit outside the scanned addresses; if it is a "
            "workstation that no longer exists, these alarms go nowhere.",
            ["Address", "Device", "Class", "Name", "Recipient"], rows))

    # Firmware covered by published security advisories (advisories.py)
    from . import advisories as adv_mod
    try:
        table = adv_mod.current()
    except (OSError, ValueError, adv_mod.AdvisoryDataError) as e:   # never stop a report
        log.warning("advisory list unavailable: %s", e)
        table = None
    as_of = (f" Advisory list as of {table.as_of} (list {table.serial}, {table.origin})."
             if table else "")
    hit: dict[tuple, list] = {}
    check: dict[tuple, list] = {}
    worst = 0.0
    for d in devices:
        if not str(d.get('protocol', '')).startswith('BACnet'):
            continue
        model = shown_model(d)
        found = adv_mod.for_device(d, table) if table else []
        firm = [m for m in found if m['status'] in ('affected', 'no fix')]
        if firm:
            reported = firm[0]['reported']
            hit.setdefault((model, reported, tuple(
                (m['advisory'].id, m['advisory'].fixed if m['status'] == 'affected' else None)
                for m in firm)), []).append(d)
            worst = max([worst] + [m['advisory'].cvss for m in firm])
        checks = tuple(f"{m['advisory'].id}: {m['advisory'].note}"
                       for m in found if m['status'] == 'check')
        if checks:
            reported = next(m['reported'] for m in found if m['status'] == 'check')
            check.setdefault((model, reported or "not read", checks), []).append(d)
    rows = []
    for (model, reported, advs), ds in sorted(hit.items(), key=lambda kv: (kv[0][0], kv[0][1])):
        rows.append([_addresses(d.get('ip') for d in ds),
                     model + (f" ({len(ds)} devices)" if len(ds) > 1 else ""), reported,
                     "; ".join(f"{a} (update to {fix})" if fix else f"{a} (no fix yet)"
                               for a, fix in advs)])
    if rows:
        out.append(Finding(
            "high" if worst >= 7.0 else "medium",
            "Firmware covered by published security advisories",
            "CISA has published advisories for the firmware these devices report: each is "
            "older than the version its advisory says to update to, or the advisory has no "
            "fixed version yet. Plan the updates; until then, the advisories list mitigations, "
            "chiefly limiting who can reach the devices. The scanner compared versions only "
            "and did not test for the vulnerabilities. Advisories: "
            "cisa.gov/news-events/ics-advisories." + as_of,
            ["Address", "Model", "Reports", "Advisories"], rows))
    rows = [[_addresses(d.get('ip') for d in ds),
             model + (f" ({len(ds)} devices)" if len(ds) > 1 else ""), reported, "; ".join(checks)]
            for (model, reported, checks), ds in sorted(check.items())]
    if rows:
        out.append(Finding(
            "low", "Firmware to check against published advisories",
            "An advisory covers these models, but the version they report cannot be placed "
            "against its fix (it is too short, was not read, or the advisory names a release "
            "the device does not report). Look up the installed version in the vendor's tool "
            "and compare." + as_of,
            ["Address", "Model", "Reports", "Advisories"], rows))

    # Devices that say they are not running normally
    rows = [[d.get('ip'), _label(d), (d.get('properties') or {}).get('system_status', '')]
            for d in primary
            if (d.get('properties') or {}).get('system_status') not in
            (None, '', 'operational', 'operational-read-only')]
    if rows:
        out.append(Finding(
            "medium", "Devices not in normal operation",
            "These devices report a system status other than operational: "
            "download-required means it has no valid program or database, "
            "non-operational that it is not controlling, and a download or backup "
            "in progress that someone is working on it now.",
            ["Address", "Device", "Status"], rows))

    # One device instance, or one MS/TP address, claimed twice
    from .diff import duplicate_instances
    rows = [[f"device {inst}", ", ".join(where)]
            for inst, where in sorted(duplicate_instances(devices).items(),
                                      key=lambda kv: int(kv[0]) if kv[0].isdigit() else 0)]
    if rows:
        out.append(Finding(
            "medium", "Device instance numbers used more than once",
            "A device instance number must be unique on a BACnet internetwork. With two "
            "devices answering to one, a supervisor reads, writes and routes alarms to "
            "whichever answers first. Unless these are separate BACnet networks scanned "
            "together, renumber one of them.",
            ["Instance", "Answers at"], rows))
    macs: dict[tuple, list] = {}
    for d in devices:
        if d.get('protocol') == 'BACnet/MSTP' and d.get('source_address') not in (None, ''):
            macs.setdefault((d.get('ip'), d.get('source_network'), str(d['source_address'])),
                            []).append(d)
    rows = [[f"{ip} network {net}", mac, ", ".join(str(x.get('instance')) for x in ds)]
            for (ip, net, mac), ds in macs.items()
            if len({x.get('instance') for x in ds}) > 1]
    if rows:
        out.append(Finding(
            "medium", "MS/TP addresses used by more than one device",
            "Two devices on one MS/TP trunk with the same MAC address corrupt each "
            "other's frames: the trunk drops messages and devices go offline at random.",
            ["Trunk", "MAC", "Devices"], rows))

    # Controller clocks: schedules, trend logs and alarms all run on them
    clocks = [(d, (d.get('properties') or {}).get('clock_offset_s')) for d in primary]
    clocks = [(d, s) for d, s in clocks
              if isinstance(s, (int, float)) and not isinstance(s, bool)
              and abs(s) > CLOCK_TOLERANCE_S]
    rows = [[d.get('ip'), _label(d), (d.get('properties') or {}).get('local_time', ''),
             clock_difference(s) + (": likely never set" if abs(s) >= CLOCK_NOT_SET_S else "")]
            for d, s in sorted(clocks, key=lambda x: -abs(x[1]))]
    if rows:
        out.append(Finding(
            "low", "Controller clocks more than five minutes off",
            "A controller's clock times its schedules, trend log entries and alarms. "
            "These differ from the clock of the computer that ran the scan by more than "
            "five minutes. When all of them are off by the same whole number of hours, "
            "this computer or the controllers are set to another time zone or "
            "daylight-saving rule rather than wrong; otherwise check the site's time "
            "synchronization (the supervisor, or a time master). A clock a year or more "
            "off was most likely never set, or the device does not keep time: some "
            "drives, and some workstation software, report a fixed date.",
            ["Address", "Device", "Device clock", "Difference"], rows))

    # Network health: controllers that left the scanner's requests unanswered
    from .engine import unread_summary
    lossy = []
    for d in devices:
        req = d.get('requests') or {}
        sent, lost = req.get('sent') or 0, req.get('unanswered') or 0
        missing = unread_summary(d.get('unread'))
        if (lost >= 3 and lost * 20 >= sent) or missing:          # 5% or more
            lossy.append((lost / max(sent, 1), d, sent, lost, missing))
    rows = [[d.get('ip'), _label(d), f"{lost} of {sent} ({round(100 * share)}%)",
             missing or "nothing", _took(d.get('scan_seconds'))]
            for share, d, sent, lost, missing in sorted(lossy, key=lambda x: -x[0])]
    if rows:
        out.append(Finding(
            "low", "Controllers that drop requests",
            "These controllers left a share of the scanner's requests unanswered. A "
            "healthy controller answers nearly every one; drops usually point to the "
            "network near it (a cable, a duplex mismatch, errors on its switch port) "
            "or to a controller too busy to keep up. The building's own supervisor "
            "sees the same drops, and each one cost this scan a full timeout. The "
            "scanner asks again for what goes unanswered; Not read is what still did "
            "not come back, so it is missing from this scan, not from the controller.",
            ["Address", "Device", "Unanswered", "Not read", "Scan took"], rows))

    rows = [[d.get('ip'), d.get('name', ''), d.get('node_type', ''),
             "yes" if d.get('auth_supported') else "no"]
            for d in devices if d.get('protocol') == 'LonWorks/IP' and not d.get('authenticated')]
    if rows:
        out.append(Finding(
            "low", "LonWorks/IP (IP-852) devices without authentication",
            "These devices answered without IP-852 authentication, the MD5 digest the "
            "standard adds to every packet on a channel that turns it on. Without it nothing "
            "on the channel checks who sent a packet, so anyone who can reach UDP 1628 and "
            "1629 there can try to put LonTalk traffic on it. Restrict who can reach those "
            "ports, and turn authentication on where the devices support it.",
            ["Address", "Name", "Node type", "Supports authentication"], rows))

    rows = [[d.get('ip'), str(d.get('model_code', '')), d.get('mac', '')]
            for d in devices if d.get('protocol') == 'Moxa']
    if rows:
        out.append(Finding(
            "medium", "Moxa gateways answering their management protocol",
            "These devices answer Moxa's management protocol on UDP 4800 without a "
            "password. On older firmware the same protocol also gives anyone the admin "
            "password and SNMP community (CVE-2016-9361, ICS-CERT ICSA-16-336-02). The "
            "scanner only asked them to identify themselves and did not test that: check "
            "their firmware against the advisory, and restrict who can reach UDP 4800. "
            "They are also where serial buses (P1, N2, MS/TP, Modbus RTU) reach the network.",
            ["Address", "Model code", "MAC"], rows))

    # The BACnet network beyond the scanned addresses
    rows = []
    for d in bbmds:
        peers = [e.get('address', '').rsplit(':', 1)[0] for e in d['bbmd'].get('bdt') or []]
        peers = [p for p in peers if p and p != d.get('ip')]
        if peers:
            rows.append([d.get('ip'), ", ".join(peers)])
    problems = bbmd_problems(bbmds, scan.get('targets') or [])
    if problems:
        out.append(Finding(
            "low", "BBMD tables that duplicate or drop broadcasts",
            "BACnet broadcasts cross subnets only as the BBMDs' broadcast tables say, "
            "and the tables have to agree. These don't look right; check them in each "
            "BBMD's configuration. Subnets are taken as /24s.",
            ["BBMD", "Problem"], problems))
    if rows:
        out.append(Finding(
            "info", "BBMDs linking subnets into one BACnet network",
            "Broadcasts on any of these subnets reach all of them. Peers not covered "
            "by this survey are parts of the same BACnet network worth scanning too.",
            ["BBMD", "Peer BBMDs"], rows))

    ua = [d for d in services if (d.get('opcua') or {}).get('endpoints')]
    rows = [[d.get('ip'), str(d.get('port')), d['opcua'].get('application_name', ''),
             ', '.join(e['security_policy'] for e in d['opcua']['endpoints']
                       if e.get('security_mode') == 'None')]
            for d in ua if d['opcua'].get('security_none')]
    if rows:
        out.append(Finding(
            "medium", "OPC UA servers offering unsecured endpoints",
            "These servers offer an endpoint with security mode None: messages on it are "
            "neither signed nor encrypted, so anyone on the path can read or alter them. "
            "Remove the None endpoint unless something still needs it.",
            ["Address", "Port", "Application", "Policy"], rows))
    rows = [[d.get('ip'), str(d.get('port')), d['opcua'].get('application_name', '')]
            for d in ua if d['opcua'].get('anonymous')]
    if rows:
        out.append(Finding(
            "medium", "OPC UA servers allowing anonymous sessions",
            "These servers accept an Anonymous user token: anyone who can reach them can "
            "open a session without a login. What a session can then read or write "
            "depends on the server's own permissions, which the scanner did not test.",
            ["Address", "Port", "Application"], rows))

    rows = [[d.get('ip'), str(d.get('port')), d.get('tls_summary', '')]
            for d in services if d.get('sc_role') and d.get('tls_client_cert_required')]
    if rows:
        out.append(Finding(
            "info", "BACnet/SC endpoints requiring client certificates",
            "TLS services on BACnet/SC ports that refused a connection without a "
            "client certificate, as BACnet Secure Connect requires.",
            ["Address", "Port", "Certificate"], rows))

    # Reachable across subnets
    rows = [[d.get('ip'), str(d.get('instance')), _label(d)]
            for d in devices if d.get('discovered_via') == 'unicast']
    if rows:
        out.append(Finding(
            "info", "BACnet devices reachable from another subnet",
            "These were found by unicast from outside their own subnet, so BACnet "
            "is routed to them. That is expected for a supervisor, and worth "
            "confirming for everything else.",
            ["Address", "Device instance", "Device"], rows))

    out.sort(key=lambda f: SEVERITIES.index(f.severity))
    return out


def _ip_key(ip: Any):
    try:
        return tuple(int(x) for x in str(ip).split('.'))
    except ValueError:
        return (999,)


# ---------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------

_CSS = """
:root { --fg:#1f2328; --dim:#59636e; --line:#d1d9e0; --bg:#ffffff; --panel:#f6f8fa;
  --high:#cf222e; --medium:#bc4c00; --low:#9a6700; --info:#0969da; }
@media (prefers-color-scheme: dark) {
  :root { --fg:#e6edf3; --dim:#8b949e; --line:#30363d; --bg:#0d1117; --panel:#161b22;
    --high:#f85149; --medium:#db6d28; --low:#d29922; --info:#58a6ff; } }
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--fg);
  font: 14px/1.5 "Segoe UI", system-ui, -apple-system, sans-serif; }
main { max-width: 1180px; margin: 0 auto; padding: 32px 24px 64px; }
h1 { font-size: 26px; margin: 0 0 4px; }
h2 { font-size: 18px; margin: 40px 0 12px; padding-bottom: 6px; border-bottom: 1px solid var(--line); }
h3 { font-size: 15px; margin: 0; }
.meta { color: var(--dim); margin: 0 0 24px; }
.cards { display: grid; grid-template-columns: repeat(auto-fill, minmax(130px, 1fr)); gap: 10px; }
.card { background: var(--panel); border: 1px solid var(--line); border-radius: 8px; padding: 12px 14px; }
.card b { display: block; font-size: 22px; }
.card span { color: var(--dim); font-size: 12px; text-transform: uppercase; letter-spacing: .04em; }
.finding { border: 1px solid var(--line); border-left: 4px solid var(--sev); border-radius: 8px;
  padding: 14px 16px; margin: 0 0 14px; background: var(--panel); }
.finding p { margin: 6px 0 10px; color: var(--dim); }
.sev { display: inline-block; min-width: 64px; text-align: center; font-size: 11px; font-weight: 700;
  text-transform: uppercase; color: var(--sev-text, #fff); background: var(--sev); border-radius: 10px;
  padding: 1px 8px; margin-right: 8px; vertical-align: 2px; }
@media (prefers-color-scheme: dark) { .sev { --sev-text: #0d1117; } }
.coverage { border: 1px solid var(--medium); border-radius: 8px; padding: 10px 14px; margin: 0 0 24px; }
.high { --sev: var(--high); } .medium { --sev: var(--medium); }
.low { --sev: var(--low); } .info { --sev: var(--info); }
.tw { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
@media (max-width: 700px) { td { min-width: 7em; } }
th, td { text-align: left; padding: 5px 8px; border-bottom: 1px solid var(--line); vertical-align: top; }
th { color: var(--dim); font-weight: 600; }
td.mono, .mono { font-family: "Cascadia Mono", Consolas, ui-monospace, monospace; font-size: 12px; }
.none { color: var(--dim); font-style: italic; }
footer { margin-top: 48px; color: var(--dim); font-size: 12px; }
@media print { body { font-size: 11px; } main { padding: 0; } .finding { break-inside: avoid; }
  h2 { break-after: avoid; } }
"""


def _e(value: Any) -> str:
    return html.escape("" if value is None else str(value))


def _table(columns: list[str], rows: list[list[Any]], mono: tuple[int, ...] = (0,)) -> str:
    if not rows:
        return '<p class="none">None.</p>'
    head = "".join(f"<th>{_e(c)}</th>" for c in columns)
    body = []
    for row in rows:
        cells = "".join(f'<td class="mono">{_e(v)}</td>' if i in mono else f"<td>{_e(v)}</td>"
                        for i, v in enumerate(row))
        body.append(f"<tr>{cells}</tr>")
    # In its own scroll box: on a phone a wide table used to make the whole
    # page slide sideways, with cells one word to a line.
    return (f'<div class="tw"><table><thead><tr>{head}</tr></thead>'
            f"<tbody>{''.join(body)}</tbody></table></div>")


_PASS_LABELS = {'bacnet': 'BACnet/IP', 'mstp': 'BACnet MS/TP', 'modbus': 'Modbus TCP',
                'p2': 'APOGEE P2', 'knx': 'KNXnet/IP', 'lon': 'LonWorks/IP',
                'gateways': 'Serial gateways',
                'services': 'Service ports',
                'snmp': 'SNMP', 'all': 'Everything'}
_CARD_PASS = {'BACnet/IP': 'bacnet', 'MS/TP': 'mstp', 'Modbus': 'modbus',
              'Service ports': 'services', 'SNMP': 'snmp', 'APOGEE P2': 'p2',
              'KNXnet/IP': 'knx', 'LonWorks/IP': 'lon', 'Serial gateways': 'gateways'}


def coverage_gaps(scan: dict[str, Any]) -> list[tuple[str, str]]:
    """[(pass label, why)] for every pass that did not run to the end.
    Empty for an export from before 2.9.1, which did not record this."""
    passes = (scan.get('coverage') or {}).get('passes') or {}
    return [(_PASS_LABELS.get(k, k), v) for k, v in passes.items() if v != 'scanned']


def _not_scanned(scan: dict[str, Any], key: str) -> Optional[str]:
    """Why pass `key` produced nothing, if it did not run; None if it ran
    (or the export predates coverage, and so cannot say)."""
    status = ((scan.get('coverage') or {}).get('passes') or {}).get(key)
    if status in (None, 'scanned'):
        return None
    return status


def _metadata_gap(scan: dict[str, Any]) -> Optional[str]:
    """Why trend logs, schedules and alarm routing were not read, if not."""
    why = _not_scanned(scan, 'bacnet')
    if why:
        return f"BACnet {why}"
    opts = (scan.get('coverage') or {}).get('options') or {}
    if opts.get('deep_scan') is False:
        return "deep scan off"
    if opts.get('read_metadata') is False:
        return "metadata reads off"
    return None


def _gap_note(why: str) -> str:
    return f'<p class="none">Not scanned ({_e(why)}).</p>'


def _footer_scope(scan: dict[str, Any]) -> str:
    """What the scan sent that a reader might care about, said plainly."""
    cov = scan.get('coverage') or {}
    opts = cov.get('options') or {}
    passes = cov.get('passes') or {}
    write = "Nothing was written to any device"
    if opts.get('bbmd'):
        write += (f" apart from a foreign-device registration with the BBMD at "
                  f"{opts['bbmd']}, which lets the scan's broadcasts reach other subnets "
                  f"and expires on its own within minutes")
    if not cov:
        snmp = (" SNMP, where it ran, asked for the system description using a community "
                "string (\"public\" unless set otherwise), the one place a credential is "
                "tried.")
    elif passes.get('snmp') in (None, 'off'):
        snmp = ""
    else:
        comms = opts.get('snmp_communities') or ['public']
        snmp = (" SNMP asked for the system description using the community string"
                f"{'s' if len(comms) > 1 else ''} {', '.join(comms)}, the one place a "
                "credential is tried.")
    return (f"{write}, and no logins or passwords were tried.{snmp} Default credentials "
            f"listed here are the vendors' published factory defaults, shown so the owner "
            f"can confirm they were changed; they were not tried.")


def render_html(scan: dict[str, Any], now: Optional[datetime] = None) -> str:
    """The report for a scan in its JSON form, as one HTML document."""
    now = now or datetime.now(timezone.utc)
    devices = scan.get('devices', [])
    counts = scan.get('counts', {})
    findings = build_findings(scan, now)
    gaps = coverage_gaps(scan)
    stopped = bool((scan.get('coverage') or {}).get('stopped'))
    primary = [d for d in devices if d.get('protocol') in _PRIMARY]
    primary_ips = {d.get('ip') for d in primary}
    service_only = {}
    for d in devices:
        if d.get('protocol') == 'Service' and d.get('ip') not in primary_ips:
            service_only.setdefault(d.get('ip'), d)
    hosts = len({d.get('ip') for d in devices if d.get('ip')})
    flagged = sum(1 for d in primary for p in d.get('objects') or [] if p.get('status'))

    sev_counts = {s: sum(1 for f in findings if f.severity == s) for s in SEVERITIES}
    trends = [(d, t) for d in primary for t in d.get('trend_logs') or []]
    classes = [(d, n) for d in primary for n in d.get('notification_classes') or []]
    schedules = [(d, s) for d in primary for s in d.get('schedules') or []]
    cards = [("Hosts", hosts), ("BACnet/IP", counts.get('bacnet', 0)),
             ("MS/TP", counts.get('mstp', 0)), ("Modbus", counts.get('modbus', 0)),
             ("Service ports", counts.get('services', 0)), ("SNMP", counts.get('snmp', 0)),
             ("APOGEE P2", counts.get('p2', 0)), ("KNXnet/IP", counts.get('knx', 0)),
             ("LonWorks/IP", counts.get('lon', 0)), ("Serial gateways", counts.get('gateways', 0)),
             ("Points", f"{counts.get('points', 0):,}"), ("Flagged points", flagged),
             ("Trend logs", len(trends)), ("Schedules", len(schedules))]
    # A pass that did not run shows a dash, not a 0 that reads as "none here";
    # so do the point counts of a devices-only scan, which reads no points.
    devices_only = ((scan.get('coverage') or {}).get('options') or {}).get('scan_depth') == 'devices'
    unread = {"Points", "Flagged points", "Trend logs", "Schedules"} if devices_only else set()
    cards = [(k, "—" if k in unread or (k in _CARD_PASS and _not_scanned(scan, _CARD_PASS[k]))
              else v)
             for k, v in cards]
    cards_html = "".join(f'<div class="card"><b>{_e(v)}</b><span>{_e(k)}</span></div>'
                         for k, v in cards)

    coverage_html = ""
    cov = scan.get('coverage') or {}
    port = cov.get('bacnet_port')
    outside = cov.get('outside_targets') or {}
    lines = []
    if stopped:
        lines.append("<b>The scan was stopped before it finished.</b> "
                     "Everything below is partial.")
    if gaps:
        lines.append("Not scanned: " + "; ".join(f"{_e(label)} ({_e(why)})"
                                                for label, why in gaps) + ".")
    unread = [d.get('ip') for d in scan.get('devices') or [] if d.get('unread')]
    if unread:
        shown = ", ".join(_e(ip) for ip in unread[:8]) + (f" and {len(unread) - 8} more"
                                                          if len(unread) > 8 else "")
        lines.append(f"{len(unread)} device(s) left reads unanswered even when asked again, "
                     f"so some of their objects, points or details are missing: {shown}. "
                     f"See Controllers that drop requests.")
    cut = [d.get('ip') for d in scan.get('devices') or [] if d.get('cut_short')]
    if cut:
        shown = ", ".join(_e(ip) for ip in cut[:8]) + (f" and {len(cut) - 8} more"
                                                       if len(cut) > 8 else "")
        lines.append(f"{len(cut)} device(s) reached the per-device time limit and are partial: "
                     f"{shown}. Raise the limit (Advanced, or --device-time-limit) to read "
                     f"them in full.")
    if devices_only:
        lines.append("Devices-only scan: each device's identity was read; no points, alarms, "
                     "trend logs, schedules or Modbus registers. Findings about points cannot "
                     "appear here; run a quick or normal scan for those.")
    if isinstance(port, int) and port != 47808:
        lines.append(f"BACnet ran on UDP port {port}: other BACnet software on the scanning PC "
                     f"had 47808. Devices still answered requests, but broadcasts sent to "
                     f"47808 (I-Am replies from some devices, routers' network announcements) "
                     f"did not reach the scanner, so devices and MS/TP networks may be missing. "
                     f"Close that software and scan again for a complete picture.")
    if outside:
        total = sum(outside.values())
        nets = sorted(outside.items(), key=lambda kv: -kv[1])
        lines.append(f"{total} device(s) answered from outside the targets and were not "
                     f"scanned: " + ", ".join(f"{_e(n)} ({c})" for n, c in nets[:8])
                     + (f" and {len(nets) - 8} more" if len(nets) > 8 else "")
                     + ". Add those subnets to the targets to include them.")
    remote = cov.get('remote_mstp')
    if isinstance(remote, dict):
        where = ", ".join(_e(s) for s in remote.get('subnets') or []) or "another subnet"
        bbmd = remote.get('bbmd')
        how = (f"register with the BBMD at {_e(bbmd)} (BBMD in Advanced settings, or "
               f"--bbmd {_e(bbmd)})" if bbmd else
               "register with a BBMD on that subnet (BBMD in Advanced settings, or --bbmd)")
        nets = remote.get('networks') or []
        if nets:
            lines.append(f"MS/TP network(s) {_e(', '.join(str(n) for n in nets))} behind "
                         f"routers on {where} did not answer: their devices broadcast their "
                         f"I-Am on that subnet, which the scanner was not on. To list them, "
                         f"{how}, or turn on the MS/TP address probe.")
        else:
            lines.append(f"BACnet devices on {where} answered only when asked directly: the "
                         f"scanner was on another subnet, where routers' network "
                         f"announcements and MS/TP devices' I-Am broadcasts do not arrive. Any "
                         f"MS/TP devices behind routers there are not in this report. To "
                         f"include them, {how}, or scan from that subnet.")
    if lines:
        coverage_html = f'<div class="coverage">{"<br>".join(lines)}</div>'

    parts = []
    if findings:
        for f in findings:
            parts.append(
                f'<div class="finding {f.severity}"><h3><span class="sev">{f.severity}</span>'
                f'{_e(f.title)} <span class="meta">({len(f.rows)})</span></h3>'
                f'<p>{_e(f.why)}</p>{_table(f.columns, f.rows)}</div>')
    elif gaps or stopped:
        parts.append('<p class="none">Nothing to report from what was scanned. '
                     'Some of the network was not scanned (above).</p>')
    else:
        parts.append('<p class="none">Nothing to report.</p>')
    findings_html = "".join(parts)
    meta_gap = _metadata_gap(scan)
    services_gap = _not_scanned(scan, 'services')

    inv_rows = []
    for d in sorted(primary, key=lambda d: (_ip_key(d.get('ip')), str(d.get('instance')))):
        props = d.get('properties') or {}
        ident = d.get('instance') if str(d.get('protocol', '')).startswith('BACnet') \
            else (f"unit {d.get('unit_id')}" if d.get('protocol') == 'Modbus TCP'
                  else (f"TCP {d.get('port')}" if d.get('protocol') == 'APOGEE P2'
                        else (f"KNX {d.get('knx_address')}" if d.get('protocol') == 'KNXnet/IP'
                              else (f"UDP {d.get('port')}" if d.get('protocol') in ('LonWorks/IP', 'Moxa')
                                    else ''))))
        if d.get('source_network'):
            ident = f"{ident} (MS/TP {d.get('source_network')}:{d.get('source_address')})"
        flags = d.get('point_flags') or {}
        inv_rows.append([
            d.get('ip'), d.get('protocol'), ident, props.get('object_name') or d.get('name', ''),
            shown_model(d) or d.get('identified_model') or d.get('product') or '',
            d.get('vendor_name') or d.get('vendor') or '',
            props.get('firmware_revision', ''), props.get('location', ''),
            len(d.get('objects') or []) or '',
            ", ".join(f"{n} {k}" for k, n in flags.items()),
        ])
    for ip, d in sorted(service_only.items(), key=lambda kv: _ip_key(kv[0])):
        inv_rows.append([ip, "Services only", '', '', d.get('identified_model') or d.get('title') or '',
                         d.get('vendor', ''), '', '', '', ''])

    trend_rows = [[d.get('ip'), _label(d), t.get('name', ''), "; ".join(t.get('logs') or []),
                   trend_interval(t), trend_records(t), trend_state(t)]
                  for d, t in sorted(trends, key=lambda dt: (_ip_key(dt[0].get('ip')),
                                                             dt[1].get('instance') or 0))]
    sched_rows = [[d.get('ip'), _label(d), f"{s.get('type')} {s.get('instance')}",
                   s.get('name', ''), "; ".join(s.get('controls') or []),
                   week_summary(s.get('weekly')), s.get('default', ''),
                   s.get('present_value', '')]
                  for d, s in sorted(schedules, key=lambda ds: (_ip_key(ds[0].get('ip')),
                                                                ds[1].get('type', ''),
                                                                ds[1].get('instance') or 0))]

    alarm_rows = [[d.get('ip'), _label(d), str(n.get('number', '')), n.get('name', ''),
                   "; ".join(recipient_summary(r) for r in n['recipients'])
                   if n.get('recipients') else ("none" if n.get('recipients') == [] else "not read"),
                   " / ".join(str(v) for v in (n.get('priority') or {}).values()),
                   ", ".join(n.get('ack_required') or [])]
                  for d, n in sorted(classes, key=lambda dn: (_ip_key(dn[0].get('ip')),
                                                              dn[1].get('instance') or 0))]

    svc_rows = [[d.get('ip'), d.get('port'), d.get('service', ''), d.get('vendor', ''),
                 d.get('title') or d.get('product') or '', d.get('tls_summary', '')]
                for d in sorted((d for d in devices if d.get('protocol') == 'Service'),
                                key=lambda d: (_ip_key(d.get('ip')), d.get('port') or 0))]

    targets = ", ".join(scan.get('targets') or []) or "not recorded"
    try:
        scanned = datetime.fromisoformat(scan.get('scan_time', '')).strftime('%Y-%m-%d %H:%M')
    except (TypeError, ValueError):
        scanned = scan.get('scan_time', 'unknown')
    summary = ", ".join(f"{n} {s}" for s, n in sev_counts.items() if n) or "no findings"

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>BAS network survey — {_e(targets)}</title>
<style>{_CSS}</style>
</head>
<body>
<main>
<h1>Building automation network survey</h1>
<p class="meta">Targets <span class="mono">{_e(targets)}</span> · scanned {_e(scanned)}
 · {_e(round(scan.get('elapsed_seconds', 0) or 0, 1))} s · findings: {_e(summary)}</p>
{coverage_html}
<div class="cards">{cards_html}</div>

<h2>Findings</h2>
{findings_html}

<h2>Device inventory</h2>
{_table(["Address", "Protocol", "ID", "Name", "Model", "Vendor", "Firmware", "Location",
         "Points", "Flagged"], inv_rows)}

<h2>Trend logs</h2>
{_gap_note(meta_gap) if meta_gap and not trend_rows else
 _table(["Address", "Device", "Trend log", "Logs", "Interval", "Records", "State"], trend_rows)}

<h2>Schedules and calendars</h2>
{_gap_note(meta_gap) if meta_gap and not sched_rows else
 _table(["Address", "Device", "Object", "Name", "Controls", "Weekly programme", "Default",
         "Now"], sched_rows)}

<h2>Alarm routing</h2>
{_gap_note(meta_gap) if meta_gap and not alarm_rows else
 _table(["Address", "Device", "Class", "Name", "Recipients",
         "Priority (offnormal / fault / normal)", "Acknowledge"], alarm_rows)}

<h2>Open service ports</h2>
{_gap_note(services_gap) if services_gap and not svc_rows else
 _table(["Address", "Port", "Service", "Vendor", "Title / product", "TLS certificate"], svc_rows)}

<footer>
Generated {_e(now.astimezone().strftime('%Y-%m-%d %H:%M'))} by HVAC Network Scanner
{_e(__version__)} ({_e(scan.get('scanner', ''))} produced the scan). The scan reads; it does not
change settings. {_e(_footer_scope(scan))}
</footer>
</main>
</body>
</html>
"""


def findings_table(findings: list[Finding]) -> list[list[str]]:
    """Every finding row as [severity, finding, item, details]: the item is
    the row's first cell (usually an address) and the details its other
    cells, each with its column name."""
    out = []
    for f in findings:
        for row in f.rows:
            cells = [str(c) if c is not None else '' for c in row]
            details = "; ".join(f"{col}: {val}" for col, val in zip(f.columns[1:], cells[1:])
                                if val)
            out.append([f.severity, f.title, cells[0] if cells else '', details])
    return out


def write_findings(scan: dict[str, Any], path: str, now: Optional[datetime] = None) -> None:
    """The findings of `scan` as CSV (one row per finding row: Severity,
    Finding, Item, Details), or as JSON when `path` ends in .json (each
    finding with its explanation, columns and rows)."""
    findings = build_findings(scan, now)
    if str(path).lower().endswith('.json'):
        from .engine import write_json_atomic
        write_json_atomic(path, {
            'scan_time': scan.get('scan_time'), 'targets': scan.get('targets'),
            'findings': [{'severity': f.severity, 'title': f.title, 'why': f.why,
                          'columns': f.columns, 'rows': f.rows} for f in findings]})
        return
    from .engine import _SafeCsvWriter
    with open(path, 'w', newline='', encoding='utf-8-sig') as fh:
        writer = _SafeCsvWriter(fh)
        writer.writerow(['Severity', 'Finding', 'Item', 'Details'])
        for row in findings_table(findings):
            writer.writerow(row)


def write_html(scan: dict[str, Any], path: str) -> None:
    with open(path, 'w', encoding='utf-8') as f:
        f.write(render_html(scan))


def scan_shape_problem(scan: Any) -> Optional[str]:
    """Why `scan` isn't something the renderer can take, or None.

    Checks the shapes the report relies on. A malformed file used to end in a
    traceback deep in the renderer (audit 2026-11-14, finding 6); the tool's
    own exports always pass.
    """
    def number(v) -> bool:
        return isinstance(v, (int, float)) and not isinstance(v, bool)

    if not isinstance(scan, dict) or 'devices' not in scan:
        return "no 'devices' list"
    if not isinstance(scan['devices'], list):
        return "'devices' is not a list"
    if any(not isinstance(d, dict) for d in scan['devices']):
        return "'devices' holds something other than objects"
    if 'elapsed_seconds' in scan and not number(scan['elapsed_seconds']):
        return "'elapsed_seconds' is not a number"
    targets = scan.get('targets')
    if targets is not None and not (isinstance(targets, list)
                                    and all(isinstance(t, str) for t in targets)):
        return "'targets' is not a list of strings"
    counts = scan.get('counts')
    if counts is not None and not (isinstance(counts, dict)
                                   and all(number(v) for v in counts.values())):
        return "'counts' is not a set of numbers"
    cov = scan.get('coverage')
    if cov is not None:
        if not isinstance(cov, dict):
            return "'coverage' is not an object"
        outside = cov.get('outside_targets')
        if outside is not None and not (isinstance(outside, dict)
                                        and all(number(v) for v in outside.values())):
            return "'coverage.outside_targets' is not a set of numbers"
        for key in ('passes', 'options', 'seconds'):
            if cov.get(key) is not None and not isinstance(cov[key], dict):
                return f"'coverage.{key}' is not an object"
        if cov.get('remote_mstp') is not None and not isinstance(cov['remote_mstp'], dict):
            return "'coverage.remote_mstp' is not an object"
    return None


def main(argv: Optional[list[str]] = None) -> int:
    p = argparse.ArgumentParser(
        prog="python -m hvac_scanner.report",
        description="Build the HTML survey report from a saved scan (JSON export).")
    p.add_argument("scan", help="scan JSON written by --json or the GUI's export")
    p.add_argument("-o", "--output", help="HTML file to write (default: next to the JSON)")
    args = p.parse_args(argv)
    try:
        with open(args.scan, encoding='utf-8') as f:
            scan = json.load(f)
    except (OSError, ValueError) as e:
        print(f"ERROR: could not read {args.scan}: {e}", file=sys.stderr)
        return 1
    problem = scan_shape_problem(scan)
    if problem:
        print(f"ERROR: {args.scan} is not a scan export: {problem}", file=sys.stderr)
        return 1
    # Path.with_suffix, not rsplit('.'): a folder with a dot in its name
    # (C:\Users\j.smith\scans\site) used to become C:\Users\j.html.
    out = args.output or str(Path(args.scan).with_suffix(".html"))
    try:
        write_html(scan, out)
    except OSError as e:
        print(f"ERROR: could not write {out}: {e}", file=sys.stderr)
        return 1
    except (TypeError, ValueError, AttributeError, KeyError) as e:
        # A field of an unexpected type deeper than the checks above.
        print(f"ERROR: could not build a report from {args.scan}: "
              f"{type(e).__name__}: {e}", file=sys.stderr)
        return 1
    print(f"Wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
