"""Compare a scan against an earlier baseline.

The scanner has produced JSON since v2 and the CLI has been schedulable since
then, but nothing consumed the output. A nightly scan that nobody reads is
just disk usage; the useful question is not "what is on the network" but
"what changed since last time".

What counts as a device identity
--------------------------------
IP addresses move. A BACnet device instance does not — it is configured in the
controller and survives a DHCP lease change, so a device that reappears on a
new address is a *changed* device, not one removal plus one addition. BACnet
devices are therefore keyed on their instance number, and everything else
(Modbus units, bare service ports, SNMP hosts) on address and port, which is
the only stable identity those protocols offer.

An instance number is meant to be unique on a BACnet network, but duplicates
happen (two MS/TP trunks configured alike, or several buildings scanned
together). Keyed on the number alone they collapsed into one entry whose
address and name flipped between runs, so an instance seen more than once in
either scan is keyed on instance@address (with the MS/TP network and MAC), and
the duplicates are listed.

What counts as a change
-----------------------
Only fields that mean something to whoever reads the report: model, vendor,
firmware and application-software revision, the device's own object name, and
how many objects it exposes. Present values are deliberately excluded — a
temperature reading differs on every scan and would bury the signal.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Optional

from .fingerprint import shown_model

# Device fields worth reporting a change on, in report order.
# (path, human label) where path is either a top-level key or 'properties.<k>'.
_TRACKED_FIELDS: list[tuple[str, str]] = [
    ('properties.object_name', 'name'),
    ('properties.model_name', 'model'),
    ('vendor_name', 'vendor'),
    ('properties.firmware_revision', 'firmware'),
    ('properties.application_software_version', 'app software'),
    ('ip', 'address'),
    ('object_count', 'object count'),
    # Raised by the controller whenever its program or database changes.
    ('properties.database_revision', 'database revision'),
]

# Options that change how many objects a scan reads from a device. Object
# counts from scans that differ in any of them are not compared: a "normal"
# baseline against a "quick" scan reported every controller as changed.
_DEPTH_OPTIONS = ('scan_depth', 'max_objects_per_device', 'deep_scan')


def _depth(scan: dict[str, Any]) -> Optional[tuple]:
    options = (scan.get('coverage') or {}).get('options')
    if not isinstance(options, dict):
        return None                       # an export older than 2.5: assume alike
    return tuple(options.get(k) for k in _DEPTH_OPTIONS)


def _counts_comparable(baseline: dict[str, Any], current: dict[str, Any]) -> bool:
    a, b = _depth(baseline), _depth(current)
    return a is None or b is None or a == b


@dataclass
class FieldChange:
    field: str
    before: Any
    after: Any

    def __str__(self) -> str:
        return f"{self.field}: {self.before!r} -> {self.after!r}"


@dataclass
class DeviceDiff:
    key: str
    label: str
    changes: list[FieldChange] = field(default_factory=list)


@dataclass
class ScanDiff:
    baseline_time: str = ''
    current_time: str = ''
    added: list[dict[str, Any]] = field(default_factory=list)
    removed: list[dict[str, Any]] = field(default_factory=list)
    changed: list[DeviceDiff] = field(default_factory=list)
    unchanged: int = 0
    # BACnet instances that more than one device answers to, in this scan.
    duplicates: dict[str, list[str]] = field(default_factory=dict)
    # Baseline devices of a protocol whose pass did not run in this scan,
    # by why ("BACnet skipped: ..."). They are neither gone nor present.
    not_compared: dict[str, list[dict[str, Any]]] = field(default_factory=dict)

    @property
    def has_changes(self) -> bool:
        return bool(self.added or self.removed or self.changed)

    def to_dict(self) -> dict[str, Any]:
        return {
            'baseline_time': self.baseline_time,
            'current_time': self.current_time,
            'summary': {
                'added': len(self.added),
                'removed': len(self.removed),
                'changed': len(self.changed),
                'unchanged': self.unchanged,
                'not_compared': sum(len(v) for v in self.not_compared.values()),
            },
            'not_compared': {why: [_summarize(d) for d in devs]
                             for why, devs in self.not_compared.items()},
            'added': [_summarize(d) for d in self.added],
            'removed': [_summarize(d) for d in self.removed],
            'changed': [
                {'device': d.label,
                 'changes': [{'field': c.field, 'before': c.before, 'after': c.after}
                             for c in d.changes]}
                for d in self.changed
            ],
            'duplicate_instances': self.duplicates,
        }


# ---------------------------------------------------------------------------
# identity and field access
# ---------------------------------------------------------------------------

def _instance(dev: dict[str, Any]) -> Any:
    if str(dev.get('protocol', '') or '').startswith('BACnet'):
        inst = dev.get('instance')
        if inst not in (None, ''):
            return inst
    return None


def _where(dev: dict[str, Any]) -> str:
    where = str(dev.get('ip', '?'))
    if dev.get('source_network') not in (None, ''):
        where += f"/{dev['source_network']}/{dev.get('source_address', '')}"
    return where


def duplicate_instances(devices: list[dict[str, Any]]) -> dict[str, list[str]]:
    """{instance: [where each device answering to it is]} for every BACnet
    instance more than one device claims."""
    seen: dict[str, list[str]] = {}
    for d in devices:
        inst = _instance(d)
        if inst is not None:
            seen.setdefault(str(inst), []).append(_where(d))
    return {k: v for k, v in seen.items() if len(v) > 1}


def device_key(dev: dict[str, Any], duplicated: "set[str] | frozenset[str]" = frozenset()
               ) -> str:
    """Stable identity for a device across scans.

    BACnet devices key on their instance number: it is configured in the
    controller, so a panel that moves to a new IP is still the same panel and
    should be reported as an address change rather than as a disappearance and
    an unrelated arrival; an instance in `duplicated` adds where the device
    is, since the number alone does not say which one is meant. Everything
    else has no such identifier and keys on address, port and unit.
    """
    proto = str(dev.get('protocol', '') or '')
    instance = _instance(dev)
    if instance is not None:
        if str(instance) in duplicated:
            return f"bacnet:{instance}@{_where(dev)}"
        return f"bacnet:{instance}"
    parts = [proto or '?', str(dev.get('ip', '?'))]
    if dev.get('port') not in (None, ''):
        parts.append(str(dev['port']))
    if dev.get('unit_id') not in (None, ''):
        parts.append(f"unit{dev['unit_id']}")
    return ':'.join(parts)


def _get(dev: dict[str, Any], path: str) -> Any:
    if path == 'object_count':
        objs = dev.get('objects')
        if not isinstance(objs, list) or not objs:
            # Zero means "not enumerated", not "has no objects": every BACnet
            # device holds at least its own Device object, so an empty list is
            # a scan run without --deep, or an enumeration that failed. Diffing
            # it against a real count would report 0 -> 500 on the first deep
            # scan after a shallow one, and 500 -> 0 whenever a device is busy
            # — false alarms that train the reader to ignore the report.
            return None
        return len(objs)
    if path.startswith('properties.'):
        props = dev.get('properties') or {}
        return props.get(path.split('.', 1)[1])
    return dev.get(path)


def _label(dev: dict[str, Any]) -> str:
    name = _get(dev, 'properties.object_name')
    ip = dev.get('ip', '?')
    proto = dev.get('protocol', '?')
    inst = dev.get('instance')
    bits = [str(ip)]
    if inst not in (None, ''):
        bits.append(f"device {inst}")
    if name:
        bits.append(f"{name!r}")
    return f"{proto} {' '.join(bits)}"


def _summarize(dev: dict[str, Any]) -> dict[str, Any]:
    return {
        'label': _label(dev),
        'ip': dev.get('ip'),
        'protocol': dev.get('protocol'),
        'instance': dev.get('instance'),
        'model': shown_model(dev) or dev.get('identified_model'),
        'vendor': dev.get('vendor_name'),
        'object_count': _get(dev, 'object_count'),
    }


# ---------------------------------------------------------------------------
# the diff
# ---------------------------------------------------------------------------

# Which passes find a device of each protocol (coverage.passes keys), and
# what to call them. MS/TP devices need the BACnet pass as well as their own.
_PROTOCOL_PASSES: dict[str, tuple[str, ...]] = {
    'BACnet/IP': ('bacnet',), 'BACnet/MSTP': ('bacnet', 'mstp'),
    'Modbus TCP': ('modbus',), 'APOGEE P2': ('p2',), 'KNXnet/IP': ('knx',),
    'LonWorks/IP': ('lon',), 'Moxa': ('gateways',), 'Service': ('services',),
    'SNMP': ('snmp',),
}
PASS_LABELS = {'all': 'The scan', 'bacnet': 'BACnet', 'mstp': 'MS/TP', 'modbus': 'Modbus',
               'p2': 'APOGEE P2', 'knx': 'KNXnet/IP', 'lon': 'LonWorks/IP',
               'gateways': 'Serial gateways', 'services': 'Services', 'snmp': 'SNMP'}


def pass_gap(key: str, status: str) -> str:
    """'BACnet skipped: the BBMD did not answer', for a pass that didn't scan."""
    return f"{PASS_LABELS.get(key, key)} {status}"


def _unscanned_pass(dev: dict[str, Any], passes: dict[str, Any]) -> Optional[str]:
    """The pass that didn't scan this device's protocol in `passes`, or None.

    An export without coverage (older than 2.5) compares everything, as before.
    """
    if not passes:
        return None
    if 'all' in passes and passes['all'] != 'scanned':
        return 'all'
    for key in _PROTOCOL_PASSES.get(str(dev.get('protocol') or ''), ()):
        status = passes.get(key)
        if status is not None and status != 'scanned':
            return key
    return None


def diff_scans(baseline: dict[str, Any], current: dict[str, Any]) -> ScanDiff:
    """Compare two scan exports (the dicts written by ScanResult.write_json).

    A baseline device of a protocol whose pass did not run in the current
    scan (skipped, failed, stopped, or turned off) is "not compared", not
    "not responding": until 2.16 a BBMD that didn't answer made every BACnet
    device of the site look gone.
    """
    passes = (current.get('coverage') or {}).get('passes')
    passes = passes if isinstance(passes, dict) else {}
    base_passes = (baseline.get('coverage') or {}).get('passes')
    base_passes = base_passes if isinstance(base_passes, dict) else {}
    counts_comparable = _counts_comparable(baseline, current)
    dup_now = duplicate_instances(current.get('devices', []))
    duplicated = set(dup_now) | set(duplicate_instances(baseline.get('devices', [])))
    base_devs = {device_key(d, duplicated): d for d in baseline.get('devices', [])}
    cur_devs = {device_key(d, duplicated): d for d in current.get('devices', [])}

    out = ScanDiff(
        baseline_time=str(baseline.get('scan_time', '')),
        current_time=str(current.get('scan_time', '')),
        duplicates=dup_now,
    )

    for key in cur_devs.keys() - base_devs.keys():
        dev = cur_devs[key]
        # Of a protocol the baseline did not scan: not new, just not seen then.
        gap = _unscanned_pass(dev, base_passes)
        if gap:
            out.not_compared.setdefault(
                f"{pass_gap(gap, str(base_passes[gap]))} in the baseline", []).append(dev)
        else:
            out.added.append(dev)
    for key in base_devs.keys() - cur_devs.keys():
        dev = base_devs[key]
        gap = _unscanned_pass(dev, passes)
        if gap:
            out.not_compared.setdefault(pass_gap(gap, str(passes[gap])), []).append(dev)
        else:
            out.removed.append(dev)

    for key in sorted(base_devs.keys() & cur_devs.keys()):
        before, after = base_devs[key], cur_devs[key]
        changes = []
        for path, label in _TRACKED_FIELDS:
            if path == 'object_count' and not (
                    counts_comparable and not before.get('cut_short')
                    and not after.get('cut_short')
                    and not (before.get('unread') or {}).get('objects')
                    and not (after.get('unread') or {}).get('objects')):
                # Read at another depth, cut short by the time limit, or
                # with objectList entries lost to drops: a different count
                # says nothing about the device.
                continue
            b, a = _get(before, path), _get(after, path)
            # A field absent from one side is not a change — an earlier scan
            # run without --deep has no object count, and reporting that as a
            # drop to zero would cry wolf on every schedule change.
            if b in (None, '') or a in (None, ''):
                continue
            if b != a:
                changes.append(FieldChange(label, b, a))
        if changes:
            out.changed.append(DeviceDiff(key=key, label=_label(after), changes=changes))
        else:
            out.unchanged += 1

    out.added.sort(key=lambda d: str(d.get('ip', '')))
    out.removed.sort(key=lambda d: str(d.get('ip', '')))
    for devs in out.not_compared.values():
        devs.sort(key=lambda d: str(d.get('ip', '')))
    return out


def load_scan(path: str) -> dict[str, Any]:
    with open(path, 'r', encoding='utf-8') as f:
        data = json.load(f)
    if not isinstance(data, dict) or 'devices' not in data:
        raise ValueError(f"{path} does not look like a scan export "
                         f"(no 'devices' key)")
    return data


# ---------------------------------------------------------------------------
# reporting
# ---------------------------------------------------------------------------

def format_text(diff: ScanDiff, show_unchanged: bool = False) -> str:
    """Plain-text report, suitable for a scheduled job to email or log."""
    lines: list[str] = []
    add = lines.append
    add("HVAC Network Scanner — baseline comparison")
    add(f"Baseline: {diff.baseline_time or 'unknown'}")
    add(f"Current:  {diff.current_time or 'unknown'}")
    add("=" * 70)

    dup_lines = []
    if diff.duplicates:
        dup_lines += ["", f"DUPLICATE DEVICE INSTANCES ({len(diff.duplicates)})", "-" * 70]
        dup_lines += [f"  ! device {inst} answers at {', '.join(where)}"
                      for inst, where in sorted(diff.duplicates.items())]

    gap_lines = []
    if diff.not_compared:
        n = sum(len(v) for v in diff.not_compared.values())
        gap_lines += ["", f"NOT COMPARED ({n})", "-" * 70]
        gap_lines += [f"  ? {why}: {len(devs)} device(s) not compared"
                      for why, devs in diff.not_compared.items()]

    if not diff.has_changes:
        add("")
        add(f"No changes. {diff.unchanged} device(s) match the baseline.")
        lines += gap_lines + dup_lines
        return "\n".join(lines) + "\n"

    if diff.added:
        add("")
        add(f"NEW ({len(diff.added)})")
        add("-" * 70)
        for dev in diff.added:
            s = _summarize(dev)
            add(f"  + {s['label']}")
            detail = [x for x in (s['vendor'], s['model']) if x]
            if detail:
                add(f"      {' / '.join(str(d) for d in detail)}")
            if s['object_count']:
                add(f"      {s['object_count']} object(s)")

    if diff.removed:
        add("")
        add(f"NOT RESPONDING ({len(diff.removed)})")
        add("-" * 70)
        for dev in diff.removed:
            s = _summarize(dev)
            add(f"  - {s['label']}")
            detail = [x for x in (s['vendor'], s['model']) if x]
            if detail:
                add(f"      {' / '.join(str(d) for d in detail)}")

    if diff.changed:
        add("")
        add(f"CHANGED ({len(diff.changed)})")
        add("-" * 70)
        for d in diff.changed:
            add(f"  ~ {d.label}")
            for c in d.changes:
                add(f"      {c}")

    lines += gap_lines + dup_lines
    add("")
    add("=" * 70)
    skipped = sum(len(v) for v in diff.not_compared.values())
    add(f"{len(diff.added)} new, {len(diff.removed)} not responding, "
        f"{len(diff.changed)} changed, {diff.unchanged} unchanged"
        + (f", {skipped} not compared" if skipped else ""))
    if show_unchanged:
        add("(unchanged devices omitted from the detail above)")
    return "\n".join(lines) + "\n"


def write_text(diff: ScanDiff, path: str) -> None:
    with open(path, 'w', encoding='utf-8') as f:
        f.write(format_text(diff))


def write_json(diff: ScanDiff, path: str) -> None:
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(diff.to_dict(), f, indent=2, default=str)
