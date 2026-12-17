"""2.18: fixes from a site scan (2026-12-17). Loopback and stubs only."""
import json
import sys
from pathlib import Path

import pytest

from hvac_scanner import advisories, bacnet
from hvac_scanner.constants import PROP_IDS
from hvac_scanner.diff import diff_scans
from hvac_scanner.engine import ScanEngine, ScanOptions, unread_summary
from hvac_scanner.fingerprint import fingerprint_device, shown_model
from hvac_scanner.report import build_findings, clock_difference, render_html

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import advisory_watch as watch  # noqa: E402


def _findings(devices):
    return {f.title: f for f in build_findings({'devices': devices})}


# -- reads a lossy controller left unanswered ----------------------------------------

def _rpm_stub(client, answers):
    """client.read_property_multiple answering from `answers`, one per call:
    None = no reply at all, {} = refused, a dict = the values."""
    calls = []

    def rpm(ip, obj_type, inst, props, dnet=None, dadr=None):
        calls.append(list(props))
        got = answers[min(len(calls), len(answers)) - 1]
        client._local.unanswered = got is None
        return got or {}
    client.read_property_multiple = rpm
    return calls


def _rp_stub(client, values, silent=()):
    """client.read_property: `values` by name; names in `silent` never answer."""
    asked = []

    def rp(ip, obj_type, inst, name, dnet=None, dadr=None, **kw):
        asked.append(name)
        client._local.unanswered = name in silent
        return values.get(name)
    client.read_property = rp
    return asked


def test_the_status_read_is_asked_again_when_its_batch_is_lost():
    """A controller dropping half its requests lost its clock, serial number,
    database revision and last restart with one datagram."""
    c = bacnet.BACnetClient(timeout=0.2)
    c._rpm_answered.add(('192.0.2.84', None, 'None'))
    calls = _rpm_stub(c, [None, {PROP_IDS['serialNumber']: 'SN-1',
                                 PROP_IDS['systemStatus']: 0}])
    got = c.read_device_status('192.0.2.84', 4004)
    assert len(calls) == 2
    assert got == {'serialNumber': 'SN-1', 'systemStatus': 0}
    assert c.take_lost_reads() == []


def test_a_device_that_never_answered_a_batch_is_not_asked_twice():
    c = bacnet.BACnetClient(timeout=0.2)
    calls = _rpm_stub(c, [None])
    _rp_stub(c, {'systemStatus': 0, 'localDate': (2026, 12, 17, 4), 'localTime': (12, 0, 0, 0)})
    got = c.read_device_status('192.0.2.9', 9)
    assert len(calls) == 1 and set(got) == {'systemStatus', 'localDate', 'localTime'}
    assert c.take_lost_reads() == []          # never asked for the rest: not lost


def test_a_status_batch_lost_twice_says_what_it_cost():
    c = bacnet.BACnetClient(timeout=0.2)
    c._rpm_answered.add(('192.0.2.89', None, 'None'))
    _rpm_stub(c, [None, None])
    _rp_stub(c, {'systemStatus': 0}, silent={'localDate', 'localTime'})
    got = c.read_device_status('192.0.2.89', 4009)
    assert got == {'systemStatus': 0}
    lost = [n for _t, n in c.take_lost_reads()]
    assert set(lost) == {'localDate', 'localTime', 'databaseRevision', 'serialNumber',
                         'utcOffset', 'daylightSavingsStatus', 'lastRestartReason'}
    assert c.take_lost_reads() == []          # taken once


def test_read_each_notes_reads_lost_twice_but_not_ones_refused():
    c = bacnet.BACnetClient(timeout=0.2)
    asked = _rp_stub(c, {'objectName': 'VAV-1'}, silent={'location'})
    got = c._read_each('192.0.2.5', 'Device', 5, ['objectName', 'location', 'description'])
    assert got == {'objectName': 'VAV-1'}
    assert asked.count('location') == 2 and asked.count('description') == 1
    assert c.take_lost_reads() == [('Device', 'location')]


class _StubClient:
    """What _deep_read_device asks of a client, answered from memory."""

    def __init__(self, n=20, lose=(), lose_twice=(), empty_points=(), lost_props=()):
        self.n, self.lose, self.lose_twice = n, set(lose), set(lose_twice)
        self.empty_points, self.lost_props = set(empty_points), list(lost_props)
        self.list_calls: list[list[int]] = []
        self._lost: list = [('Device', 'stale')]          # from before this device

    def take_lost_reads(self):
        out, self._lost = self._lost, []
        return out

    def read_device_info(self, ip, inst, **kw):
        return {'object_name': 'VAV-7', 'model_name': 'DXR2.E12P-1',
                'vendor_name': 'Siemens Schweiz'}

    def read_device_status(self, ip, inst, **kw):
        self._lost += [('Device', n) for n in self.lost_props]
        return {}

    def read_object_list_count(self, ip, inst, **kw):
        return self.n

    def read_object_list_entries_indexed(self, ip, inst, indices, **kw):
        self.list_calls.append(list(indices))
        first = len(self.list_calls) == 1
        return [(i, ('Analog Value', i)) for i in indices
                if i not in self.lose_twice and not (first and i in self.lose)]

    def read_points_batched(self, ip, inst, wanted, **kw):
        return [(t, i, {} if i in self.empty_points else {'objectName': f'AV {i}',
                                                          'presentValue': 1.0})
                for t, i, _p in wanted]

    def request_counts(self, ip):
        return (10, 0)

    def lost_wait(self, ip):
        return 0.0


def _deep(client):
    lines = []
    eng = ScanEngine(ScanOptions(networks=["192.0.2.81"], read_metadata=False),
                     callback=lines.append)
    dev = {'ip': '192.0.2.81', 'instance': 4001, 'protocol': 'BACnet/IP', 'max_apdu': 1476,
           'vendor_name': 'Siemens Schweiz'}
    eng._deep_read(client, dev)
    return dev, lines


def test_objectlist_entries_lost_on_the_way_are_asked_for_again():
    """A controller listed one loop fewer than its three identical neighbours."""
    client = _StubClient(n=20, lose={5, 17})
    dev, lines = _deep(client)
    assert client.list_calls[1] == [5, 17]
    assert [o['instance'] for o in dev['objects']] == list(range(1, 21))   # in order
    assert 'unread' not in dev
    assert any("Asked again for 2 objectList entries that did not read; 2 came back" in l
               for l in lines)


def test_what_never_came_back_is_kept_with_the_device_and_reported():
    client = _StubClient(n=20, lose_twice={5}, empty_points={9},
                         lost_props=['localDate', 'localTime', 'serialNumber'])
    dev, lines = _deep(client)
    assert dev['unread'] == {'properties': ['clock', 'serial number'], 'objects': 1,
                             'points': 1}
    assert unread_summary(dev['unread']) == "1 object, 1 point; clock, serial number"
    footer = next(l for l in lines if l.startswith("    Took "))
    assert "Not read even when asked again: 1 object, 1 point; clock, serial number" in footer
    # Fewer than 5% of requests went unanswered, but something is missing: listed.
    f = _findings([dev])["Controllers that drop requests"]
    assert f.columns == ["Address", "Device", "Unanswered", "Not read", "Scan took"]
    assert f.rows[0][3] == "1 object, 1 point; clock, serial number"
    page = render_html({'devices': [dev], 'coverage': {'stopped': False, 'passes': {},
                                                       'options': {}}})
    assert "1 device(s) left reads unanswered even when asked again" in page


def test_a_device_that_answers_no_point_is_not_called_lossy():
    client = _StubClient(n=3, empty_points={1, 2, 3})
    dev, _ = _deep(client)
    assert 'unread' not in dev


def test_object_counts_with_lost_entries_are_not_compared():
    base = {'devices': [{'protocol': 'BACnet/IP', 'ip': '192.0.2.81', 'instance': 4001,
                         'objects': [{}] * 159}]}
    cur = {'devices': [{'protocol': 'BACnet/IP', 'ip': '192.0.2.81', 'instance': 4001,
                        'objects': [{}] * 158, 'unread': {'objects': 1}}]}
    assert not diff_scans(base, cur).changed


def test_unread_summary_reads_back_what_a_scan_saved():
    assert unread_summary(None) == "" and unread_summary({}) == ""
    assert unread_summary({'objects': 2}) == "2 objects"
    assert unread_summary({'properties': ['clock']}) == "clock"
    assert unread_summary({'objects': 'x', 'points': -1}) == ""     # a hand-edited file


# -- findings tables a person can read ----------------------------------------------------

def _dev(ip, name, model='Tracer SC+', objects=(), **kw):
    return {'protocol': 'BACnet/IP', 'ip': ip, 'instance': int(ip.split('.')[-1]),
            'properties': {'object_name': name, 'model_name': model}, 'objects': list(objects),
            **kw}


def _pt(i, name, status, otype='Analog Input'):
    return {'type': otype, 'instance': i, 'name': name, 'present_value': '1', 'units': '',
            'status': status}


def test_a_device_with_many_flagged_points_is_one_row_per_status():
    """Two Tracer SC+ and a PXC made the faults table 3,095 rows long."""
    sc = _dev('192.0.2.19', 'SC-1', objects=[
        *(_pt(i, f'Cooling Capacity Status|dac-{i}', 'in-alarm, fault (unreliable other)')
          for i in range(12)),
        *(_pt(100 + i, f'Duct Static Pressure|dac-{i}', 'in-alarm, fault (over range)')
          for i in range(3))])
    few = _dev('192.0.2.20', 'SC-2', objects=[_pt(1, 'Space Temperature', 'fault')])
    f = _findings([sc, few])["Points in alarm or fault"]
    assert f.rows == [
        ['192.0.2.19', 'SC-1 · Tracer SC+', '12 points',
         'e.g. Cooling Capacity Status|dac-0, Cooling Capacity Status|dac-1, '
         'Cooling Capacity Status|dac-2 and 9 more', '', 'in-alarm, fault (unreliable other)'],
        ['192.0.2.19', 'SC-1 · Tracer SC+', '3 points',
         'e.g. Duct Static Pressure|dac-0, Duct Static Pressure|dac-1, '
         'Duct Static Pressure|dac-2', '', 'in-alarm, fault (over range)'],
        ['192.0.2.20', 'SC-2 · Tracer SC+', 'Analog Input 1', 'Space Temperature', '1', 'fault']]
    assert "the BACnet Points tab lists every one" in f.why


def test_points_named_by_their_controllers_path_group_across_controllers():
    """Each DXR2's loops carry its room in their name, so 73 controllers with
    the same faulted loop made 73 rows."""
    rooms = [_dev(f'192.0.2.{n}', f'VAV_{n}', model='DXR2.E12P-1', objects=[
        _pt(42, f"B_01'Flr_02'R_RM201_VAV_{n}'RHvacCoo'TCtlH'RfrTRCtrH", 'fault', 'Loop')])
        for n in (81, 82, 83)]
    (row,) = _findings(rooms)["Points in alarm or fault"].rows
    assert row[1] == 'DXR2.E12P-1 (3 devices)' and row[2] == 'Loop 42'
    assert row[3] == "…'RHvacCoo'TCtlH'RfrTRCtrH"


def test_a_device_with_many_idle_trend_logs_is_one_row():
    """784 disabled trend logs on two panels, one row each."""
    tls = [{'name': f'TL {i}', 'logs': [f'device {i} MSV 17'],
            'enabled': False, 'records': 1, 'buffer_size': 50} for i in range(12)]
    tls.append({'name': 'OA TEMP', 'logs': ['x'], 'enabled': True, 'records': 5,
                'buffer_size': 50, 'interval_s': 900, 'logging_type': 'polled'})
    pxc = _dev('192.0.2.100', 'PXC-106', model='Siemens BACnet Field Panel',
               trend_logs=tls, properties={'object_name': 'PXC-106',
                                           'model_name': 'Siemens BACnet Field Panel',
                                           'firmware_revision': 'PXME V3.5.5 BACnet 4.3g'})
    (row,) = _findings([pxc])["Trend logs not recording"].rows
    assert row[:3] == ['192.0.2.100', 'PXC-106 · PXC Modular', '12 of its 13 trend logs']
    assert row[3].startswith('e.g. TL 0') and row[4] == 'disabled'


def test_alarm_recipients_missing_are_one_row_per_device_and_recipient():
    ncs = [{'number': i, 'name': f'NC_PRI{i}', 'recipients': [{'device': 100000}]}
           for i in range(7)]
    pxc = _dev('192.0.2.194', 'PXC-103', notification_classes=ncs)
    (row,) = _findings([pxc])["Alarm recipients this scan did not find"].rows
    assert row[2:] == ['0, 1, 2, 3, 4, 5, 6', 'NC_PRI0, NC_PRI1, NC_PRI2 and 4 more',
                       'device 100000']


def test_far_off_clocks_read_in_days_and_years():
    assert clock_difference(-377441017) == "about 12 years slow"    # was 104844 h 43 min
    assert clock_difference(3 * 86400 + 5) == "3 days fast"
    assert clock_difference(-3720) == "1 h 2 min slow"
    vfd = _dev('192.0.2.125', 'Yaskawa VFD', model='HV60U',
               properties={'object_name': 'Yaskawa VFD', 'model_name': 'HV60U',
                           'local_time': '2015-01-01 00:00:00', 'clock_offset_s': -377441017})
    (row,) = _findings([vfd])["Controller clocks more than five minutes off"].rows
    assert row[3] == "about 12 years slow: likely never set"


def test_shared_instance_numbers_are_one_finding():
    """2.17 added "Device instance numbers used more than once" and kept the
    older "Duplicate BACnet device instances": the same rows twice."""
    devs = [{'protocol': 'BACnet/IP', 'ip': '192.0.2.10', 'instance': 7},
            {'protocol': 'BACnet/IP', 'ip': '192.0.2.11', 'instance': 7}]
    titles = [f.title for f in build_findings({'devices': devs})]
    assert titles.count("Device instance numbers used more than once") == 1
    assert "Duplicate BACnet device instances" not in titles


# -- a fix named as a service pack --------------------------------------------------------

@pytest.mark.parametrize("bound,past", [
    ("5.5 SP3", "5.51"), ("v4.4_SP7", "4.41"), ("V5.50 SP 3", "5.51"), ("4.4 sp7", "4.41"),
    ("6.30.016", ""), ("3.5.7", ""), ("all versions", ""),
])
def test_the_version_past_a_service_pack(bound, past):
    assert watch.past_service_pack(bound) == past


def _sc_plus(reported):
    return {'protocol': 'BACnet/IP', 'ip': '192.0.2.19', 'vendor_name': 'The Trane Company',
            'properties': {'model_name': 'Tracer SC+', 'application_software_version': reported}}


def test_a_tracer_sc_plus_past_the_service_pack_is_not_listed():
    """ICSA-21-266-02: affected before 5.5 SP3. v5.70.1731 was 'check by hand'."""
    t = advisories.bundled()
    ids = lambda r: {m['advisory'].id: m['status'] for m in advisories.for_device(_sc_plus(r), t)}
    assert "ICSA-21-266-02" not in ids("v5.70.1731 (release)")
    assert ids("v5.50.1200 (release)")["ICSA-21-266-02"] == "check"    # 5.5 itself: can't tell
    assert ids("v5.40.0900 (release)")["ICSA-21-266-02"] == "check"


def test_the_service_pack_entry_comes_from_cisas_data_as_built():
    doc = {"document": {"tracking": {"id": "ICSA-21-266-02", "version": "1",
                                     "initial_release_date": "2021-09-23T00:00:00Z"},
                        "title": "Trane Tracer"},
           "product_tree": {"branches": [{"category": "vendor", "name": "Trane", "branches": [
               {"category": "product_name", "name": "Tracer SC+", "branches": [
                   {"category": "product_version_range", "name": "<5.5 SP3",
                    "product": {"product_id": "CSAFPID-1", "name": "Tracer SC+ <5.5 SP3"}}]}]}]},
           "vulnerabilities": [{"cve": "CVE-2021-38450",
                                "product_status": {"known_affected": ["CSAFPID-1"]},
                                "scores": [{"products": ["CSAFPID-1"],
                                            "cvss_v3": {"baseScore": 9.9}}]}]}
    entries, _ = watch.map_advisory(doc)
    sc_plus = [e for e in entries if e["model"] == r"^tracer sc\+$"]
    assert sc_plus and sc_plus[0]["fixed"] is None and sc_plus[0]["past"] == "5.51"


def test_entries_without_a_past_version_sign_as_they_are_written():
    """An empty `past` on every entry would make the signed copy differ from
    the file, and the daily job would sign a new list every day."""
    obj = json.loads((ROOT / "hvac_scanner" / "advisories.json").read_text(encoding="utf-8"))
    again = advisories.table_to_dict(advisories.parse_table(obj))
    assert advisories.canonical(again) == advisories.canonical(obj)
    assert sum(1 for e in obj["advisories"] if "past" in e) == 3


def test_a_bad_past_version_is_refused():
    obj = json.loads((ROOT / "hvac_scanner" / "advisories.json").read_text(encoding="utf-8"))
    obj["advisories"][0]["past"] = "5.5 SP3"
    with pytest.raises(advisories.AdvisoryDataError):
        advisories.parse_table(obj)


# -- APOGEE PXC panels by their firmware ---------------------------------------------------

@pytest.mark.parametrize("firmware,shown", [
    ("PXME V3.5.5 BACnet 4.3g", "PXC Modular"), ("EPXC V3.5.2 BACnet 4.3g", "PXC Compact"),
    ("", "Siemens BACnet Field Panel"), ("V3.5.5", "Siemens BACnet Field Panel"),
])
def test_pxc_panels_are_named_by_their_firmware(firmware, shown):
    dev = {'protocol': 'BACnet/IP', 'ip': '192.0.2.194', 'instance': 3000, 'vendor_id': 7,
           'vendor_name': 'Siemens Schweiz',
           'properties': {'model_name': 'Siemens BACnet Field Panel',
                          'firmware_revision': firmware}}
    assert shown_model(dev) == shown
    assert fingerprint_device(dev)['model'] == shown


def test_a_renamed_pxc_still_matches_its_advisories():
    dev = {'protocol': 'BACnet/IP', 'ip': '192.0.2.194', 'vendor_name': 'Siemens Schweiz',
           'properties': {'model_name': 'Siemens BACnet Field Panel',
                          'firmware_revision': 'PXME V3.5.2 BACnet 4.3g'}}
    (row,) = _findings([dev])["Firmware covered by published security advisories"].rows
    assert row[1] == "PXC Modular" and "ICSA-22-286-12" in row[3]
    assert shown_model({'properties': {'model_name': 'DXR2.E12P-1'}}) == 'DXR2.E12P-1'
