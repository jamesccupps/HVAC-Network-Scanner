"""2.17: fixes and additions from the 2026-12-16 review. Loopback only."""
import json
import socket
import struct
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

import pytest

from hvac_scanner import codec, diff as D, netsweep
from hvac_scanner.constants import BACNET_OBJ_TYPES, PORT_TO_SERVICE
from hvac_scanner.engine import (ScanEngine, ScanOptions, ScanResult, device_status,
                                 status_summary)
from hvac_scanner.fingerprint import fingerprint_device
from hvac_scanner.report import build_findings, clock_difference, findings_table, write_findings
from hvac_scanner.services import HVACServiceScanner, parse_cip_identity

from .mock_device import MockBACnetDevice

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

NET = "127.0.7"


def _titles(scan):
    return [f.title for f in build_findings(scan)]


# -- the device's own model decides what it is ------------------------------------

def test_a_reported_model_gets_no_guessed_login_or_type():
    """A Trane device with a 1,024-byte APDU was a Tracer SC with its password,
    whatever it reported; a Siemens device numbered like 2000 got the PXC one."""
    trane = {'ip': '192.0.2.5', 'protocol': 'BACnet/IP', 'vendor_id': 2, 'instance': 7,
             'max_apdu': 1024, 'properties': {'model_name': 'Symbio 400-500'}}
    fp = fingerprint_device(trane, [])
    assert fp['model'] == 'Symbio 400-500'
    assert fp['device_type'] == 'Field Controller' and fp['default_creds'] == ''
    dxr = {'ip': '192.0.2.6', 'protocol': 'BACnet/IP', 'vendor_id': 7, 'instance': 2000,
           'max_apdu': 1476, 'properties': {'model_name': 'DXR2.E12P-1'}}
    services = [{'ip': '192.0.2.6', 'port': 21, 'protocol': 'Service',
                 'banner': '220 Nucleus FTP Server ready'}]
    fp = fingerprint_device(dxr, services)
    assert 'DXR2' in fp['description'] and fp['default_creds'] == ''


def test_a_device_behind_a_router_gets_neither_its_page_nor_its_login():
    """The address of an MS/TP device is its router's."""
    fec = {'ip': '192.0.2.7', 'protocol': 'BACnet/MSTP', 'vendor_id': 5, 'instance': 500003,
           'source_network': 5, 'source_address': '3', 'properties': {'model_name': 'FEC2611'}}
    router_web = [{'ip': '192.0.2.7', 'port': 80, 'protocol': 'Service', 'title': 'BASRT-B'}]
    fp = fingerprint_device(fec, router_web)
    assert fp['web_url'] == '' and fp['default_creds'] == ''
    assert fp['device_type'] == 'Field Controller'
    no_model = dict(fec, properties={})
    assert fingerprint_device(no_model, router_web)['default_creds'] == ''


def test_modbus_snmp_and_knx_are_named_by_what_they_say():
    mb = {'ip': '192.0.2.8', 'protocol': 'Modbus TCP', 'vendor': 'Schneider Electric',
          'product': 'PM5560', 'product_name': 'PowerLogic PM5560', 'model_name': '',
          'detected_via': 'device_id'}
    assert fingerprint_device(mb, [])['model'] == 'PowerLogic PM5560'
    snmp = {'ip': '192.0.2.9', 'protocol': 'SNMP', 'sys_descr': 'Siemens Ethernet switch'}
    fp = fingerprint_device(snmp, [])
    assert fp['model'] == 'Siemens Ethernet switch' and 'Desigo' not in fp['model']
    knx = {'ip': '192.0.2.10', 'protocol': 'KNXnet/IP', 'name': 'Lighting IP interface',
           'services': [{'family': 'Tunnelling'}]}
    assert fingerprint_device(knx, [])['model'] == ''
    ftp = {'ip': '192.0.2.11', 'protocol': 'Service', 'port': 21,
           'banner': '220 Nucleus FTP Server ready'}
    assert fingerprint_device(ftp, [])['model'].startswith('Likely')


def test_ports_are_named_for_what_they_are():
    assert 'print' in PORT_TO_SERVICE[(9100, 'tcp')].lower()
    assert PORT_TO_SERVICE[(9090, 'tcp')] == 'HTTP-9090'
    assert 'Lantronix' in PORT_TO_SERVICE[(10001, 'tcp')]
    assert PORT_TO_SERVICE[(11001, 'tcp')] == 'Metasys N1'
    assert PORT_TO_SERVICE[(2222, 'tcp')] == 'EtherNet/IP I/O'
    assert (BACNET_OBJ_TYPES[63], BACNET_OBJ_TYPES[64]) == ('Color', 'Color Temperature')


S7_HOST = "127.0.7.40"


def _tcp_server(reply):
    """One connection on S7_HOST (a free port): read, answer `reply`, close."""
    srv = socket.socket()
    srv.bind(("127.0.7.40", 0))
    srv.listen()

    def serve():
        try:
            conn, _ = srv.accept()
            conn.recv(1024)
            if reply:
                conn.sendall(reply)
            conn.close()
        except OSError:
            pass
    threading.Thread(target=serve, daemon=True).start()
    return srv


def test_s7_is_named_only_when_the_port_confirms_a_connection():
    cc = bytes.fromhex("0300001611d00001000100c0010ac1020100c2020102")
    srv = _tcp_server(cc)
    try:
        info = HVACServiceScanner(timeout=1.0)._probe_s7(S7_HOST, srv.getsockname()[1])
    finally:
        srv.close()
    assert info['product'] == 'Likely Siemens S7 PLC'
    srv = _tcp_server(b'')
    try:
        assert HVACServiceScanner(timeout=1.0)._probe_s7(S7_HOST, srv.getsockname()[1]) == {}
    finally:
        srv.close()


def test_cip_identity_is_read_field_by_field():
    name = b"1756-EN2T/D"
    item = (struct.pack('<H', 1) + bytes(16) + struct.pack('<HHHBBHI', 1, 0x0C, 166, 11, 2,
                                                           0x30, 0x00C0FFEE)
            + bytes([len(name)]) + name + b'\x03')
    reply = (struct.pack('<HHII8sI', 0x63, 0, 0, 0, bytes(8), 0)
             + struct.pack('<HHH', 1, 0x0C, len(item)) + item)
    ident = parse_cip_identity(reply)
    assert ident == {'vendor_id': 1, 'device_type': 'communications adapter',
                     'product_code': 166, 'revision': '11.002', 'serial': '00C0FFEE',
                     'product_name': '1756-EN2T/D'}
    assert parse_cip_identity(reply[:40]) is None


# -- the decoder ----------------------------------------------------------------------

def test_a_dbcs_string_skips_its_code_page():
    text = "温度".encode('cp932')
    content = bytes([0x01]) + (932).to_bytes(2, 'big') + text
    data = bytes([0x75, len(content)]) + content
    assert codec._parse_app_value(data, 0)[0] == "温度"


def test_calendar_dates_say_odd_even_and_last():
    assert codec._parse_app_value(bytes([0xA4, 126, 13, 32, 255]), 0)[0] == "2026-odd-last"
    assert codec._parse_app_value(bytes([0xA4, 255, 14, 33, 255]), 0)[0] == "*-even-odd"


def test_a_value_with_its_own_closing_tag_3_is_read_whole():
    apdu = (bytes([0x30, 0x01, 0x0C, 0x0C]) + codec.encode_object_id(8, 5) + bytes([0x19, 0x55])
            + bytes([0x3E, 0x3E, 0x44]) + struct.pack('!f', 21.5) + bytes([0x3F, 0x21, 0x05, 0x3F]))
    pkt = codec.build_bvlc(0x0A, bytes([0x01, 0x00]) + apdu)
    value = codec.parse_read_property_ack(pkt)
    assert 5 in value and 21.5 in value


# -- the comparison ---------------------------------------------------------------------

def _scan(devices, depth='normal', passes=None):
    return {'scan_time': 't', 'devices': devices,
            'coverage': {'options': {'scan_depth': depth, 'max_objects_per_device': None,
                                     'deep_scan': True},
                         'passes': passes or {}}}


def _dev(n_objects, **kw):
    return {'protocol': 'BACnet/IP', 'ip': '192.0.2.20', 'instance': 20,
            'objects': [{}] * n_objects, **kw}


def test_object_counts_are_compared_only_like_for_like():
    assert not D.diff_scans(_scan([_dev(500)]), _scan([_dev(25)], depth='quick')).changed
    assert not D.diff_scans(_scan([_dev(500)]),
                            _scan([_dev(300, cut_short='time limit')])).changed
    assert D.diff_scans(_scan([_dev(500)]), _scan([_dev(300)])).changed


def test_a_protocol_the_baseline_did_not_scan_is_not_new():
    mb = {'protocol': 'Modbus TCP', 'ip': '192.0.2.30', 'port': 502, 'unit_id': 1}
    d = D.diff_scans(_scan([], passes={'modbus': 'off'}), _scan([mb]))
    assert not d.added and list(d.not_compared) == ['Modbus off in the baseline']
    assert "not compared" in D.format_text(d)


def test_a_changed_database_revision_is_a_change():
    a = _dev(0, properties={'database_revision': 41})
    b = _dev(0, properties={'database_revision': 42})
    (change,) = D.diff_scans(_scan([a]), _scan([b])).changed
    assert change.changes[0].field == 'database revision'


# -- the engine ---------------------------------------------------------------------------

def test_stop_keeps_the_devices_already_found():
    stop = threading.Event()
    stop.set()
    eng = ScanEngine(ScanOptions(networks=['127.0.0.1']), stop_event=stop)
    found = [{'ip': '192.0.2.40', 'instance': 40, 'protocol': 'BACnet/IP'},
             {'ip': '192.0.2.41', 'instance': 41, 'protocol': 'BACnet/IP'}]
    eng._deep_scan_devices(object(), found)
    assert [d['instance'] for d in eng.result.devices] == [40, 41]
    assert all('stopped' in d['cut_short'] for d in eng.result.devices)


def test_the_one_request_passes_run_side_by_side_and_log_in_order():
    lines = []
    opts = ScanOptions(networks=['127.0.0.1'], timeout=0.4, scan_bacnet=False, scan_mstp=False,
                       scan_modbus=False, scan_p2=False, scan_services=False)
    began = time.monotonic()
    result = ScanEngine(opts, callback=lines.append).run()
    took = time.monotonic() - began
    assert all(result.passes[k] == 'scanned' for k in ('knx', 'lon', 'gateways', 'snmp'))
    assert 'side_by_side' in result.seconds
    assert took < sum(result.seconds[k] for k in ('knx', 'lon', 'gateways', 'snmp'))
    heads = [next(i for i, line in enumerate(lines) if h in line)
             for h in ('KNXNET/IP DISCOVERY', 'LONWORKS/IP', 'SERIAL GATEWAY', 'SNMP DISCOVERY')]
    assert heads == sorted(heads)
    assert any('side by side' in line for line in lines)


def test_a_closed_port_is_known_at_once():
    if sys.platform == 'win32':
        with socket.socket() as s:
            assert netsweep.fast_refusal(s)
    began = time.monotonic()
    found = netsweep.tcp_sweep(((f"{NET}.50", p) for p in (1, 2, 3, 4)), timeout=1.0)
    assert found == [] and time.monotonic() - began < 0.6


def test_unicast_discovery_stops_waiting_once_answers_stop(mock_client):
    with MockBACnetDevice(host='127.0.0.1') as dev:
        client = mock_client(timeout=5.0)
        began = time.monotonic()
        found = client.discover_unicast(['127.0.0.1'] + [f"{NET}.{i}" for i in range(60, 70)])
        took = time.monotonic() - began
    assert [d['instance'] for d in found] == [dev.instance]
    assert found[0]['vendor_id'] == dev.vendor_id                # read in one round
    assert took < 5.0, took                                      # two 5 s waits before


@pytest.fixture
def mock_client(monkeypatch):
    from hvac_scanner import bacnet

    def _open(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(self.timeout)
        s.bind(("127.0.0.1", 0))
        self._sock, self._bound_port = s, s.getsockname()[1]
        return self._bound_port
    monkeypatch.setattr(bacnet.BACnetClient, "open", _open)
    made = []

    def _make(timeout=0.3):
        c = bacnet.BACnetClient(timeout=timeout)
        c.open()
        made.append(c)
        return c
    yield _make
    for c in made:
        c.close()


# -- device status, clocks and faults ------------------------------------------------------

def test_device_status_and_clock():
    read_at = datetime(2026, 12, 16, 13, 0, 0)
    st = device_status({'systemStatus': 2, 'databaseRevision': 17, 'serialNumber': ' SN-1 ',
                        'localDate': '2026-12-16', 'localTime': '13:17:30.00',
                        'utcOffset': 300, 'lastRestartReason': 3}, read_at)
    assert st == {'system_status': 'download-required', 'database_revision': 17,
                  'serial_number': 'SN-1', 'last_restart_reason': 'detected-power-lost',
                  'local_time': '2026-12-16 13:17:30', 'clock_offset_s': 1050,
                  'utc_offset_min': 300}
    assert 'clock 2026-12-16 13:17:30 (17 min fast)' in status_summary(st)
    assert device_status({'localDate': '*-*-*', 'localTime': '13:00:00'}, read_at) == {}
    assert clock_difference(-3720) == "1 h 2 min slow"
    assert clock_difference(30) == "matches this PC"


def test_report_lists_clocks_status_and_duplicates():
    devs = [
        {'protocol': 'BACnet/IP', 'ip': '192.0.2.50', 'instance': 50,
         'properties': {'clock_offset_s': 1050, 'local_time': '2026-12-16 13:17:30',
                        'system_status': 'non-operational'}},
        {'protocol': 'BACnet/IP', 'ip': '192.0.2.51', 'instance': 50,
         'properties': {'clock_offset_s': 20, 'system_status': 'operational'}},
        {'protocol': 'BACnet/MSTP', 'ip': '192.0.2.52', 'instance': 7,
         'source_network': 5, 'source_address': '3'},
        {'protocol': 'BACnet/MSTP', 'ip': '192.0.2.52', 'instance': 8,
         'source_network': 5, 'source_address': '3'},
    ]
    findings = {f.title: f for f in build_findings(_scan(devs))}
    (clock,) = findings["Controller clocks more than five minutes off"].rows
    assert (clock[0], clock[2], clock[3]) == ('192.0.2.50', '2026-12-16 13:17:30', '17 min fast')
    assert len(findings["Devices not in normal operation"].rows) == 1
    assert findings["Device instance numbers used more than once"].rows[0][0] == "device 50"
    assert findings["MS/TP addresses used by more than one device"].rows[0][1] == "3"


# -- findings out, scans in ------------------------------------------------------------------

def test_findings_export_as_csv_and_json(tmp_path):
    scan = _scan([{'protocol': 'BACnet/IP', 'ip': '192.0.2.60', 'instance': 60,
                   'properties': {'system_status': 'download-required'}}])
    write_findings(scan, str(tmp_path / 'f.csv'))
    lines = (tmp_path / 'f.csv').read_text(encoding='utf-8-sig').splitlines()
    assert lines[0] == 'Severity,Finding,Item,Details'
    assert lines[1].startswith('medium,Devices not in normal operation,192.0.2.60,')
    write_findings(scan, str(tmp_path / 'f.json'))
    data = json.loads((tmp_path / 'f.json').read_text(encoding='utf-8'))
    assert data['findings'][0]['why'] and data['findings'][0]['rows']
    assert findings_table(build_findings(scan))[0][3].startswith('Device: ')


def test_a_saved_scan_reads_back_as_it_was():
    r = ScanResult(targets=['192.0.2.0/24'], passes={'bacnet': 'scanned'})
    r.devices.append({'protocol': 'BACnet/IP', 'ip': '192.0.2.70', 'instance': 70,
                      'properties': {'model_name': 'X'}, 'objects': [],
                      '_fingerprint': {'model': 'X', 'device_type': 'Controller',
                                       'web_url': '', 'default_creds': 'admin / admin',
                                       'description': 'd'}})
    first = r.to_dict()
    back = ScanResult.from_dict(json.loads(json.dumps(first)))
    assert back.devices[0]['_fingerprint']['default_creds'] == 'admin / admin'
    assert back.to_dict() == first


def test_cli_compares_two_saved_scans(tmp_path, capsys):
    from hvac_scanner import cli
    a, b = tmp_path / 'a.json', tmp_path / 'b.json'
    a.write_text(json.dumps(_scan([_dev(0, properties={'firmware_revision': '1'})])))
    b.write_text(json.dumps(_scan([_dev(0, properties={'firmware_revision': '2'})])))
    assert cli.main(['--compare', str(a), str(a), '--fail-on-change']) == 0
    assert cli.main(['--compare', str(a), str(b), '--fail-on-change']) == 4
    assert "firmware" in capsys.readouterr().out
    assert cli.main(['--compare', str(a), str(tmp_path / 'missing.json')]) == 1
    with pytest.raises(SystemExit):
        cli.main(['--compare', str(a), str(b), '192.0.2.0/24'])


def test_the_window_opens_a_saved_scan(gui_app, tmp_path):
    r = ScanResult(targets=['192.0.2.0/24'])
    r.devices.append({'protocol': 'BACnet/IP', 'ip': '192.0.2.80', 'instance': 80,
                      'properties': {'object_name': 'AHU-1', 'system_status': 'non-operational'},
                      'objects': [{'type': 'Analog Input', 'instance': 1, 'name': 'SA-T',
                                   'present_value': '55', 'units': '°F', 'status': ''}],
                      '_fingerprint': {}})
    path = tmp_path / 'saved.json'
    r.write_json(str(path))
    assert gui_app.load_scan_file(str(path))
    gui_app.root.update()
    assert len(gui_app.device_tree.get_children()) == 1
    assert len(gui_app.points_tree.get_children()) == 1
    assert gui_app.notebook.tab(gui_app._findings_tab, 'text').startswith('Findings  ')
    assert len(gui_app.findings_tree.get_children()) == 1
    gui_app.notebook.select(gui_app._findings_tab)
    gui_app.root.update()
    assert gui_app._current_tree() is gui_app.findings_tree


# -- identity: Modbus, SNMP, web ----------------------------------------------------------------

def test_modbus_regular_objects_are_read_when_offered():
    import sim_site
    from hvac_scanner.modbus import ModbusScanner
    unit = sim_site.ModbusUnit("Schneider Electric", "PM5560", "v2.6.1",
                               product_name="PowerLogic PM5560", model_name="PM5560")
    srv = sim_site.ModbusServer(f"{NET}.90", {1: unit}, port=0)
    try:
        (dev,) = ModbusScanner(timeout=1.0).scan_host(f"{NET}.90", srv.port, [1])
    finally:
        srv.close()
    assert (dev['product'], dev['product_name'], dev['model_name']) == (
        'PM5560', 'PowerLogic PM5560', 'PM5560')


def test_snmp_reads_the_system_group():
    import sim_site
    from hvac_scanner.snmp import SNMPScanner
    # A free port, not 161 (root only on Linux).
    agent = sim_site.SNMPAgent(f"{NET}.91", "JACE-8000", name="JACE-B", location="Bldg B",
                               port=0)
    scanner = SNMPScanner(timeout=1.0)
    scanner.PORT = agent.port
    try:
        (dev,) = scanner.scan_network(f"{NET}.91")
    finally:
        agent.close()
    assert (dev['sys_descr'], dev['sys_name'], dev['sys_location']) == (
        'JACE-8000', 'JACE-B', 'Bldg B')
    assert dev['sys_object_id'] == '1.3.6.1.4.1.32473.1'
    assert dev['uptime'] == '12 d 3 h'


def test_the_web_probe_follows_a_redirect_on_the_same_host():
    import sim_site
    ui = sim_site.WebUI(f"{NET}.92", 8089, "Niagara Web Server", "Niagara",
                        login_path="/prelogin")
    try:
        info = HVACServiceScanner(timeout=1.0)._http_banner(f"{NET}.92", 8089)
    finally:
        ui.close()
    assert info['title'] == 'Niagara Web Server' and info['redirect'] == '/prelogin'
    from hvac_scanner.services import _same_place
    assert _same_place('https://192.0.2.1/', '192.0.2.1', 80, False) is None
    assert _same_place('http://198.51.100.1/x', '192.0.2.1', 80, False) is None
    assert _same_place('login.htm?a=1', '192.0.2.1', 80, False) == '/login.htm?a=1'
