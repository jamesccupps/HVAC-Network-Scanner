"""
Device fingerprinting engine.

Cross-references vendor ID, max-APDU, instance number, MSTP routing, and
service banners to identify specific controller models.

Extracted from v1 into a standalone module so it can be unit-tested and
extended without touching scan logic.
"""

from __future__ import annotations

import re

from typing import Any, Iterable, Optional

from .constants import BACNET_VENDORS, DEFAULT_CREDS

# ASHRAE BACnet vendor IDs this module branches on.
#
# These were hardcoded as bare literals until the v2.1.1 registry regeneration
# (34 entries -> 593) silently desynced two of them: 485 is SCS, not
# Contemporary Controls, and neither 13 (Teletrol Systems) nor 514 (t-mac
# Technologies) is Cimetrics — Cimetrics is 14. An SCS device was being
# labelled a BACnet router and handed Contemporary Controls' default
# credentials. tests/test_fingerprint.py now asserts each of these against
# BACNET_VENDORS so a future registry update cannot desync them again.
VENDOR_TRANE = 2               # The Trane Company
VENDOR_JOHNSON_CONTROLS = 5    # Johnson Controls
VENDOR_CIMETRICS = 14          # Cimetrics Technology
VENDOR_CONTEMPORARY = 245      # Contemporary Control Systems

# Siemens registered several IDs against the same vendor name; a device may
# report any of them. Branching on 7 alone dropped the rest to the generic
# vendor fallback.
VENDORS_SIEMENS = (7, 9, 22, 313)   # Siemens Schweiz / Siemens Industry


# ---------------------------------------------------------------------------
# DEFAULT_CREDS wiring
#
# constants.DEFAULT_CREDS carries 22 vendor entries but nothing ever read it:
# every credential the scanner emitted came from a string literal inside one
# of the vendor branches below, so only Trane, Siemens, JCI and Contemporary
# Controls ever produced a value. Devices from the other 18 vendors got an
# empty Default Credentials column, despite the README advertising coverage
# for them.
#
# Resolution order:
#   1. A branch below set creds explicitly — it knows the exact model, keep it.
#   2. The model text contains a DEFAULT_CREDS key (longest key wins, so
#      'Trane Tracer SC+' is preferred over 'Trane Tracer SC').
#   3. The vendor ID maps to a product family with a known factory default.
#
# Every ID below was checked against BACNET_VENDORS; tests/test_fingerprint.py
# asserts the mapping so a registry regeneration cannot desync it the way it
# desynced the branch IDs in v2.1.1.
# ---------------------------------------------------------------------------

_VENDOR_ID_TO_CREDS_KEY = {
    17:  'Honeywell Tridium Niagara',   # Honeywell
    18:  'Honeywell Tridium Niagara',   # Alerton / Honeywell
    333: 'Honeywell Tridium Niagara',   # Novar / Honeywell
    36:  'Honeywell Tridium Niagara',   # Tridium
    10:  'Schneider EcoStruxure',       # Schneider Electric
    335: 'Schneider EcoStruxure',       # Schneider Electric
    24:  'Automated Logic WebCTRL',     # Automated Logic
    16:  'Carrier i-Vu',                # United Technologies Carrier
    129: 'Carrier i-Vu',                # Carrier Japan
    28:  'KMC Controls',                # KMC Controls
    332: 'Distech Controls',            # Distech Controls SAS
    364: 'Distech Controls',            # Distech Controls
    35:  'Reliable Controls',           # Reliable Controls
    8:   'Delta Controls',              # Delta Controls
    402: 'Delta Controls',              # Delta Controls Integration Products
    77:  'Carel pCO',                   # Carel Industries
    284: 'Belimo',                      # BELIMO Automation
    423: 'Belimo',                      # BELIMO Automation
    502: 'EasyIO',                      # EasyIO
    3:   'Daikin',                      # Daikin Applied Americas
    53:  'Daikin',                      # DAIKIN Industries
}

# Longest first so more specific product names win the substring match.
_CREDS_KEYS_BY_LENGTH = sorted(DEFAULT_CREDS, key=len, reverse=True)


def _lookup_default_creds(model_text: str, vendor_id) -> str:
    """Resolve factory-default credentials for a device we could not pin to
    an exact model in the branches above. Returns '' when we have nothing —
    an empty column is honest, a guessed credential is not."""
    text = (model_text or '').lower()
    if text:
        for key in _CREDS_KEYS_BY_LENGTH:
            if key.lower() in text:
                return DEFAULT_CREDS[key]
    key = _VENDOR_ID_TO_CREDS_KEY.get(vendor_id)
    return DEFAULT_CREDS.get(key, '') if key else ''


# What a reported modelName says a device is: (vendor substring, model
# prefix, device type, description), first match wins. The vendor branches in
# fingerprint_device guess from one site's numbering (instances 9000-9999 as
# the Desigo CC server, a 1,476-byte APDU under instance 1000 as a Trane
# unitary controller) and only set the model from modelName, so on a second
# site a Tracer Ensemble server was called a unitary controller, an Insight
# workstation a Desigo CC server, and every DXR2 a "Desigo PXC" controller.
# Descriptions here follow the makers' catalogues. The last field is the
# product's published factory login, or '' where none is known: a model on
# this list gets that and nothing guessed from its vendor.
_KNOWN_MODELS: list[tuple[str, str, str, str, str]] = [
    ('siemens', 'dxr2.e10pl', 'Field Controller',
     'Desigo DXR2 compact room automation station with built-in VAV damper '
     'actuator and pressure sensor', ''),
    ('siemens', 'dxr2.e12p', 'Field Controller',
     'Desigo DXR2 compact room automation station with pressure sensor '
     '(VAV, fan coil, radiant ceiling)', ''),
    ('siemens', 'dxr2.e18', 'Field Controller',
     'Desigo DXR2 room automation station, 18 I/O, pressure sensor', ''),
    ('siemens', 'dxr2', 'Field Controller', 'Desigo DXR2 room automation station', ''),
    ('siemens', 'siemens bacnet field panel', 'Automation Station',
     'Siemens PXC field panel (APOGEE PXC, BACnet firmware)', ''),
    ('siemens', 'pxc4', 'Automation Station', 'Desigo PXC4 automation station',
     DEFAULT_CREDS['Siemens Desigo PXC']),
    ('siemens', 'pxc5', 'Automation Station', 'Desigo PXC5 automation station',
     DEFAULT_CREDS['Siemens Desigo PXC']),
    ('siemens', 'pxc7', 'Automation Station', 'Desigo PXC7 automation station',
     DEFAULT_CREDS['Siemens Desigo PXC']),
    ('siemens', 'desigo cc', 'Management Station', 'Desigo CC building management server',
     DEFAULT_CREDS['Siemens Desigo CC']),
    ('siemens', 'insight', 'Management Station',
     'Siemens Insight management workstation (APOGEE; succeeded by Desigo CC)',
     DEFAULT_CREDS['Siemens Desigo Insight']),
    ('trane', 'tracer sc', 'Supervisory Controller',
     'BACnet supervisory controller with integrated web server and LonWorks gateway',
     'admin / Tracer1$'),
    ('trane', 'symbio', 'Field Controller', 'Trane Symbio programmable controller', ''),
    ('trane', 'uc400', 'Field Controller', 'Trane Tracer UC400 unitary controller', ''),
    ('trane', 'uc600', 'Field Controller', 'Trane Tracer UC600 programmable controller', ''),
    ('trane', 'tes workstation', 'Management Station',
     'Trane Tracer Ensemble building management server', ''),
    ('trane', 'tr200', 'Variable Frequency Drive', 'Trane TR200 HVAC variable-frequency drive', ''),
    ('yaskawa', 'hv60', 'Variable Frequency Drive', 'Yaskawa HV600 HVAC variable-frequency drive',
     ''),
    ('contemporary', 'basrt', 'BACnet Router', 'BACnet/IP to MS/TP router',
     DEFAULT_CREDS['Contemporary Controls BASRT-B']),
    ('johnson', 'fec', 'Field Controller', 'Johnson Controls Metasys field equipment controller',
     ''),
    ('', 'melcobems', 'Gateway',
     'MelcoBEMS MINI: one Mitsubishi Electric indoor unit on BACnet', ''),
]


# A Moxa product named on its own web page: "NPort 5150", "MGate 5105-MB-EIP".
_MOXA_PRODUCT = re.compile(r"\b(nport|mgate|oncell)[ -]?([a-z]?\d{3,5}[a-z0-9-]*)", re.IGNORECASE)
_MOXA_FAMILIES = {'nport': 'NPort', 'mgate': 'MGate', 'oncell': 'OnCell'}


def shown_model(dev: dict[str, Any]) -> str:
    """The model to show for a device: the one it reports, except Siemens's
    APOGEE PXC panels on BACnet firmware, which all report "Siemens BACnet
    Field Panel" while their firmware revision names the kind (PXME V3.5.5:
    a PXC Modular; EPXC V3.5.2: a PXC Compact). The reported name stays in
    properties.model_name, which advisories match on."""
    props = dev.get('properties') or {}
    reported = str(props.get('model_name') or '').strip()
    if reported.lower() == 'siemens bacnet field panel':
        fw = str(props.get('firmware_revision') or '').strip().upper()
        if fw.startswith('PXME'):
            return 'PXC Modular'
        if fw.startswith('EPXC'):
            return 'PXC Compact'
    return reported


def _known_model(vendor: str, model: str,
                 firmware: str) -> "Optional[tuple[str, str, str]]":
    """(device type, description, factory login) for a reported model we
    know, else None."""
    v, m = vendor.lower(), model.lower()
    for vendor_part, prefix, kind, description, creds in _KNOWN_MODELS:
        if vendor_part in v and m.startswith(prefix):
            if prefix == 'siemens bacnet field panel':
                # The model string is the same for both; the firmware says which.
                fw = firmware.upper()
                size = ('Modular ' if fw.startswith('PXME') else
                        'Compact ' if fw.startswith('EPXC') else '')
                description = f'Siemens PXC {size}field panel (APOGEE PXC, BACnet firmware)'
            return kind, description, creds
    return None


def fingerprint_device(dev: dict[str, Any],
                       all_services: Optional[Iterable[dict[str, Any]]] = None
                       ) -> dict[str, str]:
    """Identify a device's model, type, default creds, and web URL.

    dev is a scanner-produced device dict. all_services is the list of
    discovered Service entries — used to check which ports the same IP
    exposes (e.g. Siemens Desigo identified by having BOTH BACnet vendor 7
    AND a Nucleus FTP banner on port 21).
    """
    info = {
        'model': '', 'device_type': '', 'description': '',
        'web_url': '', 'default_creds': '',
    }
    ip = dev.get('ip', '')
    # The device's own Device-object properties, populated by engine._deep_read
    # before _refingerprint runs. modelName is ground truth: the controller
    # literally tells us what it is. The heuristics below only ever existed to
    # cover the case where it does not answer.
    props = dev.get('properties') or {}
    reported_model = str(props.get('model_name') or '').strip()
    vendor_id = dev.get('vendor_id')
    instance = dev.get('instance', 0) or 0
    protocol = dev.get('protocol', '')
    max_apdu = dev.get('max_apdu', 0)
    snet = dev.get('source_network')
    banner = (dev.get('banner') or '').lower()
    title = (dev.get('title') or '').lower()

    # Collect same-IP services
    ip_services: dict[int, dict[str, Any]] = {}
    if all_services:
        for s in all_services:
            if s.get('ip') == ip and s.get('protocol') == 'Service':
                ip_services[s.get('port', 0)] = s

    def _svc_text(port: int, key: str) -> str:
        return (ip_services.get(port, {}).get(key) or '').lower()

    has_nucleus_ftp = 'nucleus' in _svc_text(21, 'banner')
    has_nginx = any('nginx' in _svc_text(p, 'server') for p in (80, 443))
    has_telnet = 23 in ip_services
    has_ftp = 21 in ip_services
    has_s7 = 102 in ip_services
    has_http = 80 in ip_services or 443 in ip_services
    is_bacnet = str(protocol).startswith('BACnet')
    # Reached through a router (an MS/TP device, or one on a network behind
    # one): its address is the router's, and so are the web page and login
    # found there.
    routed = is_bacnet and snet not in (None, '')
    known = None

    # --- A BACnet device that names its own model ----------------------
    if is_bacnet and reported_model:
        # The device's own modelName is ground truth, and what is known about
        # that product goes with it. The guesses further down (instance
        # numbering, APDU size, which ports are open) are for devices that do
        # not say. Until 2.17 they ran first and only the model was replaced
        # afterwards, so their type, description and default login stayed:
        # a Trane controller with a 1,024-byte APDU was a "Supervisory
        # Controller" with the Tracer SC password whatever it reported, and a
        # Siemens device numbered like 2000 got the Desigo PXC password.
        info['model'] = shown_model(dev)
        vendor = ' '.join(str(x or '') for x in (
            props.get('vendor_name'), dev.get('vendor_name'),
            BACNET_VENDORS.get(vendor_id, '') if vendor_id is not None else ''))
        known = _known_model(vendor, reported_model, str(props.get('firmware_revision') or ''))
        if known:
            info['device_type'], info['description'], info['default_creds'] = known
        else:
            info['device_type'] = ('MSTP Field Controller' if protocol == 'BACnet/MSTP'
                                   else 'Controller')
            info['default_creds'] = _lookup_default_creds(reported_model, vendor_id)

    # --- Trane --------------------------------------------------------
    elif vendor_id == VENDOR_TRANE:
        # Without a reported model. This used to key off `instance in (33333,
        # 22222)`, which are simply the device instances configured at the
        # site this was developed against — an arbitrary local convention,
        # not a protocol fact.
        if max_apdu == 1024:
            info['model'] = 'Trane Tracer SC/SC+'
            info['device_type'] = 'Supervisory Controller'
            info['description'] = 'Trane BACnet supervisory controller'
            info['default_creds'] = 'admin / Tracer1$'
            if has_http:
                info['web_url'] = f"https://{ip}"
        elif max_apdu == 1476 and instance < 1000:
            info['model'] = 'Trane Tracer UC800/UC600'
            info['device_type'] = 'Unitary Controller'
            info['description'] = 'Trane unitary controller for AHU/RTU/chiller control'
            if has_http:
                info['web_url'] = f"http://{ip}"
        elif snet and max_apdu == 480:
            info['model'] = 'Trane Tracer UC400/MP581'
            info['device_type'] = 'MSTP Field Controller'
            info['description'] = f'Trane MSTP field controller on network {snet}'
        else:
            info['model'] = 'Trane Controller'
            info['device_type'] = 'Controller'

    # --- Siemens ------------------------------------------------------
    elif vendor_id in VENDORS_SIEMENS:
        inst_prefix = instance // 1000 if instance else 0

        # NB: `instance % 1000 == 0` below is a site addressing convention, not
        # a Siemens property. It is a weak hint, used only for panels that do
        # not report their model.
        if instance and instance % 1000 == 0 and has_nucleus_ftp:
            info['model'] = 'Siemens Desigo PXC Automation Station'
            info['device_type'] = 'Automation Station'
            info['description'] = f'Desigo PXC primary automation station (Nucleus RTOS). Manages sub-controllers in the {inst_prefix}xxx range.'
            info['default_creds'] = 'ADMIN / SBTAdmin!1 | admin / admin'
            info['web_url'] = f"http://{ip}"
        elif instance and instance % 1000 == 0:
            info['model'] = 'Siemens Desigo PXC Automation Station'
            info['device_type'] = 'Automation Station'
            info['description'] = f'Desigo PXC automation station for the {inst_prefix}xxx controller group'
            info['default_creds'] = 'ADMIN / SBTAdmin!1'
            if has_http:
                info['web_url'] = f"https://{ip}"
        elif has_s7:
            info['model'] = 'Siemens Desigo CC / Insight'
            info['device_type'] = 'Management Station'
            info['description'] = 'Desigo CC or Insight management workstation with S7 communication'
            info['default_creds'] = 'Check Desigo CC application login'
            if has_http:
                info['web_url'] = f"https://{ip}"
        elif instance and 9000 < instance < 10000:
            info['model'] = 'Siemens Desigo CC Server'
            info['device_type'] = 'Management Station'
            info['description'] = 'Desigo CC building management server'
            if has_http:
                info['web_url'] = f"https://{ip}"
        elif has_nginx and max_apdu == 1476:
            info['model'] = 'Siemens Desigo PXC Compact/Modular'
            info['device_type'] = 'Field Controller'
            info['description'] = 'Desigo PXC field-level controller with embedded web server'
            info['default_creds'] = 'ADMIN / SBTAdmin!1'
            info['web_url'] = f"https://{ip}"
        elif has_ftp and has_telnet and not has_nginx:
            info['model'] = 'Siemens Desigo PXC/TX-I/O'
            info['device_type'] = 'I/O Module or Legacy Controller'
            info['description'] = 'Older Desigo PXC or TX-I/O module (Nucleus RTOS, no web UI)'
            info['default_creds'] = 'FTP: admin / admin | Telnet: (varies)'
        else:
            # Nothing above matched. With a reported modelName that name wins
            # below; without one this could be a DXR2, a PXC or a server, so
            # don't name one. Until 2.14.1 it was "Desigo PXC", which matched
            # the PXC default password: a DXR2 whose modelName read was lost
            # got both.
            info['model'] = 'Siemens Controller'
            info['device_type'] = 'Controller'
            info['description'] = 'Siemens BACnet controller; it did not report its model'
            if has_http:
                info['web_url'] = f"https://{ip}"

    # --- Johnson Controls ---------------------------------------------
    elif vendor_id == VENDOR_JOHNSON_CONTROLS:
        if snet:
            info['model'] = 'JCI FEC/FAC Controller'
            info['device_type'] = 'MSTP Field Controller'
            info['description'] = f'Johnson Controls field equipment controller on MSTP network {snet}'
            info['default_creds'] = 'admin / admin'
        else:
            info['model'] = 'JCI Metasys Controller'
            info['device_type'] = 'Controller'
            info['default_creds'] = 'MetasysAgent / (site-specific)'

    # --- Contemporary Controls ----------------------------------------
    elif vendor_id == VENDOR_CONTEMPORARY:
        info['model'] = 'Contemporary Controls BASRT-B'
        info['device_type'] = 'BACnet Router'
        info['description'] = 'BACnet/IP to MS/TP router (Ethernut platform)'
        info['default_creds'] = 'admin / admin'
        if has_http:
            info['web_url'] = f"http://{ip}"

    # --- Cimetrics ----------------------------------------------------
    elif vendor_id == VENDOR_CIMETRICS:
        info['model'] = 'Cimetrics BACstac Device'
        info['device_type'] = 'Gateway / Analyzer'
        info['description'] = 'Cimetrics BACstac-based protocol gateway or analyzer'

    # --- Service-only devices -----------------------------------------
    elif protocol == 'Service':
        if dev.get('sc_role'):
            # BACnet Secure Connect (see services._probe_bacnet_sc)
            role = dev['sc_role']
            info['model'] = f"BACnet/SC {role}"
            info['device_type'] = 'BACnet/SC Hub' if role == 'hub' else 'BACnet/SC Node'
            if dev.get('tls_client_cert_required') is False:
                info['description'] = ('Accepted a BACnet/SC WebSocket without a client '
                                       'certificate: anyone on the network can join')
            else:
                info['description'] = ('BACnet over TLS 1.3 with mutual authentication; '
                                       'only devices holding a certificate from the site '
                                       'CA can connect')
        elif 'unifi' in title:
            info['model'] = 'Ubiquiti UniFi Gateway'
            info['device_type'] = 'Network Infrastructure'
            info['description'] = 'UniFi network gateway/controller'
            info['web_url'] = f"https://{ip}"
        elif 'basrt' in title:
            info['model'] = 'Contemporary Controls BASRT-B'
            info['device_type'] = 'BACnet Router'
            info['description'] = 'BACnet/IP to MS/TP router'
            info['web_url'] = f"http://{ip}"
        elif 'nucleus' in banner:
            # Nucleus is an embedded operating system Siemens panels use, and
            # so do devices from other makers: one hint, so "likely".
            info['model'] = 'Likely Siemens controller (Nucleus FTP server)'
            info['device_type'] = 'Controller'
            info['description'] = ('FTP server of the Nucleus embedded OS, which Siemens '
                                   'PXC panels run (as do other makers\' devices)')

    # --- Siemens APOGEE P2 --------------------------------------------
    elif protocol == 'APOGEE P2':
        # One signal each (how TCP/5033 ends after one identify frame), so
        # "likely": any listener there that resets, or closes, would match.
        if dev.get('p2_role') == 'field panel':
            info['model'] = 'Likely Siemens APOGEE field panel (P2)'
            info['device_type'] = 'Field Panel'
            info['description'] = ('Likely an APOGEE panel speaking P2 over Ethernet (firmware '
                                   '2.x PXC/MBC/MEC class): TCP/5033 reset the probe the way '
                                   'their access gate does. Not reachable over BACnet/IP until '
                                   'upgraded to firmware 3.x')
        else:
            info['model'] = 'Likely Siemens P2 supervisor (Desigo CC / Insight)'
            info['device_type'] = 'Management Station'
            info['description'] = ('Likely a management station accepting P2 connections from '
                                   'APOGEE panels: TCP/5033 closed on the probe the way their '
                                   'listener does')

    # --- KNXnet/IP -------------------------------------------------------
    elif protocol == 'KNXnet/IP':
        families = [s.get('family') for s in dev.get('services') or []]
        # Its reply carries the name the site gave it (shown as its name),
        # not a product: no model.
        info['device_type'] = ('KNX IP Router' if 'Routing' in families
                               else 'KNX IP Interface')
        info['description'] = (f"KNX {dev.get('medium', '')} gateway, individual address "
                               f"{dev.get('knx_address', '?')}; offers "
                               f"{', '.join(f for f in families if f) or 'no services'}")

    # --- LonWorks/IP (IP-852) ------------------------------------------
    elif protocol == 'LonWorks/IP':
        # The reply names the node type and the name the site gave the
        # device, not the product: leave the model blank rather than guess.
        node = dev.get('node_type') or 'IP-852 device'
        info['device_type'] = ('LonWorks/IP Router' if 'router' in node.lower()
                               else 'LonWorks/IP Device')
        info['description'] = (f"IP-852 {node}"
                               + (f", config server {dev['config_server']}"
                                  if dev.get('config_server') else ""))

    # --- Moxa serial gateways -------------------------------------------
    elif protocol == 'Moxa':
        # The identify reply gives a model code, not a product name, and the
        # protocol is shared by NPort, MGate and OnCell: say only that.
        info['model'] = f"Moxa (model code {dev.get('model_code', '?')})"
        # Its own web page names the product: trust that, nothing else.
        for p in (80, 443):
            m = _MOXA_PRODUCT.search(' '.join(
                (ip_services.get(p) or {}).get(k) or '' for k in ('title', 'server')))
            if m:
                info['model'] = f"Moxa {_MOXA_FAMILIES[m.group(1).lower()]} {m.group(2).upper()}"
                break
        info['device_type'] = 'Serial Gateway'
        info['description'] = ('Answers Moxa\'s device search on UDP 4800, used by NPort '
                               'serial device servers and MGate and OnCell gateways')

    # --- Modbus TCP ------------------------------------------------------
    elif protocol == 'Modbus TCP':
        # What the device said about itself, if anything: its model name,
        # product name or Report Server ID text.
        named = [str(dev.get(k) or '').strip() for k in ('model_name', 'product_name', 'product')]
        named = [n for n in named if n and n != 'Unknown']
        info['model'] = named[0] if named else ''
        info['device_type'] = 'Modbus Device'
        info['description'] = {
            'device_id': 'Named itself in a Read Device Identification answer',
            'report_server_id': 'Named itself in a Report Server ID answer',
            'holding_register_read': 'Answered a register read; it gives no name',
            'exception_response': 'Answered with a Modbus exception; it gives no name',
        }.get(str(dev.get('detected_via') or ''), '')

    # --- SNMP devices -------------------------------------------------
    elif protocol == 'SNMP':
        # Its own description, word for word: "Siemens" in it used to make it
        # a "Siemens Desigo Controller", which it need not be.
        descr = ' '.join(str(dev.get('sys_descr') or '').split())
        info['model'] = descr[:60] + ('…' if len(descr) > 60 else '')
        info['description'] = descr[:240]

    # Fallback model from vendor ID
    if not info['model'] and vendor_id is not None:
        info['model'] = BACNET_VENDORS.get(vendor_id, f'Vendor #{vendor_id}') + ' Controller'
        info['device_type'] = 'Controller'

    # Fill default credentials from the shared table when no branch above
    # produced a model-specific value (a known model keeps its own, even
    # when that is none).
    if not info['default_creds'] and not known:
        info['default_creds'] = _lookup_default_creds(info['model'], vendor_id)

    # Default web URL if we haven't set one
    if not info['web_url'] and has_http:
        if 443 in ip_services:
            info['web_url'] = f"https://{ip}"
        elif 80 in ip_services:
            info['web_url'] = f"http://{ip}"

    if routed:
        # The router's web page and login, not this device's: an MS/TP
        # controller has no login of its own to try.
        info['web_url'] = ''
        info['default_creds'] = ''

    return info
