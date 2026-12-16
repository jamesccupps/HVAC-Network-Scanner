# Architecture

## Module layout

```
hvac_scanner/
├── constants.py      Vendor DB, BACnet unit/object tables, HVAC service ports
├── codec.py          Pure-function BACnet packet encode/decode (no I/O)
├── bacnet.py         BACnet/IP transport — shared socket, concurrent requests, RPM, unicast discovery
├── modbus.py         Modbus TCP — per-host sessions, unit-ID probing, register/coil reads
├── services.py       TCP service probes: HTTP(S) banners and certificates, Fox, S7, CIP, ...
├── snmp.py           Raw UDP SNMP sysDescr, one socket fanned out to every host
├── netsweep.py       asyncio TCP connect sweep used by modbus.py, p2.py and services.py
├── p2.py             Siemens APOGEE P2 detection: TCP/5033 sweep + one foreign-BLN identify frame
├── knx.py            KNXnet/IP description request on UDP 3671
├── lonworks.py       LonWorks/IP (IP-852) device configuration request on UDP 1628
├── moxa.py           Moxa identify on UDP 4800 (NPort, MGate, OnCell)
├── opcua.py          OPC UA discovery exchange: Hello, OpenSecureChannel (None), GetEndpoints
├── certs.py          Minimal X.509 (DER) parsing for the HTTPS probe
├── fingerprint.py    Cross-protocol model identification (pure function)
├── device_profiles.py Vendor-aware object caps and scan-depth presets
├── netrange.py       Target syntax: CIDR, ranges, host lists
├── diff.py           Baseline comparison
├── engine.py         ScanEngine orchestrator + ScanResult export
├── report.py         HTML survey report built from a ScanResult or its JSON
├── advisories.py     CISA ICS advisories matched to reported firmware; the list in use
├── advisories.json   The advisory list, rebuilt daily by tools/advisory_watch.py
├── cli.py            Headless command-line entry point
├── gui.py            Tk GUI, thin wrapper over ScanEngine
├── settings.py       Remembered GUI settings (JSON in the user's config dir)
├── limits.py         Bounds for the number settings, shared by the CLI, GUI and profiles
├── text.py           Device text made safe for logs and spreadsheets
├── updater.py        In-app updates: signed manifest check, download, exe swap
├── install.py        --install / --uninstall: the exe for this user (Start menu, Installed apps)
├── ed25519.py        Pure-Python Ed25519 (RFC 8032) for the update manifest
├── update_key.py     Public keys: the release manifest's and the advisory list's
├── icon.py           The application icon, drawn in code (PNG and ICO writers)
├── __main__.py       `python -m hvac_scanner` → GUI
└── __init__.py       Public API, version

tools/sim_site.py     Simulated BAS site on loopback — used by tests/test_e2e_site.py
tools/gui_demo.py     Drives the GUI through a scan of the simulator, takes a screenshot
tools/advisory_watch.py  Rebuilds the advisory list from CISA's CSAF feed (daily workflow)
tools/update_vendor_ids.py  Refreshes the BACnet vendor table from ASHRAE's registry (by hand)
packaging/signing.py  Makes the signing keys; signs and verifies latest.json and the advisory list
```

## Layering

```
┌─────────────────────────────────────────────────┐
│                   UI Layer                      │
│   gui.py                  cli.py                │
│   (Tk, windows, buttons)  (argparse, stdout)    │
└───────────────┬────────────────┬────────────────┘
                │                │
                └────┬───────────┘
                     ▼
┌─────────────────────────────────────────────────┐
│                 Orchestration                   │
│   engine.py — ScanEngine, ScanOptions, Result   │
│   fingerprint.py — identify models              │
└───────────────┬─────────────────────────────────┘
                │
                ▼
┌─────────────────────────────────────────────────┐
│                  Transport                      │
│   bacnet.py  modbus.py  services.py  snmp.py    │
│   netsweep.py                                   │
│   (sockets, threads/asyncio, rate limiting)     │
└───────────────┬─────────────────────────────────┘
                │
                ▼
┌─────────────────────────────────────────────────┐
│                 Pure codec                      │
│   codec.py — encode/decode BACnet packets       │
│   constants.py — reference tables               │
└─────────────────────────────────────────────────┘
```

**Strict rule:** nothing in `codec.py` or `constants.py` imports sockets,
threads, or anything from higher layers. This is what makes the parser
testable against captured byte fixtures with no mocking.

## Threading model

### BACnet/IP (bacnet.py)

One long-lived UDP socket per `BACnetClient`, bound to port 47808 where
possible (some devices reply to 47808 whatever port asked) and an ephemeral
port otherwise. Every packet goes out and comes back through it. The port is
never shared: no `SO_REUSEADDR`, and `SO_EXCLUSIVEADDRUSE` on Windows, so a
front-end or other BACnet tool already on 47808 keeps its traffic and the
scanner takes an ephemeral port.

Confirmed requests may be in flight from several threads at once, each to a
different device. There is no background receive thread. A request
registers `(destination IP, invoke ID)` in a pending table and sends; then
one waiting thread at a time takes the *reader* role, reads a datagram and
files it under the pending entry it answers, waking its owner. The other
waiters sleep on a condition variable until their reply is filed or the
reader role is free. Anything that matches no pending request — an I-Am, an
unconfirmed COV notification, a reply to a request that already timed out —
is discarded. Invoke IDs are allocated per destination, so a straggling reply
cannot be mistaken for the answer to a later request to the same device for
another 255 requests.

Discovery (Who-Is, Who-Is-Router-To-Network, BBMD registration, unicast
probing) reads the socket directly and runs as its own phase, never
overlapping confirmed requests. One Who-Is window keeps at most 1,000
devices per source address and 20,000 in all.

ReadPropertyMultiple batches are sized from the device's max APDU at both
ends: the request must fit what it accepts and the reply what it can send
(requests never accept a segmented reply). A batch the device aborts is
halved; one it refuses with an Error or Reject means no batches for it.

### Deep scans (engine.py)

`_deep_scan_devices` groups discovered devices by IP address and runs the
groups on a thread pool (`ScanOptions.bacnet_workers`, default 4). Within a
group, devices are scanned one after another. A router and every MS/TP
device behind it share the router's IP, so they share a worker: the MS/TP
trunk is the slowest link on the site and never carries two conversations.
The load any single device sees is exactly what it was when the whole scan
was sequential; only the number of devices being talked to at once changed.

Each device's log lines are buffered and written as one block when it
finishes, and the result list is put back into discovery order at the end.

### Modbus, services (netsweep.py)

The port sweep is an asyncio coroutine pool on its own event loop
(`asyncio.run` in the calling thread): up to a few hundred connection
attempts pending at once, targets pulled lazily from an iterator so a /16 is
never materialised. Targets are ordered port-major — every host on one port,
then the next port — so a given host sees about one attempt at a time.

No host has more than two attempts open at once (a semaphore per address),
which matters when the target list is short and port-major order cannot
spread the load.

On Windows each attempt's socket asks for no SYN retransmissions
(`SIO_TCP_INITIAL_RTO`, `netsweep.fast_refusal`). Windows otherwise answers a
reset by retrying the SYN for about two seconds, longer than the sweep's
one-second wait, so every closed port on a live host cost the whole wait.
A SYN that got no answer at all would be retried only after a second, when
the sweep has stopped waiting anyway, so nothing is lost.

After the sweep, hosts are identified on a small thread pool (16), one host
per worker, each host's ports in sequence: Modbus unit-ID probing over one
TCP session, or the service banner probes. A service probe is cut off 15
seconds after connecting (its socket is shut down from a timer), however
slowly the peer sends; a Modbus request has one deadline for everything it
reads.

### SNMP

One UDP socket sends a GET for the system group (sysDescr, sysObjectID,
sysUpTime, sysContact, sysName, sysLocation) to every host (1 ms apart), then
collects replies for one timeout period. A v1 agent missing one of those
objects answers the whole GET with an error; those hosts are asked for
sysDescr alone. Further community strings are tried only against hosts that
stayed silent.

### ScanEngine

`run()` executes on one thread (the GUI's worker or the CLI's main thread).
Protocol passes run in this order: BACnet (discovery, unicast discovery,
deep scans, MS/TP), Modbus, APOGEE P2, then KNXnet/IP, LonWorks/IP, serial
gateways and SNMP side by side (`_run_side_by_side`: each sends one request
per address and waits a fixed time, so together they take one wait; each
pass's log is held and written whole, in that order), then services, then
fingerprinting. A
`threading.Event` (`stop_event`) is checked between passes, between devices
and between batches for cooperative abort; partial results are always
fingerprinted and returned.

`ScanResult.passes` records what each pass did (`scanned`, `off`, `failed`,
`skipped: why`, `stopped partway`, `stopped before it ran`), and
`ScanResult.stopped` and `.options` go with it into the JSON's `coverage`
block. The report reads them so a pass that did not run is "Not scanned"
rather than an empty, clean-looking section, and the CLI does not roll a
baseline forward on a partial scan (`ScanResult.complete`).

Every log line goes through `text.clean_log_line`, which strips control
characters and escape sequences: device names, banners and titles end up in
log lines, and the CLI prints them to a terminal. CSV cells and the GUI's
copy go through `text.spreadsheet_cell`, so device text cannot become a
spreadsheet formula.

The engine reports through three callbacks: `callback(msg)` for log lines,
`device_callback(dev)` as each device finishes, and
`progress_callback(phase, done, total)`.

### GUI

Tk is single-threaded and the worker thread never touches it. All three
engine callbacks put events on a `queue.Queue`; the Tk thread drains it every
100 ms (`_pump`), writing log lines in batches, drawing devices as they
arrive, and updating the progress bar. The final result arrives as a `done`
event.

### Installing (install.py)

The Windows executable is portable. `--install` (what winget and the
Microsoft Store run, and About's offer) copies the running exe to
`%LOCALAPPDATA%\Programs\HVAC Network Scanner`, under another name first and
renamed into place (a running copy there is renamed aside: Windows lets a
running exe be renamed, not overwritten), makes a Start menu shortcut through
the shell's IShellLink (ctypes, no pywin32), and writes the Installed apps
entry and App Paths under HKCU. Its key name, `HVAC Network Scanner`, is
winget's ProductCode: it never changes. The exit code is all winget sees;
the reason for a failure goes to the update log.

The installed copy updates itself like any copy; `refresh_version` sets the
entry's DisplayVersion after a swap (in the downloaded exe's
`finish_update`) and as the window starts. `--uninstall [--quiet]` removes
the shortcut and the keys, and the installed copy: at once if it is not the
one running, otherwise a hidden `cmd` deletes it (renamed first, so a copy
installed again meanwhile is not the one deleted), the leftovers beside it
and the folder once the process has ended. The paths reach `cmd` through
environment variables read with delayed expansion, so no character in a
folder's name is taken as a command. The settings folder stays.

`packaging/test_install.ps1` runs it all on the built exe in CI.

### Updates (updater.py)

Each release carries `latest.json`: a payload (app name, version, date, and
the exe's file name, size and SHA-256) and an Ed25519 signature over it,
made by `packaging/signing.py` with a key that never leaves the maintainer's
machine. The app holds the public key (`update_key.py`) and checks it with
the pure-Python `ed25519.py`, so there is no extra dependency.

The GUI checks once a day (and on **Check for updates**) on a worker thread,
reading `releases/latest/download/latest.json`. A manifest that fails the
signature or names another app is rejected (quietly on the daily check, with
a message when the user asked); one that is not newer means up to date. Install downloads
the exe from the release's own tag into a staging folder, refuses it unless
the size and hash match, then starts it with `--finish-update <target> <pid>`
and closes. The new copy waits for the old process to exit, renames the old
exe to `.old`, copies itself in, and starts the result with `--updated`,
which deletes the `.old` copy and says so in the log. If the copy fails, the
old exe is put back and started with `--update-failed`. Each step goes to
`update.log` in the settings folder. `HVAC_UPDATE_URL` points the check at
another URL or a local folder, for testing. `packaging/test_update.ps1` runs
the whole thing on every executable build: the previous release (or the
build itself) updates to the new exe from a folder signed with a throwaway
key, then the build installs an update the way a closing window does.

With **Install updates automatically** on (the default from 2.13) the daily
check downloads a new release without asking or showing progress, and the
header offers **Restart to update to …**. Closing the window starts the swap
with `--no-restart` after the usual arguments: the new copy swaps itself in,
deletes the `.old` exe and starts nothing; the next start (`tidy`) removes the
staging folder and the log says "Updated to …" because the settings remember
the last version run. A window left open checks again once a day.

### The advisory list (advisories.py)

`hvac_scanner/advisories.json` holds the entries: an advisory ID, the vendor
and model regex a device's reported identity must match, the property holding
its version (and an optional regex on it, for a product line or a release),
the version to update to or `no_fix`, CVEs, CVSS, a note, and the CSAF
revision it came from. `for_device` compares versions component by component;
a version too short to place is "check".

`tools/advisory_watch.py` builds the entries. It reads CISA's CSAF feed
(github.com/cisagov/CSAF), fetches the advisories whose titles name a watched
vendor, and maps each product to a `FAMILY` (CSAF product name to the model
name devices report). A product's fix is its range's upper bound, or a later
version a vendor fix names (Trane's 6.30.2313 against CISA's "<6.3.2310");
"all versions" with no fix is `no_fix`; anything else is "check". Desigo CC is
split by release, matched on the version it reports (9.00 is V9). Entries made
by hand (`"auto": false`) are kept. Building-automation products no family
covers become GitHub issues, unless the advisory lists them only as not
affected. The `Advisories` workflow runs it daily (and when
the list or the tool changes on main), bumps the serial on any change, and
signs `data/advisories.signed.json` with a key held as the
`ADVISORY_SIGNING_KEY` secret. That key's public half is
`ADVISORY_PUBLIC_KEY`, separate from the update key: it can sign the list and
nothing else.

The GUI's daily check downloads the signed copy (`refresh`), verifies it and
keeps it in the settings folder; `current()` uses whichever of it and the
built-in list has the higher serial, so an old copy served again is ignored.
`HVAC_ADVISORIES_URL` points the download elsewhere, for testing.

## Data flow

```
ScanOptions
    │
    ▼
ScanEngine.run()
    │
    ├── _scan_bacnet()
    │     ├── Who-Is per broadcast domain   → codec.parse_iam() (Forwarded-NPDU aware)
    │     ├── _discover_unicast()           → BACnetClient.discover_unicast()
    │     ├── _inventory_bbmds()            → BACnetClient.read_bbmd_tables() (Read-BDT/FDT)
    │     ├── _deep_scan_devices()          → _deep_read() per device, grouped by IP
    │     │                                   (points, then trend logs / schedules /
    │     │                                   network ports via _apply_metadata())
    │     └── _scan_mstp()                  → routers, directed Who-Is, deep scans
    │           └── _scan_remote_mstp()     → routers found by unicast: Network Port
    │                                         networks, unicast routed Who-Is,
    │                                         optional probe_mstp_macs()
    │
    ├── _scan_modbus()      → ModbusScanner (netsweep + per-host sessions)
    ├── _scan_p2()          → P2Scanner (netsweep + one probe per open TCP/5033)
    ├── _scan_knx()         → KNXScanner (one-socket description requests, UDP 3671)
    ├── _scan_services()    → HVACServiceScanner (netsweep + per-host probes,
    │                          then BACnet/SC hubs named in Network Ports)
    ├── _scan_snmp()        → SNMPScanner (one-socket fan-out)
    └── _refingerprint()    → fingerprint_device() with same-IP services
    │
    ▼
ScanResult
    ├── .to_dict()                   → JSON-safe dict
    ├── .write_json(path)            → JSON file
    ├── .write_csv(path)             → device CSV
    ├── .write_points_csv(path)      → point list CSV
    └── .write_classification_report(path)
```

## Adding a new vendor fingerprint

1. Extend `BACNET_VENDORS` in `constants.py` if the vendor ID isn't there.
2. Add a new branch in `fingerprint_device()` in `fingerprint.py` that
   uses the combination of `vendor_id`, `max_apdu`, `instance`, service
   banners, and MSTP routing to identify the model.
3. Add a test in `tests/test_fingerprint.py`.

## Adding a new protocol

1. Create a new scanner module following the pattern of `modbus.py` or
   `snmp.py`: class with a `scan_network()` method taking `stop_event` and
   `progress`, callback for logging, all sockets closed on every path. Use
   `netsweep.tcp_sweep` for a TCP port sweep.
2. Add a scan pass in `ScanEngine` that calls it with every target at once,
   tags results with `protocol`, and accumulates them into `result.devices`.
3. Add a protocol toggle to `ScanOptions`.
4. Add the corresponding flag to `cli.py` and the checkbox to `gui.py`.
5. Add tests for anything parser-like in a new `tests/test_<proto>.py`, and
   a simulated device to `tools/sim_site.py` if it can be exercised end to
   end.
