# Roadmap

What is planned or under consideration, roughly in priority order within each
section. Nothing here is a promise of a date. If something you need is
missing, open an issue — that is how items get onto this list and how they
move up it.

Shipped work moves to [CHANGELOG.md](CHANGELOG.md): most recently findings
in the window, saved scans and `--compare`, controller status and clocks,
fault reasons and faster sweeps (2.17.0), PyPI releases and checks of the
BBMD tables (2.15.0), two rounds of fixes from
external reviews (2.14), code-signed builds (2.13.1), the self-updating
advisory list (2.13.0), LonWorks/IP detection and OPC UA identity (2.11.0)
and the in-app updater (2.10.0).

## Next

### Siemens APOGEE devices

APOGEE panels on firmware revision 2.x (PXC, PME1252, PXME V2.8.x) speak
Siemens' proprietary P2 protocol over Ethernet rather than BACnet/IP. They
have IP addresses, Desigo CC or Insight may be actively managing them, and
until 2.7.0 the scanner reported nothing more than a "did not respond to
Who-Is" note — an APOGEE-heavy building looked empty.

Planned, in stages:

1. **Detect — shipped in 2.7.0.** Each open TCP/5033 gets one P2 identify
   frame with a BLN name no site uses; a field panel resets at its access
   gate and a supervisor closes, both before processing and without a
   node-table entry. Panels and supervisors are reported as such.
2. **Identify.** Pull what the panel will say about itself without
   credentials — panel name, node, firmware revision — so the inventory
   distinguishes a PXC Modular from a PXC Compact and flags the firmware 2.x
   units that are candidates for a 3.x (BACnet/IP) upgrade. The blocker is
   that any session past the access gate needs the site's BLN name, and a
   handshake with a new identity writes a permanent node-table entry on the
   panel. So this stage would be opt-in, take the BLN name from the user,
   and say plainly what it leaves behind.
3. **Enumerate points**, if it can be done safely and read-only. The
   protocol work already exists in the
   [P2 scanner and Wireshark dissector](https://github.com/jamesccupps/P2_Wireshark_Dissector_And_P2_Scanner)
   project; the question is how much of it belongs here versus being called
   from here.

Constraints carried over from [CONTRIBUTING.md](CONTRIBUTING.md): clean-room,
pcap-derived protocol knowledge only, never anything derived from decompiled
vendor software, and never a write to a panel.

### BACnet

- **Which points alarm where**: each point's own notification class
  (`notificationClass` on objects with intrinsic reporting), so the alarm
  routing inventory can say which points report through a class with no
  recipients.
- **BACnet/SC identity**: with a certificate the site provides, read the
  hub's own Device object. Opt-in, since it joins the secure network.
- **What each device supports**: read `protocolServicesSupported` once per
  device, skip ReadPropertyMultiple where it is not, and show the list.
- **Give up on a silent device sooner**: one that answers I-Am but no reads
  costs about a minute today, one after another behind a router.

### Reports and the operator

From the 2026-11-06 review's feature ideas:

- **A "gentle" preset**: rate-limited routed traffic, one device at a time,
  MS/TP-length timeouts and a summary of what the scan will send before it
  starts (hosts, protocols, estimated load).
- **A share-safe export**: hosts as H1…Hn, with serials, locations, host IDs
  and communities removed, for sending a scan to a vendor.
- **GUI**: a visible keyboard focus, keyboard access to the right-click
  actions, and rescaling when the window moves between monitors.

From the 2026-11-21 review:

- **Who holds an override**: for overridden commandable points, the
  priority that holds the value (8 is an operator).
- **A report that is easy to move around in**: a contents line with counts,
  and long tables that fold.
- **Rescan only what was cut short**: the devices that hit the time limit,
  again with a longer limit, merged into the same result.

### Speed

Most of a scan is fixed waits, not work (one site's devices-only scan: 98 s,
of which 6.6 s reading).

- **The TCP passes beside BACnet**: Modbus, P2 and Services use other ports
  than BACnet and could run during its discovery waits (the one-request UDP
  passes run side by side since 2.17). It changes how much the scanner sends
  at once, so it comes with a check of the rate limit and the "gentle"
  preset.
- **Shorter Who-Is and MS/TP waits**, set from the last-answer times the
  scan log carries since 2.16 (the unicast probe and BBMD reads end once
  answers stop since 2.17; MS/TP devices answer slowly, so those wait).

## Later / under consideration

- JCI N2 detection (detection only, same constraints as APOGEE).
- Modbus RTU-over-TCP gateways that only answer specific unit IDs.
- A packaged Linux build (AppImage) of the GUI. Until then, `pipx install
  hvac-network-scanner` runs it anywhere with Python 3.10 or newer.

## Not planned

- Anything that writes to a device, changes a setpoint, or logs in with the
  default credentials it lists. The scanner reports; it does not act.
