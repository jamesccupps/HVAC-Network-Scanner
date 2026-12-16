# CLI Usage

The scanner ships with a headless CLI suitable for scheduled audits, CI
pipelines, and unattended operation on servers without a display.

```bash
python -m hvac_scanner.cli [OPTIONS] NETWORKS...
```

If you installed with `pip install -e .`, the console script `hvac-scanner`
is also on your PATH and is equivalent.

## Flag reference

### Required

| Flag | Description |
|------|-------------|
| `NETWORKS` | One or more targets: CIDR (`192.168.1.0/24`), single host, last-octet range (`10.0.0.2-100`), full range (`10.0.0.2-10.0.0.12`), space- or comma-separated. A target that will not parse exits 1 before anything is sent. Optional with `--profile`. |

### Site profiles

| Flag | Description |
|------|-------------|
| `--profile NAME` | Scan a site profile saved in the GUI (Site, Save…): its targets and options. Targets and flags given on the command line take precedence over the profile's. |
| `--list-profiles` | List the saved profiles and their targets, then exit. |
| `--settings-file PATH` | The settings file that holds the profiles. Defaults to the GUI's own (`%APPDATA%\HVACNetworkScanner\settings.json` on Windows, `~/.config/hvac-scanner/settings.json` elsewhere). |

### General

| Flag | Default | Description |
|------|---------|-------------|
| `--timeout SECONDS` | `5` | Per-operation timeout, 0.1 to 300: the longest wait. A BACnet device that has answered a few requests gets four times its slowest recent reply instead (at least 1 s), so a device that drops requests costs about a second per drop. BACnet-heavy devices may benefit from 8–10. |
| `--rate-limit MS` | `0` | Minimum ms between BACnet packets to the same IP. Set to `50` for small field controllers (UC400, FEC, BASRT). |
| `--max-objects N` | unset | Ceiling on BACnet objects enumerated per device, applied on top of the vendor-aware profile cap. Whatever the profile says, no device is enumerated past 20,000 objects unless this is set higher. |
| `--max-hosts N` | `65536` | Refuse to scan more than N addresses in total, across all targets. A guard against a mistyped prefix. |
| `--allow-public` | off | Scan targets that include public internet addresses. Without it they are refused (exit 1), naming them: a mistyped first octet turns a site's private range into somebody else's network. Private, loopback, shared (100.64.0.0/10) and documentation ranges never need it. |
| `--scan-depth LEVEL` | `normal` | `devices` reads only each device's identity (name, model, vendor, firmware): the fastest inventory, no points. `quick` samples ~5% of each device's points, `normal` honours the vendor-aware caps, `full` reads every object. |
| `--device-time-limit SECONDS` | `180` | Most time one device's deep scan may take; past it the scan keeps what was read, marks the device partial (`cut_short` in the JSON) and moves on. `0` = no limit. |
| `--broadcast IP` | auto | Override the computed Who-Is broadcast target. Rarely needed: the broadcast is derived from the target syntax automatically. |
| `--no-rpm` | off | Disable `ReadPropertyMultiple`. Use if a specific device misbehaves with RPM requests. Costs roughly two orders of magnitude more round trips on a large controller. |
| `--bacnet-workers N` | `4` | BACnet devices deep-scanned at once. Each worker owns one IP address — a router and the MS/TP devices behind it share one — so no device sees more than one request at a time either way. `1` scans strictly one device after another. |
| `--snmp-community NAME` | `public` | SNMP community to try. Repeat the flag for several; each is tried only against hosts that stayed silent for the previous one. A community is a password of sorts: an agent may log or trap a wrong one. Exports record a community other than `public` or `private` only as `(custom)`. |
| `--version` | | Print the version and exit. |

### Large-network probing

| Flag | Default | Description |
|------|---------|-------------|
| `--whois-chunk SIZE` | `0` | Split Who-Is into instance ranges of this size instead of one global broadcast. On a busy multi-building segment a single global Who-Is makes every device answer at once; chunking spreads the replies out. After each range with no answer the next range is twice as wide, back to SIZE at the first answer, so the whole instance space is covered in a dozen or so requests past the last device. `0` disables. |
| `--whois-max-instance N` | `4194303` | Upper bound when chunking. Only used with `--whois-chunk`. |
| `--whois-chunk-delay MS` | `50` | Pause between chunked broadcasts. |

### Protocol toggles

All protocols are enabled by default on the command line. Any flag turns the corresponding protocol off.

The window starts with **Services off** (TVs, printers and PCs answer its HTTP and TLS probes, and on an office network that floods the results), so the same targets give a different result there unless you tick it. Add `--no-services` for the window's default set.

| Flag | Effect |
|------|--------|
| `--no-bacnet` | Skip BACnet/IP `Who-Is` discovery. |
| `--no-mstp` | Skip `Who-Is-Router-To-Network` and MSTP enumeration. |
| `--no-modbus` | Skip Modbus TCP sweep. |
| `--no-services` | Skip the HVAC-services TCP port scan. |
| `--no-snmp` | Skip SNMP `sysDescr` probe. |
| `--no-knx` | Skip KNXnet/IP gateway detection (one description request per target on UDP 3671). |
| `--no-lon` | Skip LonWorks/IP (IP-852) detection (one device configuration request per target on UDP 1628; nothing configured or joined). |
| `--no-gateways` | Skip serial gateway detection (Moxa's identify request per target on UDP 4800; never its credential functions). |
| `--no-p2` | Skip Siemens APOGEE P2 detection on TCP/5033 (one identify frame with a foreign BLN name per open port; no handshake, nothing registered). |
| `--no-deep` | Skip deep-scan. Discovery only — no object lists, no register reads. |
| `--no-metadata` | Skip trend log, schedule, calendar and Network Port metadata in the deep scan. |
| `--no-bbmd-tables` | Skip reading BBMDs' broadcast and foreign-device tables. |
| `--bacnet-only` | Shortcut for `--no-modbus --no-services --no-snmp --no-p2 --no-knx --no-lon --no-gateways`. |

### Output

| Flag | Description |
|------|-------------|
| `--json PATH` | Write structured results to a JSON file. Its `coverage` block records the options, whether the scan was stopped, and which passes ran (`scanned`, `off`, `failed`, `skipped: why`, `stopped partway`, `stopped before it ran`); also `bacnet_port` (the UDP port BACnet ran on: not 47808 when another program held it), `local_address` (the address the scan went out from) `outside_targets` (devices that answered from outside the targets and were not scanned, counted by /24), `remote_mstp` (set when BACnet devices were reached from another subnet and MS/TP devices behind routers there may be missing: `bbmd` to register with, `subnets`, and `networks` that stayed silent) and `seconds` (how long each pass took; `side_by_side` is the wall time of the KNXnet/IP, LonWorks/IP, gateway and SNMP passes, which run together). Each BACnet device carries `scan_seconds`, `requests` (`sent`, `unanswered`) and, if the per-device time limit or Stop cut it short, `cut_short`; its `properties` add, where the device answers them, `system_status`, `database_revision`, `serial_number`, `last_restart_reason`, `local_time`, `clock_offset_s` (seconds ahead of this computer's clock, negative when behind), `utc_offset_min` and `dst`. A faulted point carries `reliability` and says it in its status: `fault (no sensor)`. SNMP devices carry `sys_name`, `sys_location`, `sys_contact`, `sys_object_id` and `uptime`; web services `redirect` and `auth_realm`; EtherNet/IP services `cip`; Modbus devices `product_name`, `model_name`, `vendor_url` and `user_application_name` where offered. |
| `--csv PATH` | Write results as CSV (UTF-8 BOM, Excel-friendly). A device-supplied value that a spreadsheet would read as a formula (starting `=`, `+`, `-`, `@`) is written as text. |
| `--points-csv PATH` | Write the point list: one row per BACnet point and Modbus register, with value, units and status. |
| `--findings PATH` | Write the report's findings for a ticketing system or a spreadsheet: CSV with one row per item (`Severity`, `Finding`, `Item`, `Details`), or JSON when PATH ends in `.json` (each finding with its explanation, columns and rows). |
| `--html PATH` | Write a self-contained HTML survey report: findings ranked by severity, device inventory, open services. `python -m hvac_scanner.report scan.json -o out.html` builds the same report from a saved JSON export. |
| `--update-advisories` | Download the latest signed advisory list before scanning (the GUI does this daily); on its own, just that. A failure only warns. |
| `--export-classification PATH` | Write a plain-text report of how each BACnet device was classified: which profile matched, the cap applied, and the observed object count. Devices are numbered: no addresses, instance numbers, names or point values. Intended for attaching to a public issue when submitting a device profile for hardware the project has not seen. |
| `--print FORMAT` | Stdout: `summary` (default), `table`, `json`, `none`. |
| `--quiet` / `-q` | Suppress progress log on stderr. |
| `--verbose` / `-v` | Enable DEBUG logging. |

### Baseline comparison

| Flag | Description |
|------|-------------|
| `--baseline PATH` | Compare this scan against a previous JSON export. Read before scanning: a missing file exits 1 (unless `--save-baseline` will create it), and so does a damaged one. |
| `--save-baseline PATH` | Write this scan for the next comparison. Written even when changes were found, so a schedule rolls forward, but not after a partial scan (stopped, or a pass skipped or failed): the last complete one stays. Written to a temporary file first and moved into place. |
| `--compare OLD NEW` | Compare two saved scans (JSON exports) and scan nothing. Takes `--diff-output` and `--fail-on-change`; exits 1 if either file cannot be read. |
| `--diff-output PATH` | Write the comparison to a file; `.json` for JSON, anything else for text. Defaults to stdout. |
| `--fail-on-change` | Exit 4 when the scan differs from the baseline. |

BACnet devices are matched on their device instance rather than their address,
so a controller that moves IP is reported as an address change rather than as
one device disappearing and an unrelated one appearing. An instance number that
more than one device answers to is matched on instance and address (with the
MS/TP network and MAC) instead, and listed under DUPLICATE DEVICE INSTANCES.
Present values are not compared — they differ on every scan and would bury the
signal. Object counts are compared only between scans at the same depth and
object cap, and not for a device the time limit cut short. A changed database
revision means the device's program or database was changed. Devices of a
protocol that one of the two scans did not cover are listed as not compared,
neither new nor gone.

### Cross-subnet discovery

| Flag | Description |
|------|-------------|
| `--bbmd IP` | Register as a Foreign Device with this BBMD and send Who-Is through it. Discovers subnets the scanner cannot broadcast to. Registering is a write — the one this tool makes: it adds an entry to the BBMD's foreign-device table. |
| `--bbmd-ttl SECONDS` | Registration lease, 10–300, default 60. Renewed automatically during long scans; the entry expires on its own (TTL plus 30 s) once renewals stop. |
| `--unicast {auto,always,off}` | Unicast discovery for targets a broadcast cannot reach. Default `auto`. |
| `--mstp-probe` | For MS/TP networks behind a router on another subnet, ask each MS/TP address in turn, two at a time. A few minutes per network. |

A Who-Is is a broadcast, and broadcasts do not cross a router. There are two
ways round that:

- **Unicast discovery** (`--unicast`, on by default in `auto` mode) asks each
  target address directly with a ReadProperty of the Device object at the
  wildcard instance 4194303, which any BACnet device answers as if addressed
  to its own instance. `auto` probes target addresses that are on a
  different /24 from every local interface and did not answer the broadcast —
  the usual case when the building system sits on its own VLAN — up to 1,024
  of them. Answers that reach the scanner from another subnet (relayed by
  a BBMD, or sent straight back by the BBMD itself) do not show that a
  broadcast covers it, so that subnet's silent addresses are still probed,
  and asked a second time when anything there answered. `always` probes every silent target. Devices on pre-2004 stacks
  answer the wildcard with an error; they are counted in the log but need a
  BBMD or a scan from their own subnet. The MS/TP networks behind a router
  found this way are taken from the router's Network Port objects and asked
  with a Who-Is routed through it; devices that answer the requester
  directly turn up. Devices that only broadcast their I-Am cannot answer
  across the subnet boundary — `--mstp-probe` finds those by asking each
  MS/TP address (0 to the port's max master) with a confirmed read, two
  at a time with at least three seconds for each answer and the rate limit
  between them: a few minutes per network.
- **A BBMD** (`--bbmd`) relays broadcasts for you and also reaches MS/TP
  devices behind remote routers. If registration fails the BACnet pass is
  skipped rather than quietly falling back to a local broadcast, which would
  report an empty network and look like a clean result. Devices relayed by
  the BBMD are reported at their own addresses, not the BBMD's.

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | Scan completed, every pass that was asked for ran (may be zero devices) |
| 1 | Invalid arguments: a bad flag or value, a target that will not parse, more addresses than `--max-hosts`, public addresses without `--allow-public`, a missing or damaged `--baseline` |
| 2 | Interrupted via Ctrl-C / SIGINT (results are partial) |
| 3 | Internal error (see log) |
| 4 | Scan completed but differed from the baseline (`--fail-on-change` only) |
| 5 | Scan finished but a pass was skipped or failed (a BBMD that didn't answer, say), so the results are partial. Comes before 4: a baseline comparison leaves out the devices of that protocol ("not compared") instead of calling them gone. A warning on stderr names the pass, `-q` included. |

## Examples

### Quick discovery

```bash
python -m hvac_scanner.cli 192.168.1.0/24
```

### Full scan with exports

```bash
python -m hvac_scanner.cli 10.0.0.0/24 \
    --json scan.json \
    --csv  scan.csv
```

### BACnet-only, conservative rate limiting

```bash
python -m hvac_scanner.cli 192.168.5.0/24 \
    --bacnet-only \
    --rate-limit 50 \
    --timeout 8
```

Good default for buildings with small JACEs, UC400s, FECs, or BASRT routers
that will rate-limit or crash under a firehose of RPM requests.

### Silent scheduled run

```bash
python -m hvac_scanner.cli 192.168.5.0/24 \
    --json /var/log/bas-scan-$(date +%Y%m%d).json \
    --quiet
```

### Nightly change monitoring

The case the baseline flags exist for: run unattended, stay silent when
nothing moved, and produce a report when something did.

```bash
python -m hvac_scanner.cli 10.0.0.0/24 \
    --baseline C:\\BAS\\baseline.json \
    --save-baseline C:\\BAS\\baseline.json \
    --diff-output C:\\BAS\\changes.txt \
    --fail-on-change --quiet --print none
```

Exit code 4 means the network differs from last night. In Task Scheduler, set
the action's "Restart on failure" off and use the exit code to drive whatever
alerting you already have; `changes.txt` holds the detail. Because
`--save-baseline` writes the same path it compared against, each run reports
that night's delta rather than repeating the same drift forever.

The first run has no baseline to compare against; create one with a plain
`--save-baseline` and no `--baseline`.

### Scanning a BAS VLAN from another subnet

```bash
python -m hvac_scanner.cli 10.50.20.0/24 --unicast always --rate-limit 20
```

The laptop is on the office network and the controllers on their own VLAN;
the firewall routes UDP 47808 between them but a broadcast never crosses.
`auto` would already probe this target because it is not on a local /24;
`always` also covers a target that *is* on a local /24 but whose devices
sit behind something that eats broadcasts.

### Finding MS/TP devices behind a remote router

```bash
python -m hvac_scanner.cli 10.50.20.0/24 --unicast always --mstp-probe
```

Without `--mstp-probe` the scan still finds the routers and their networks
and asks each network with a routed Who-Is; the log names any network that
did not answer and the BBMD (if one was found) that would reach it.

### Running a saved site

```bash
python -m hvac_scanner.cli --list-profiles
python -m hvac_scanner.cli --profile "Building A" --html building-a.html --quiet
```

### Scanning several buildings from one host

```bash
python -m hvac_scanner.cli 10.20.30.0/24 --bbmd 10.20.30.1 --rate-limit 50
```

The target list still bounds which devices are deep-scanned; `--bbmd` only
changes how the Who-Is gets there.

### Piping table output

```bash
python -m hvac_scanner.cli 10.0.0.0/24 --print table --quiet
```

## Scheduling

### Windows Task Scheduler

Save the following to `bas-scan-task.xml` and import with
`schtasks /Create /XML bas-scan-task.xml /TN "HVAC-Scan-Daily"`.

Edit the `Arguments` line (network, output path) and the installation path
under `Command` before importing.

```xml
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Nightly HVAC/BAS network discovery audit</Description>
    <Author>HVAC-Network-Scanner</Author>
  </RegistrationInfo>
  <Triggers>
    <CalendarTrigger>
      <StartBoundary>2026-01-01T02:30:00</StartBoundary>
      <Enabled>true</Enabled>
      <ScheduleByDay>
        <DaysInterval>1</DaysInterval>
      </ScheduleByDay>
    </CalendarTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>true</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT2H</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>C:\Python312\python.exe</Command>
      <Arguments>-m hvac_scanner.cli 192.168.5.0/24 --json C:\Audits\bas-scan.json --rate-limit 50 --quiet</Arguments>
      <WorkingDirectory>C:\Users\JamesCupps\src\HVAC-Network-Scanner</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
```

The `ExecutionTimeLimit` of `PT2H` (two hours) is a safety bound — a full
/24 scan with deep reads against BACnet and Modbus finishes in well under
that on a normal BAS network.

### cron (Linux)

```cron
# Daily at 02:30 — discover devices and save to timestamped JSON
30 2 * * * /usr/bin/python3 -m hvac_scanner.cli 192.168.5.0/24 \
    --json /var/log/bas-scan-$(date +\%Y\%m\%d).json \
    --rate-limit 50 --quiet
```

Paths and the cron user running this need write access to the output
directory. `--quiet` keeps cron from emailing on every run.

## Chaining with other tools

JSON output is designed to be consumable by other tools. Example with `jq`:

```bash
# List all Trane controllers on the network
python -m hvac_scanner.cli 192.168.5.0/24 --print json --quiet \
    | jq '.devices[] | select(.vendor_id == 2)'

# Get just the IPs of devices with default credentials exposed
python -m hvac_scanner.cli 192.168.5.0/24 --json scan.json --print none \
    && jq -r '.devices[] | select(.default_creds != "") | .ip' scan.json
```

`--print json` writes the same JSON as `--json` to stdout; `--json -` would
write a file named `-`.
