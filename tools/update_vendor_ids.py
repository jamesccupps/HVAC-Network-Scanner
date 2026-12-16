"""Refresh BACNET_VENDORS in hvac_scanner/constants.py from ASHRAE's registry.

    python tools/update_vendor_ids.py            # fetch, rewrite, print what changed
    python tools/update_vendor_ids.py --check    # print what would change, write nothing

The registry (https://bacnet.org/assigned-vendor-ids/) is one HTML table:
vendor ID, organization, contact person, address. Only the first two are
kept: the contacts are people's names and addresses, and the scanner has no
use for them. Names already in the table stay as they are (shown without
legal suffixes: "Johnson Controls", not "Johnson Controls, Inc."); new IDs
are added in the same style. The table in constants.py is rewritten between
its `BACNET_VENDORS = {` line and the closing brace; nothing else in the file
changes.
"""

from __future__ import annotations

import argparse
import html.parser
import re
import sys
import urllib.request
from pathlib import Path

REGISTRY = "https://bacnet.org/assigned-vendor-ids/"
CONSTANTS = Path(__file__).resolve().parent.parent / "hvac_scanner" / "constants.py"
MAX_PAGE = 8 * 1024 * 1024


class _Table(html.parser.HTMLParser):
    """The cells of every table row, as text."""

    def __init__(self) -> None:
        super().__init__()
        self.rows: list[list[str]] = []
        self._cell: list[str] | None = None

    def handle_starttag(self, tag, attrs):
        if tag == 'tr':
            self.rows.append([])
        elif tag in ('td', 'th') and self.rows:
            self._cell = []
        elif tag == 'br' and self._cell is not None:
            self._cell.append(' ')

    def handle_endtag(self, tag):
        if tag in ('td', 'th') and self._cell is not None:
            self.rows[-1].append(' '.join(''.join(self._cell).split()))
            self._cell = None

    def handle_data(self, data):
        if self._cell is not None:
            self._cell.append(data)


def parse_registry(page: str) -> dict[int, str]:
    """{vendor ID: organization} from the registry page."""
    table = _Table()
    table.feed(page)
    out: dict[int, str] = {}
    for row in table.rows:
        if len(row) >= 2 and row[0].isdigit() and row[1]:
            out[int(row[0])] = row[1]
    return out


# One legal form at the end of a new name (its spaces already single), as
# the table shows names without them. Removed one at a time: a repeated
# group in the pattern itself backtracks badly on a long run of spaces.
_SUFFIX = re.compile(
    r",? (?:Inc\.?|Incorporated|Corp\.?|Corporation|Co\., ?Ltd\.?|Co\. Ltd\.?|Co\.?|"
    r"Ltd\.?|Limited|LLC|L\.L\.C\.|GmbH|AG|S\.A\.|SAS|B\.V\.|BV|N\.V\.|"
    r"Pty\.? ?Ltd\.?|Pte\.? ?Ltd\.?|plc|PLC)$")


def short_name(name: str) -> str:
    name = ' '.join(name.replace('\u2019', "'").split())
    while True:
        cut = _SUFFIX.sub('', name)
        if cut == name or not cut:
            break
        name = cut
    return name.rstrip(' ,') or name


def render(vendors: dict[int, str]) -> str:
    """The table as constants.py has always written it: double quotes."""
    def quoted(name: str) -> str:
        return '"' + name.replace('\\', '\\\\').replace('"', '\\"') + '"'
    lines = ["BACNET_VENDORS = {"]
    lines += [f"    {vid}: {quoted(name)}," for vid, name in sorted(vendors.items())]
    return "\n".join(lines) + "\n}"


def replace_table(source: str, vendors: dict[int, str]) -> str:
    m = re.search(r"^BACNET_VENDORS = \{\n.*?^\}", source, re.S | re.M)
    if not m:
        raise SystemExit("BACNET_VENDORS not found in constants.py")
    return source[:m.start()] + render(vendors) + source[m.end():]


def current(source: str) -> dict[int, str]:
    m = re.search(r"^BACNET_VENDORS = (\{\n.*?^\})", source, re.S | re.M)
    ns: dict = {}
    exec("v = " + m.group(1), ns)                   # our own file
    return ns['v']


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--check", action="store_true", help="show the changes, write nothing")
    args = p.parse_args(argv)
    req = urllib.request.Request(REGISTRY, headers={"User-Agent": "HVAC-Network-Scanner tools"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        page = resp.read(MAX_PAGE).decode('utf-8', errors='replace')
    fresh = parse_registry(page)
    if len(fresh) < 500 or 2 not in fresh:
        print(f"The registry page gave {len(fresh)} vendors; not trusting it.", file=sys.stderr)
        return 1
    raw = CONSTANTS.read_bytes().decode('utf-8')
    crlf = '\r\n' in raw
    source = raw.replace('\r\n', '\n')
    old = current(source)
    added = sorted(set(fresh) - set(old))
    renamed = sorted(k for k in set(fresh) & set(old) if fresh[k] != old[k])
    gone = sorted(set(old) - set(fresh))
    renamed = [k for k in renamed if short_name(fresh[k]) != old[k]]
    print(f"{len(fresh)} vendors (was {len(old)}): {len(added)} new, "
          f"{len(renamed)} named differently there (kept as they are), "
          f"{len(gone)} no longer listed")
    for k in gone:
        print(f"  {k}: {old[k]!r} not in the registry (kept)")
    if args.check:
        return 0
    merged = {**{k: short_name(v) for k, v in fresh.items()}, **old}
    text = replace_table(source, merged)
    CONSTANTS.write_bytes((text.replace('\n', '\r\n') if crlf else text).encode('utf-8'))
    print(f"Wrote {CONSTANTS}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
