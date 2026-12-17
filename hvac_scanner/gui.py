"""
Tk GUI for the HVAC Network Scanner.

A thin wrapper over the shared ScanEngine, so the CLI and GUI produce
identical results from the same inputs. Standard library only: ttk with a
custom dark theme, no third-party widgets.

Threading: the scan runs on a worker thread and never touches Tk. Everything
it reports — log lines, finished devices, progress — goes onto a queue that
the Tk thread drains every 100 ms (`_pump`). Until v2.7 each log line was a
separate `root.after(0, ...)` call made from the worker thread, which Tk does
not promise to tolerate, and which on a large deep scan meant thousands of
individual redraws of the log.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import logging
import math
import os
import queue
import re
import subprocess
import sys
import threading
import time
import tkinter as tk
import webbrowser
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk
from tkinter import font as tkfont
from typing import Any, Optional

from . import __version__, limits
from . import settings as settings_mod
from .device_profiles import SCAN_DEPTHS
from .engine import ScanEngine, ScanOptions, ScanResult
from .fingerprint import shown_model
from .report import (build_findings, clock_difference, findings_table, recipient_summary,
                     trend_interval, trend_records, trend_state, week_summary)
from .text import clean_text, spreadsheet_cell

log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Theme
# ---------------------------------------------------------------------------
class Colors:
    BG_DARK      = "#0d1117"
    BG_PANEL     = "#161b22"
    BG_CARD      = "#1c2333"
    BG_ROW_ALT   = "#202938"
    BG_INPUT     = "#21262d"
    BORDER       = "#30363d"
    # Scrollbar thumb: it must stand out from the panels it sits on (it was
    # BG_INPUT on BG_CARD, two near-identical darks, and hard to find).
    SCROLL       = "#484f58"
    SCROLL_HOVER = "#6e7681"
    TEXT         = "#e6edf3"
    TEXT_DIM     = "#8b949e"
    ACCENT       = "#58a6ff"
    ACCENT_HOVER = "#79c0ff"
    ACCENT_DEEP  = "#1f6feb"
    GREEN        = "#3fb950"
    YELLOW       = "#d29922"
    RED          = "#f85149"
    ORANGE       = "#db6d28"
    PURPLE       = "#bc8cff"
    CYAN         = "#39c5cf"
    TEAL         = "#2ea043"


# What each protocol is drawn in, wherever it is named.
PROTOCOL_COLORS = {
    'BACnet': Colors.GREEN, 'MS/TP': Colors.CYAN, 'Modbus': Colors.YELLOW,
    'Services': Colors.ORANGE, 'SNMP': Colors.PURPLE, 'Points': Colors.ACCENT,
    'APOGEE': Colors.TEAL, 'LonWorks': "#a5d6ff", 'Gateways': "#d2a8ff",
}

# Settings the GUI remembers between runs (see settings.py).
_ADVANCED_DEFAULTS = {
    'timeout': "5", 'rate_limit': "0", 'whois_chunk': "0", 'workers': "4",
    'device_limit': "180",
    'unicast': "auto", 'bbmd': "", 'broadcast': "", 'max_objects': "",
    'communities': "public",
}
# The on/off options in the Advanced panel, with their defaults.
_ADVANCED_TOGGLES = {'deep_scan': True, 'use_rpm': True, 'read_metadata': True,
                     'read_bbmd_tables': True, 'mstp_mac_probe': False}

# Total addresses a scan may cover before the GUI asks first.
_CONFIRM_HOSTS = 1024

# How often the quiet update check runs (when it is on), and how often an
# open window looks whether that time has come.
_UPDATE_CHECK_EVERY_S = 24 * 3600
_UPDATE_RECHECK_MS = 3600 * 1000

_LOG_MAX_LINES = 20000
_HEADING = re.compile(r"[A-Z][A-Z /]{6,}")      # BACNET/IP DISCOVERY, not "SNMP:  1"


_GEOMETRY = re.compile(r"^(\d+)x(\d+)(?:([+-])(-?\d+)([+-])(-?\d+))?$")


def _onscreen_geometry(geo: str, screen: "tuple[int, int, int, int]") -> Optional[str]:
    """The saved window geometry to restore on `screen` (x, y, width, height
    of the whole desktop), or None to keep the default.

    The size is kept, shrunk to fit the desktop. The position is kept only if
    the top-left corner is on the desktop with room to grab the window: a
    laptop opened without the monitor it was closed on used to start with the
    window on no screen at all (audit 2026-11-21).
    """
    m = _GEOMETRY.match(geo.strip())
    if not m:
        return None
    sx, sy, sw, sh = screen
    w, h = min(int(m.group(1)), sw), min(int(m.group(2)), sh)
    if m.group(3) is None:
        return f"{w}x{h}"
    x = int(m.group(4)) * (-1 if m.group(3) == '-' else 1)
    y = int(m.group(6)) * (-1 if m.group(5) == '-' else 1)
    if m.group(3) == '-' or m.group(5) == '-':
        return f"{w}x{h}"                 # measured from the right or bottom: rare, drop
    if sx <= x <= sx + sw - 120 and sy <= y <= sy + sh - 60:
        return f"{w}x{h}+{x}+{y}"
    return f"{w}x{h}"


def _pick_font(candidates: list[str], fallback: str) -> str:
    try:
        families = set(tkfont.families())
    except tk.TclError:
        return fallback
    for name in candidates:
        if name in families:
            return name
    return tkfont.nametofont(fallback).actual('family')


class HVACNetworkScannerGUI:
    def __init__(self, root: "tk.Tk | tk.Toplevel",
                 settings_path: "Path | None" = None,
                 start_note: Optional[str] = None):
        self.root = root
        self.last_update_check = 0.0       # when the daily check last ran
        self.root.title(f"HVAC Network Scanner {__version__}")
        # Fit smaller laptop screens (leave room for the taskbar).
        w = min(1480, self.root.winfo_screenwidth() - 40)
        h = min(920, self.root.winfo_screenheight() - 90)
        self.root.geometry(f"{w}x{h}+20+20")
        self.root.configure(bg=Colors.BG_DARK)
        self.root.minsize(1100, 680)

        self.settings_path = settings_path
        self.result = None
        self._streamed: set[int] = set()
        self._streamed_points = 0
        self.scan_running = False
        self.stop_event = threading.Event()
        self._events: "queue.Queue[tuple[str, Any]]" = queue.Queue()
        self._sort_state: dict[str, tuple[str, bool]] = {}
        self._rows: dict[str, list[str]] = {}          # tree -> every row, in order
        self._shown: dict[str, int] = {}               # tree -> rows currently visible
        # Keyed by (table, iid): Tk numbers each table's rows from I001, so a
        # row ID alone names a row in every table.
        self._row_tags: dict[tuple, tuple] = {}         # tags besides striping
        self._values: dict[tuple, tuple] = {}           # its values, for sort/filter
        self._striped: set[tuple] = set()               # rows tagged "alt" now
        self._flagged_points = 0
        self._dev_by_iid: dict[str, dict] = {}
        self._raw_dirty = False
        self._filter_after: Optional[str] = None
        # Each table keeps its own filter: one box shared by all five left a
        # tab empty for text typed (or put there by Show points) on another.
        self._filters: dict[str, str] = {}             # tree -> its filter text
        self._filter_pending: set[str] = set()         # trees to re-filter
        self._filter_loading = False                   # box being set on a tab change
        self._public_ok: set[tuple[str, ...]] = set()  # public targets already agreed to
        self._pump_id: Optional[str] = None
        self._live_counts = {k: 0 for k in ('bacnet', 'mstp', 'modbus', 'services', 'snmp',
                                            'p2', 'knx', 'lon', 'gateways')}

        self.ui_font = _pick_font(["Segoe UI", "SF Pro Text", "Cantarell", "DejaVu Sans"],
                                  "TkDefaultFont")
        self.mono_font = _pick_font(["Cascadia Mono", "Consolas", "SF Mono", "DejaVu Sans Mono"],
                                    "TkFixedFont")

        self._set_icon()
        self._setup_styles()
        self._build_ui()
        self._bind_keys()
        data, problem = settings_mod.load_checked(settings_path)
        self._apply_settings(data)
        if problem:
            self.log_message(f"[!] {problem}")
        if start_note:
            self.log_message(start_note)
        elif settings_path is not None:
            self._note_silent_update(data)

        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.bind("<Destroy>", self._on_destroy, add="+")
        self._pump_id = self.root.after(100, self._pump)
        # The quiet daily check, only for the real app (tests and demos pass
        # no settings file) and never more than once a day.
        if (settings_path is not None and self.check_updates_var.get()
                and time.time() - self.last_update_check > _UPDATE_CHECK_EVERY_S):
            self.root.after(3000, lambda: self._check_for_update(quiet=True))
        if settings_path is not None:
            # A window left open for days still checks once a day.
            self._periodic_id = self.root.after(_UPDATE_RECHECK_MS, self._periodic_check)

    # -- styling ----------------------------------------------------------

    def _set_icon(self) -> None:
        try:
            from .icon import png_bytes
            self._icons = [tk.PhotoImage(data=base64.b64encode(png_bytes(n)))
                           for n in (64, 32, 16)]
            self.root.iconphoto(True, *self._icons)
        except (tk.TclError, ImportError):
            self._icons = []

    def _f(self, size: int = 10, weight: str = "normal", mono: bool = False):
        return (self.mono_font if mono else self.ui_font, size, weight)

    def _setup_styles(self) -> None:
        C = Colors
        style = ttk.Style(self.root)
        style.theme_use('clam')
        row_h = tkfont.Font(root=self.root, font=self._f(10)).metrics('linespace') + 10

        style.configure(".", background=C.BG_DARK, foreground=C.TEXT,
                        fieldbackground=C.BG_INPUT, bordercolor=C.BORDER,
                        lightcolor=C.BORDER, darkcolor=C.BORDER, troughcolor=C.BG_PANEL,
                        focuscolor=C.ACCENT, selectbackground=C.ACCENT_DEEP,
                        selectforeground=C.TEXT, insertcolor=C.TEXT, font=self._f(10))
        style.configure("Dark.TFrame", background=C.BG_DARK)
        style.configure("Card.TFrame", background=C.BG_PANEL)
        style.configure("Title.TLabel", background=C.BG_DARK, foreground=C.TEXT,
                        font=self._f(17, "bold"))
        style.configure("Version.TLabel", background=C.BG_DARK, foreground=C.TEXT_DIM,
                        font=self._f(10))
        style.configure("Header.TLabel", background=C.BG_PANEL, foreground=C.TEXT,
                        font=self._f(10, "bold"))
        style.configure("Info.TLabel", background=C.BG_PANEL, foreground=C.TEXT,
                        font=self._f(10))
        style.configure("Dim.TLabel", background=C.BG_PANEL, foreground=C.TEXT_DIM,
                        font=self._f(9))
        style.configure("DarkDim.TLabel", background=C.BG_DARK, foreground=C.TEXT_DIM,
                        font=self._f(9))
        style.configure("Status.TLabel", background=C.BG_DARK, foreground=C.GREEN,
                        font=self._f(10, "bold"))

        # Buttons
        for name, bg, fg, active in (
                ("Accent", C.ACCENT, "#0b1220", C.ACCENT_HOVER),
                ("Danger", C.RED, "#0b1220", "#ff7b72"),
                ("Ghost", C.BG_INPUT, C.TEXT, C.BORDER)):
            style.configure(f"{name}.TButton", background=bg, foreground=fg,
                            bordercolor=bg if name != "Ghost" else C.BORDER,
                            lightcolor=bg, darkcolor=bg, focusthickness=0,
                            font=self._f(10, "bold" if name != "Ghost" else "normal"),
                            padding=(16, 6))
            style.map(f"{name}.TButton",
                      background=[("disabled", C.BG_PANEL), ("pressed", active), ("active", active)],
                      foreground=[("disabled", C.TEXT_DIM)],
                      bordercolor=[("disabled", C.BORDER)],
                      lightcolor=[("disabled", C.BG_PANEL), ("active", active)],
                      darkcolor=[("disabled", C.BG_PANEL), ("active", active)])
        style.configure("Ghost.TMenubutton", background=C.BG_INPUT, foreground=C.TEXT,
                        bordercolor=C.BORDER, lightcolor=C.BG_INPUT, darkcolor=C.BG_INPUT,
                        arrowcolor=C.TEXT_DIM, padding=(14, 6), font=self._f(10))
        style.map("Ghost.TMenubutton",
                  background=[("disabled", C.BG_PANEL), ("active", C.BORDER)],
                  foreground=[("disabled", C.TEXT_DIM)])
        style.configure("Link.TButton", background=C.BG_PANEL, foreground=C.ACCENT,
                        bordercolor=C.BG_PANEL, lightcolor=C.BG_PANEL, darkcolor=C.BG_PANEL,
                        padding=(6, 2), font=self._f(9))
        style.map("Link.TButton", foreground=[("active", C.ACCENT_HOVER)],
                  background=[("active", C.BG_PANEL)])
        # The Advanced button while settings in it differ from the defaults.
        style.configure("Warn.TButton", background=C.BG_PANEL, foreground=C.YELLOW,
                        bordercolor=C.BG_PANEL, lightcolor=C.BG_PANEL, darkcolor=C.BG_PANEL,
                        padding=(6, 2), font=self._f(9, "bold"))
        style.map("Warn.TButton", foreground=[("active", C.ACCENT_HOVER)],
                  background=[("active", C.BG_PANEL)])

        # Inputs
        style.configure("TEntry", fieldbackground=C.BG_INPUT, foreground=C.TEXT,
                        bordercolor=C.BORDER, lightcolor=C.BG_INPUT, darkcolor=C.BG_INPUT,
                        insertcolor=C.TEXT, padding=(6, 4))
        style.map("TEntry", bordercolor=[("focus", C.ACCENT)],
                  lightcolor=[("focus", C.ACCENT)])
        style.configure("Error.TEntry", fieldbackground="#3a1d1d", bordercolor=C.RED)
        style.configure("TCheckbutton", background=C.BG_PANEL, foreground=C.TEXT,
                        indicatorbackground=C.BG_INPUT, indicatorforeground=C.ACCENT,
                        indicatorrelief="flat", focuscolor=C.BG_PANEL, font=self._f(10))
        style.map("TCheckbutton",
                  background=[("active", C.BG_PANEL)],
                  foreground=[("disabled", C.TEXT_DIM)],
                  indicatorbackground=[("selected", C.ACCENT_DEEP), ("active", C.BORDER)],
                  indicatorforeground=[("selected", "#ffffff")])
        style.configure("TCombobox", fieldbackground=C.BG_INPUT, background=C.BG_INPUT,
                        foreground=C.TEXT, arrowcolor=C.TEXT_DIM, bordercolor=C.BORDER,
                        lightcolor=C.BG_INPUT, darkcolor=C.BG_INPUT, padding=(6, 3))
        style.map("TCombobox", fieldbackground=[("readonly", C.BG_INPUT)],
                  foreground=[("readonly", C.TEXT)], bordercolor=[("focus", C.ACCENT)],
                  selectbackground=[("readonly", C.BG_INPUT)],
                  selectforeground=[("readonly", C.TEXT)])
        self.root.option_add("*TCombobox*Listbox.background", C.BG_INPUT)
        self.root.option_add("*TCombobox*Listbox.foreground", C.TEXT)
        self.root.option_add("*TCombobox*Listbox.selectBackground", C.ACCENT_DEEP)
        self.root.option_add("*TCombobox*Listbox.font", self._f(10))

        # Tables
        style.configure("Treeview", background=C.BG_CARD, foreground=C.TEXT,
                        fieldbackground=C.BG_CARD, rowheight=row_h, borderwidth=0,
                        font=self._f(10))
        style.configure("Treeview.Heading", background=C.BG_PANEL, foreground=C.TEXT_DIM,
                        relief="flat", borderwidth=0, padding=(6, 6), font=self._f(9, "bold"))
        style.map("Treeview.Heading", background=[("active", C.BG_INPUT)],
                  foreground=[("active", C.TEXT)])
        style.map("Treeview", background=[("selected", C.ACCENT_DEEP)],
                  foreground=[("selected", "#ffffff")])
        style.layout("Treeview", [("Treeview.treearea", {"sticky": "nswe"})])

        style.configure("TNotebook", background=C.BG_DARK, borderwidth=0,
                        tabmargins=(0, 4, 0, 0))
        style.configure("TNotebook.Tab", background=C.BG_DARK, foreground=C.TEXT_DIM,
                        padding=(16, 7), borderwidth=0, font=self._f(10))
        style.map("TNotebook.Tab",
                  background=[("selected", C.BG_CARD), ("active", C.BG_PANEL)],
                  foreground=[("selected", C.TEXT), ("active", C.TEXT)],
                  lightcolor=[("selected", C.ACCENT)])

        style.configure("TScrollbar", background=C.SCROLL, troughcolor=C.BG_PANEL,
                        bordercolor=C.BG_PANEL, arrowcolor=C.TEXT,
                        lightcolor=C.SCROLL, darkcolor=C.SCROLL, gripcount=0)
        style.map("TScrollbar",
                  background=[("pressed", C.TEXT_DIM), ("active", C.SCROLL_HOVER)],
                  lightcolor=[("pressed", C.TEXT_DIM), ("active", C.SCROLL_HOVER)],
                  darkcolor=[("pressed", C.TEXT_DIM), ("active", C.SCROLL_HOVER)])
        style.configure("Horizontal.TProgressbar", troughcolor=C.BG_INPUT,
                        background=C.ACCENT, bordercolor=C.BG_PANEL,
                        lightcolor=C.ACCENT, darkcolor=C.ACCENT, thickness=6)
        style.configure("TPanedwindow", background=C.BG_DARK)
        style.configure("Sash", sashthickness=6, gripcount=0, background=C.BG_DARK)

    # -- layout -----------------------------------------------------------

    @staticmethod
    def _wrap_when_narrow(line: ttk.Frame, head: ttk.Frame, tail: ttk.Frame) -> None:
        """Lay `tail` beside `head` in `line`, or under it while the line is
        narrower than the two need. Until 2.15 the end of the Protocols row
        (Depth to Compare) and the progress bar were cut off on a narrow
        window, at its minimum size or on a small laptop screen."""
        line.columnconfigure(1, weight=1)
        head.grid(row=0, column=0, sticky='w')
        tail.grid(row=0, column=1, sticky='ew')
        wrapped = [False]

        def reflow(_event=None) -> None:
            wrap = line.winfo_width() < head.winfo_reqwidth() + tail.winfo_reqwidth()
            if wrap != wrapped[0]:
                wrapped[0] = wrap
                if wrap:
                    tail.grid(row=1, column=0, columnspan=2, sticky='ew', pady=(6, 0))
                else:
                    tail.grid(row=0, column=1, columnspan=1, sticky='ew', pady=0)
        line.bind('<Configure>', reflow, add='+')

    def _build_ui(self) -> None:
        C = Colors
        # Header
        hdr = ttk.Frame(self.root, style="Dark.TFrame")
        hdr.pack(fill=tk.X, padx=18, pady=(14, 6))
        if self._icons:
            tk.Label(hdr, image=self._icons[1], bg=C.BG_DARK).pack(side=tk.LEFT, padx=(0, 10))
        ttk.Label(hdr, text="HVAC Network Scanner", style="Title.TLabel").pack(side=tk.LEFT)
        subtitle = ttk.Label(hdr, text=f"v{__version__}   BACnet/IP · MS/TP · BACnet/SC · "
                                       f"Modbus TCP · services · SNMP · APOGEE P2 · KNX · "
                                       f"LonWorks · gateways", style="Version.TLabel")
        ttk.Button(hdr, text="About", style="Ghost.TButton",
                   command=self._show_about).pack(side=tk.RIGHT)
        # "Check for updates" until a newer release is known, then
        # "Update to X" (see _update_clicked).
        self._update = None
        self._update_busy = False
        self._ready_path: Optional[Path] = None   # downloaded, installs as the window closes
        self._periodic_id: Optional[str] = None
        self.update_btn = ttk.Button(hdr, text="Check for updates", style="Link.TButton",
                                     command=self._update_clicked)
        self.update_btn.pack(side=tk.RIGHT, padx=(0, 6))
        self.status_var = tk.StringVar(value="Ready")
        self.status_label = ttk.Label(hdr, textvariable=self.status_var, style="Status.TLabel")
        self.status_label.pack(side=tk.RIGHT, padx=(0, 16))
        # Packed last, so on a narrow window it is the subtitle that is cut,
        # not the status and the update button (until 2.15 they were pushed
        # off the edge at the minimum size).
        subtitle.pack(side=tk.LEFT, padx=(12, 0), pady=(6, 0))

        # Controls card
        cfg = ttk.Frame(self.root, style="Card.TFrame")
        cfg.pack(fill=tk.X, padx=18, pady=(2, 6))

        row1 = ttk.Frame(cfg, style="Card.TFrame")
        row1.pack(fill=tk.X, padx=14, pady=(12, 0))
        ttk.Label(row1, text="Targets", style="Header.TLabel").pack(side=tk.LEFT, padx=(0, 10))
        self.scan_btn = ttk.Button(row1, text="▶  Scan", style="Accent.TButton",
                                   command=self.start_scan)
        self.scan_btn.pack(side=tk.RIGHT, padx=(6, 0))
        self.stop_btn = ttk.Button(row1, text="■  Stop", style="Danger.TButton",
                                   command=self.stop_scan, state='disabled')
        self.stop_btn.pack(side=tk.RIGHT, padx=(6, 0))
        self.network_entry = ttk.Entry(row1, font=self._f(11, mono=True))
        self.network_entry.pack(side=tk.LEFT, fill=tk.X, expand=True)
        # Blank on first run: a prefilled office-LAN guess meant one press of
        # Enter scanned a network nobody had chosen.
        self.network_entry.bind("<Key>", lambda _e: self.network_entry.configure(style="TEntry"))

        hint = ttk.Frame(cfg, style="Card.TFrame")
        hint.pack(fill=tk.X, padx=14, pady=(3, 0))
        ttk.Label(hint, text="CIDR, host, or range — mix freely, comma-separated:   "
                             "10.0.0.0/24   10.0.0.5   10.0.0.2-100   10.0.0.2-10.0.0.12",
                  style="Dim.TLabel").pack(side=tk.LEFT, padx=(64, 0))
        # Saved sites: targets plus options under a name, for buildings that
        # get audited again and again. The CLI runs them with --profile.
        self._profiles: dict[str, dict[str, Any]] = {}
        ttk.Button(hint, text="Delete", style="Link.TButton",
                   command=self._delete_profile).pack(side=tk.RIGHT)
        ttk.Button(hint, text="Save…", style="Link.TButton",
                   command=self._save_profile).pack(side=tk.RIGHT)
        self.profile_var = tk.StringVar()
        self.profile_combo = ttk.Combobox(hint, textvariable=self.profile_var, width=24,
                                          state="readonly", values=())
        self.profile_combo.pack(side=tk.RIGHT, padx=(0, 2))
        self.profile_combo.bind("<<ComboboxSelected>>",
                                lambda _e: self._load_profile(self.profile_var.get()))
        ttk.Label(hint, text="Site", style="Info.TLabel").pack(side=tk.RIGHT, padx=(0, 6))

        row2_line = ttk.Frame(cfg, style="Card.TFrame")
        row2_line.pack(fill=tk.X, padx=14, pady=(8, 10))
        row2 = ttk.Frame(row2_line, style="Card.TFrame")          # Protocols and the boxes
        row2_tail = ttk.Frame(row2_line, style="Card.TFrame")     # Depth to Compare
        self._wrap_when_narrow(row2_line, row2, row2_tail)

        self.scan_bacnet    = tk.BooleanVar(value=True)
        self.scan_mstp      = tk.BooleanVar(value=True)
        self.scan_modbus    = tk.BooleanVar(value=True)
        self.scan_services  = tk.BooleanVar(value=False)  # v2.1.1: default off (TVs/printers flood)
        self.scan_snmp      = tk.BooleanVar(value=True)
        self.scan_p2        = tk.BooleanVar(value=True)
        self.scan_knx       = tk.BooleanVar(value=True)
        self.scan_lon       = tk.BooleanVar(value=True)
        self.scan_gateways  = tk.BooleanVar(value=True)
        self.deep_scan      = tk.BooleanVar(value=True)
        self.use_rpm        = tk.BooleanVar(value=True)
        self.read_bbmd_tables = tk.BooleanVar(value=True)
        self.read_metadata  = tk.BooleanVar(value=True)
        self.mstp_mac_probe = tk.BooleanVar(value=False)

        ttk.Label(row2, text="Protocols", style="Header.TLabel").pack(side=tk.LEFT, padx=(0, 8))
        self.mstp_cb = None
        for text, var in [("BACnet/IP", self.scan_bacnet), ("MS/TP", self.scan_mstp),
                          ("Modbus TCP", self.scan_modbus), ("Services", self.scan_services),
                          ("SNMP", self.scan_snmp), ("APOGEE P2", self.scan_p2),
                          ("KNX", self.scan_knx), ("LonWorks", self.scan_lon),
                          ("Gateways", self.scan_gateways)]:
            cb = ttk.Checkbutton(row2, text=text, variable=var)
            cb.pack(side=tk.LEFT, padx=(4, 10))
            if text == "MS/TP":
                self.mstp_cb = cb

        # MS/TP discovery lives inside the BACnet pass; it does nothing without it.
        def _update_mstp_enabled(*_args):
            self.mstp_cb.state(['!disabled'] if self.scan_bacnet.get() else ['disabled'])
        self.scan_bacnet.trace_add('write', _update_mstp_enabled)
        _update_mstp_enabled()

        ttk.Label(row2_tail, text="Depth", style="Header.TLabel").pack(side=tk.LEFT, padx=(8, 6))
        self.scan_depth_var = tk.StringVar(value="normal")
        ttk.Combobox(row2_tail, textvariable=self.scan_depth_var, width=8, state="readonly",
                     values=list(SCAN_DEPTHS)).pack(side=tk.LEFT)

        self.adv_btn = ttk.Button(row2_tail, text="Advanced ▾", style="Link.TButton",
                                  command=self._toggle_advanced)
        self.adv_btn.pack(side=tk.LEFT, padx=(14, 0))

        self.compare_btn = ttk.Button(row2_tail, text="Compare…", style="Ghost.TButton",
                                      command=self.compare_to_baseline, state='disabled')
        self.compare_btn.pack(side=tk.RIGHT, padx=(6, 0))
        self.export_btn = ttk.Menubutton(row2_tail, text="Export", style="Ghost.TMenubutton",
                                         state='disabled')
        export_menu = self._menu(self.export_btn)
        export_menu.add_command(label="Survey report (HTML)…", command=lambda: self._export('html'))
        export_menu.add_separator()
        export_menu.add_command(label="Devices (CSV)…", command=lambda: self._export('csv'))
        export_menu.add_command(label="Point list (CSV)…", command=lambda: self._export('points'))
        export_menu.add_command(label="Findings (CSV)…", command=lambda: self._export('findings'))
        export_menu.add_command(label="Full results (JSON)…", command=lambda: self._export('json'))
        export_menu.add_separator()
        export_menu.add_command(label="Classification report (TXT)…",
                                command=lambda: self._export('txt'))
        self.export_btn['menu'] = export_menu
        self.export_btn.pack(side=tk.RIGHT, padx=(6, 0))
        # A saved scan (JSON export) back in the window: its tables, findings,
        # exports and comparison, without scanning again.
        self.open_btn = ttk.Button(row2_tail, text="Open…", style="Link.TButton",
                                   command=self.open_scan)
        self.open_btn.pack(side=tk.RIGHT, padx=(6, 4))

        self._build_advanced(cfg)

        # Summary chips + progress
        summary_line = ttk.Frame(self.root, style="Dark.TFrame")
        summary_line.pack(fill=tk.X, padx=18, pady=(0, 4))
        summary = ttk.Frame(summary_line, style="Dark.TFrame")          # the chips
        progress_box = ttk.Frame(summary_line, style="Dark.TFrame")
        self._wrap_when_narrow(summary_line, summary, progress_box)
        self.chips: dict[str, tk.Label] = {}
        for key, label in (('bacnet', 'BACnet'), ('mstp', 'MS/TP'), ('modbus', 'Modbus'),
                           ('services', 'Services'), ('snmp', 'SNMP'), ('p2', 'APOGEE'),
                           ('knx', 'KNX'), ('lon', 'LonWorks'), ('gateways', 'Gateways'),
                           ('points', 'Points'), ('flagged', 'Flagged')):
            chip = tk.Label(summary, text=f"{label}  –", bg=C.BG_PANEL,
                            fg=PROTOCOL_COLORS.get(label, C.YELLOW), padx=12, pady=4,
                            font=self._f(9, "bold"))
            chip.pack(side=tk.LEFT, padx=(0, 6))
            self.chips[key] = chip
        self.progress_label = ttk.Label(progress_box, text="", style="DarkDim.TLabel")
        self.progress_label.pack(side=tk.RIGHT)
        self.progress = ttk.Progressbar(progress_box, mode="determinate", length=260,
                                        style="Horizontal.TProgressbar")
        self.progress.pack(side=tk.RIGHT, padx=(0, 10))

        # Results and log
        paned = ttk.PanedWindow(self.root, orient=tk.VERTICAL)
        paned.pack(fill=tk.BOTH, expand=True, padx=18, pady=(4, 4))

        top_frame = ttk.Frame(paned, style="Dark.TFrame")
        paned.add(top_frame, weight=4)

        filt = ttk.Frame(top_frame, style="Dark.TFrame")
        filt.pack(fill=tk.X, pady=(0, 4))
        self.filter_var = tk.StringVar()
        # Shown only while the box holds text; packed before the box so it
        # sits to its right.
        self.filter_clear = ttk.Button(filt, text="Clear", style="Link.TButton",
                                       command=lambda: self.filter_var.set(""))
        self.filter_entry = ttk.Entry(filt, textvariable=self.filter_var, width=40)
        self.filter_entry.pack(side=tk.RIGHT)
        self.filter_entry.bind("<Escape>", self._on_filter_escape)
        ttk.Label(filt, text="Filter  (Ctrl+F)", style="DarkDim.TLabel").pack(side=tk.RIGHT, padx=(0, 8))
        self.filter_count = ttk.Label(filt, text="", style="DarkDim.TLabel")
        self.filter_count.pack(side=tk.LEFT)
        self.filter_var.trace_add('write', lambda *_a: self._on_filter_typed())

        self.notebook = ttk.Notebook(top_frame)
        self.notebook.pack(fill=tk.BOTH, expand=True)
        self.notebook.bind("<<NotebookTabChanged>>", self._on_tab_changed)

        self._build_devices_tab()
        self._build_findings_tab()
        self._build_points_tab()
        self._build_meta_tab()
        self._build_registers_tab()
        self._build_services_tab()
        self._build_raw_tab()

        bot_frame = ttk.Frame(paned, style="Card.TFrame")
        paned.add(bot_frame, weight=1)
        log_header = ttk.Frame(bot_frame, style="Card.TFrame")
        log_header.pack(fill=tk.X)
        ttk.Label(log_header, text="Scan log", style="Header.TLabel").pack(side=tk.LEFT, padx=10, pady=5)
        for text, cmd in (("Clear", self._clear_log), ("Copy", self._copy_log),
                          ("Save…", self._save_log)):
            ttk.Button(log_header, text=text, style="Link.TButton",
                       command=cmd).pack(side=tk.RIGHT, padx=(0, 4))
        log_body = ttk.Frame(bot_frame, style="Card.TFrame")
        log_body.pack(fill=tk.BOTH, expand=True)
        self.log_text = tk.Text(log_body, bg=C.BG_CARD, fg=C.TEXT_DIM,
                                font=self._f(9, mono=True), insertbackground=C.TEXT,
                                height=9, padx=10, pady=6, relief=tk.FLAT,
                                highlightthickness=0, wrap=tk.NONE, state='disabled')
        log_scroll = ttk.Scrollbar(log_body, orient="vertical", command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=log_scroll.set)
        log_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.log_text.pack(fill=tk.BOTH, expand=True)
        for tag, color in (("error", C.RED), ("success", C.GREEN), ("warn", C.YELLOW),
                           ("info", C.ACCENT), ("plain", C.TEXT)):
            self.log_text.tag_configure(tag, foreground=color)
        self.log_text.tag_configure("heading", foreground=C.ACCENT, font=self._f(9, "bold", mono=True))

        sbar = ttk.Frame(self.root, style="Dark.TFrame")
        sbar.pack(fill=tk.X, padx=18, pady=(0, 10))
        self.stats_var = tk.StringVar(value="No scan performed yet")
        ttk.Label(sbar, textvariable=self.stats_var, style="DarkDim.TLabel").pack(side=tk.LEFT)
        ttk.Label(sbar, text="Ctrl+Enter scan · Esc stop · Ctrl+F filter · Ctrl+S save JSON",
                  style="DarkDim.TLabel").pack(side=tk.RIGHT)

        self.log_message(f"HVAC Network Scanner v{__version__}")
        self.log_message("  Enter the network(s) to scan above and press Scan (Ctrl+Enter).")
        self.log_message("  Only scan networks you own or are authorized to assess.")
        self.log_message("")

    def _build_advanced(self, parent) -> None:
        """Advanced settings, folded away until asked for."""
        self.adv_frame = ttk.Frame(parent, style="Card.TFrame")
        self.adv_vars: dict[str, tk.StringVar] = {
            k: tk.StringVar(value=v) for k, v in _ADVANCED_DEFAULTS.items()}

        # Fields are laid out by _reflow_advanced: three to a row when the
        # window is wide, fewer when it isn't (in their order here, row by
        # row). At the minimum size the fixed three columns were cut off.
        self._adv_fields: list[tuple[tk.Widget, tk.Widget, Optional[tk.Widget]]] = []
        self._adv_layout: Optional[tuple] = None

        def field(_row, _col, label, key, width=8, tip="", combo=None):
            lab = ttk.Label(self.adv_frame, text=label, style="Info.TLabel")
            if combo:
                w = ttk.Combobox(self.adv_frame, textvariable=self.adv_vars[key],
                                 values=combo, width=width, state="readonly")
            else:
                w = ttk.Entry(self.adv_frame, textvariable=self.adv_vars[key], width=width,
                              font=self._f(10, mono=True))
            hint = ttk.Label(self.adv_frame, text=tip, style="Dim.TLabel") if tip else None
            self._adv_fields.append((lab, w, hint))
            return w

        self.timeout_entry = field(0, 0, "Timeout (s)", 'timeout', tip="per request")
        self.rate_limit_entry = field(0, 1, "Rate limit (ms)", 'rate_limit',
                                      tip="between packets to one device")
        self.workers_entry = field(0, 2, "Parallel devices", 'workers', width=5,
                                   tip="deep scans at once")
        field(1, 0, "Unicast discovery", 'unicast', combo=["auto", "always", "off"],
              tip="for other subnets")
        self.whois_chunk_entry = field(1, 1, "Who-Is chunk", 'whois_chunk',
                                       tip="0 = one broadcast")
        field(1, 2, "Max objects", 'max_objects', width=7, tip="per device, blank = profile")
        field(2, 0, "BBMD", 'bbmd', width=16, tip="register as foreign device")
        field(2, 1, "Broadcast", 'broadcast', width=16, tip="blank = automatic")
        field(2, 2, "SNMP communities", 'communities', width=16, tip="comma-separated")
        self.device_limit_entry = field(3, 0, "Device time limit (s)", 'device_limit',
                                        width=6, tip="per device, 0 = none")
        self._adv_checks_frame = chk = ttk.Frame(self.adv_frame, style="Card.TFrame")
        self.check_updates_var = tk.BooleanVar(value=True)
        self.auto_update_var = tk.BooleanVar(value=True)
        self._adv_checks = [ttk.Checkbutton(chk, text=text, variable=var) for text, var in (
            ("Deep scan (read points and registers)", self.deep_scan),
            ("ReadPropertyMultiple", self.use_rpm),
            ("Trend logs & schedules", self.read_metadata),
            ("BBMD tables", self.read_bbmd_tables),
            ("Probe MS/TP addresses behind remote routers (slow)", self.mstp_mac_probe),
            ("Check for updates daily", self.check_updates_var),
            ("Install updates automatically", self.auto_update_var))]
        self.adv_frame.bind('<Configure>', self._reflow_advanced, add='+')
        self._reflow_advanced()
        self._adv_open = False
        for var in (*self.adv_vars.values(), *(getattr(self, k) for k in _ADVANCED_TOGGLES)):
            var.trace_add('write', lambda *_a: self._update_adv_label())

    def _reflow_advanced(self, _event=None) -> None:
        """Grid the Advanced fields as many to a row as the panel's width
        takes (three, two or one), and wrap the check boxes onto as many lines
        as they need. Only regrids when the layout changes."""
        width = self.adv_frame.winfo_width()
        if width <= 1:                      # not laid out yet: the widest layout
            width = 10 ** 6
        fields = self._adv_fields
        pad_between = 14

        def needed(ncols: int) -> int:
            total = 0
            for c in range(ncols):
                col = fields[c::ncols]
                total += max(lab.winfo_reqwidth() for lab, _w, _h in col) + 6
                total += max(w.winfo_reqwidth() + (h.winfo_reqwidth() + 6 if h else 0)
                             for _l, w, h in col)
            return total + pad_between * (ncols - 1)
        ncols = next((n for n in (3, 2) if needed(n) <= width), 1)

        rows, line, used = [], [], 0
        for cb in self._adv_checks:
            w = cb.winfo_reqwidth() + 18
            if line and used + w > width:
                rows.append(line)
                line, used = [], 0
            line.append(cb)
            used += w
        rows.append(line)
        layout = (ncols, tuple(len(r) for r in rows))
        if layout == self._adv_layout:
            return
        self._adv_layout = layout

        for lab, w, hint in fields:
            for widget in (lab, w, hint):
                if widget is not None:
                    widget.grid_forget()
        for c in range(9):
            self.adv_frame.columnconfigure(c, weight=0)
        for i, (lab, w, hint) in enumerate(fields):
            r, c = divmod(i, ncols)
            lab.grid(row=r, column=c * 3, sticky="e", padx=(pad_between if c else 0, 6), pady=4)
            w.grid(row=r, column=c * 3 + 1, sticky="w", pady=4)
            if hint is not None:
                hint.grid(row=r, column=c * 3 + 2, sticky="w", padx=(6, 0))
        chk = self._adv_checks_frame
        chk.grid(row=(len(fields) + ncols - 1) // ncols, column=0, columnspan=9,
                 sticky="w", pady=(4, 0))
        for cb in self._adv_checks:
            cb.pack_forget()
        for old in getattr(self, '_adv_check_lines', []):
            old.destroy()
        self._adv_check_lines = []
        for line in rows:
            lf = ttk.Frame(chk, style="Card.TFrame")
            lf.pack(side=tk.TOP, anchor="w", pady=(0, 2))
            self._adv_check_lines.append(lf)
            for cb in line:
                cb.pack(in_=lf, side=tk.LEFT, padx=(0, 18))
                cb.lift(lf)                 # made before the line's frame: keep it on top

    def _advanced_changes(self) -> list[str]:
        """The advanced settings that differ from the defaults. They are
        remembered between sessions while their panel stays folded away, so
        the button says how many are in effect."""
        changed = [k for k, v in self.adv_vars.items()
                   if v.get().strip() != _ADVANCED_DEFAULTS.get(k, '')]
        changed += [k for k, default in _ADVANCED_TOGGLES.items()
                    if getattr(self, k).get() != default]
        return changed

    def _update_adv_label(self) -> None:
        n = len(self._advanced_changes())
        arrow = "▴" if self._adv_open else "▾"
        text = f"Advanced ({n} changed) {arrow}" if n else f"Advanced {arrow}"
        try:
            self.adv_btn.configure(text=text, style="Warn.TButton" if n else "Link.TButton")
        except tk.TclError:
            pass

    def _toggle_advanced(self, show: Optional[bool] = None) -> None:
        self._adv_open = (not self._adv_open) if show is None else show
        if self._adv_open:
            self.adv_frame.pack(fill=tk.X, padx=14, pady=(0, 12))
        else:
            self.adv_frame.pack_forget()
        self._update_adv_label()

    def _menu(self, parent) -> tk.Menu:
        return tk.Menu(parent, tearoff=0, bg=Colors.BG_PANEL, fg=Colors.TEXT,
                       activebackground=Colors.ACCENT_DEEP, activeforeground="#ffffff",
                       relief=tk.FLAT, bd=1, font=self._f(10))

    def _make_tree(self, parent, name: str, columns) -> ttk.Treeview:
        frame = ttk.Frame(parent, style="Dark.TFrame")
        frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        tree = ttk.Treeview(frame, columns=[c for c, _t, _w in columns],
                            show="headings", selectmode="extended")
        for col, text, width in columns:
            self._setup_sortable(tree, col, text)
            tree.column(col, width=width, minwidth=40, stretch=(col == columns[-1][0]))
        ys = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        xs = ttk.Scrollbar(frame, orient="horizontal", command=tree.xview)
        tree.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)
        xs.pack(side=tk.BOTTOM, fill=tk.X)
        ys.pack(side=tk.RIGHT, fill=tk.Y)
        tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        tree.tag_configure("alt", background=Colors.BG_ROW_ALT)
        tree._hvac_name = name                       # type: ignore[attr-defined]
        self._rows[name] = []
        self._shown[name] = 0
        self._filters[name] = ""
        tree.bind("<Control-c>", lambda _e, t=tree: self._copy_rows(t))
        tree.bind("<Control-a>", lambda _e, t=tree: t.selection_set(t.get_children()))
        return tree

    def _build_devices_tab(self) -> None:
        tab = ttk.Frame(self.notebook, style="Dark.TFrame")
        self.notebook.add(tab, text="Devices")
        split = ttk.PanedWindow(tab, orient=tk.HORIZONTAL)
        split.pack(fill=tk.BOTH, expand=True)
        left = ttk.Frame(split, style="Dark.TFrame")
        split.add(left, weight=4)
        self.device_tree = self._make_tree(left, "devices", [
            ("protocol", "Protocol", 100), ("ip", "IP Address", 115),
            ("address", "Device ID", 165), ("name", "Name", 150),
            # 250: "Likely Siemens APOGEE field panel (P2)" was cut at 190.
            ("model", "Model", 250), ("vendor", "Vendor", 160),
            ("device_type", "Type", 140), ("web_url", "Web UI", 140),
            ("default_creds", "Default Creds", 170), ("description", "Description", 300),
        ])
        self.device_tree.bind("<<TreeviewSelect>>", lambda _e: self._show_selected_details())
        self.device_tree.bind("<Double-1>", self._on_device_double_click)
        self.device_tree.bind("<Button-3>", self._on_device_right_click)
        self.device_tree.bind("<Return>", self._on_device_double_click)

        right = ttk.Frame(split, style="Card.TFrame")
        split.add(right, weight=0)          # keeps its natural width
        ttk.Label(right, text="Device details", style="Header.TLabel").pack(anchor="w", padx=12, pady=(10, 4))
        btns = ttk.Frame(right, style="Card.TFrame")
        btns.pack(side=tk.BOTTOM, fill=tk.X, padx=8, pady=8)
        btns.columnconfigure((0, 1), weight=1, uniform="b")
        for i, (text, cmd) in enumerate((("Web UI", self._ctx_open_web),
                                         ("Show points", self._ctx_show_points),
                                         ("Copy IP", self._ctx_copy_ip),
                                         ("Ping", self._ctx_ping))):
            ttk.Button(btns, text=text, style="Ghost.TButton", command=cmd).grid(
                row=i // 2, column=i % 2, sticky="ew", padx=2, pady=2)
        self.details_text = tk.Text(right, bg=Colors.BG_PANEL, fg=Colors.TEXT, wrap=tk.WORD,
                                    font=self._f(9, mono=True), relief=tk.FLAT, width=46,
                                    highlightthickness=0, padx=12, pady=4, state='disabled')
        self.details_text.pack(fill=tk.BOTH, expand=True)
        self.details_text.tag_configure("h", foreground=Colors.ACCENT, font=self._f(9, "bold", mono=True))
        self.details_text.tag_configure("k", foreground=Colors.TEXT_DIM)
        self.details_text.tag_configure("creds", foreground=Colors.YELLOW)
        # Continuation lines of a wrapped value line up under the value.
        self.details_text.tag_configure("v", lmargin2=tkfont.Font(
            root=self.root, font=self._f(9, mono=True)).measure("x" * 15))
        self._set_details(None)

        self.ctx_menu = self._menu(self.root)
        self.ctx_menu.add_command(label="Open Web UI", command=self._ctx_open_web)
        self.ctx_menu.add_command(label="Open Web UI (HTTP)",
                                  command=lambda: self._ctx_open_web(force_http=True))
        self.ctx_menu.add_separator()
        self.ctx_menu.add_command(label="Show points", command=self._ctx_show_points)
        self.ctx_menu.add_command(label="Copy IP Address", command=self._ctx_copy_ip)
        self.ctx_menu.add_command(label="Copy Default Credentials", command=self._ctx_copy_creds)
        self.ctx_menu.add_command(label="Copy row(s)", command=lambda: self._copy_rows(self.device_tree))
        self.ctx_menu.add_separator()
        self.ctx_menu.add_command(label="Ping Device", command=self._ctx_ping)

    def _build_findings_tab(self) -> None:
        """What the survey report lists first, in the window: one row per item
        of each finding, worst first. Double-click a row for why it matters."""
        tab = ttk.Frame(self.notebook, style="Dark.TFrame")
        self.notebook.add(tab, text="Findings")
        self._findings_tab = tab
        self.findings_tree = self._make_tree(tab, "findings", [
            ("severity", "Severity", 80), ("finding", "Finding", 380),
            ("item", "Address / item", 170), ("details", "Details", 600),
        ])
        self.findings_tree.tag_configure("high", foreground=Colors.RED)
        self.findings_tree.tag_configure("medium", foreground=Colors.YELLOW)
        self._finding_why: dict[str, str] = {}
        self.findings_tree.bind("<Double-Button-1>", self._on_finding_double_click)
        menu = self._menu(self.root)
        menu.add_command(label="Copy row(s)", command=lambda: self._copy_rows(self.findings_tree))
        menu.add_command(label="Why it matters", command=lambda: self._on_finding_double_click(None))
        self.findings_tree.bind("<Button-3>",
                                lambda e: self._popup_for(self.findings_tree, menu, e))

    def _fill_findings(self) -> None:
        self._clear_tree(self.findings_tree)
        self._finding_why = {}
        findings = []
        if self.result:
            try:
                findings = build_findings(self.result.to_dict())
            except Exception:                    # the tables still show; say so
                log.exception("findings failed")
                self.log_message("Could not work out the findings; the report has them.")
        for f in findings:
            self._finding_why[f.title] = f.why
        for severity, title, item, details in findings_table(findings):
            self._insert(self.findings_tree, (severity, title, item, details),
                         (severity,) if severity in ("high", "medium") else ())
        self.notebook.tab(self._findings_tab,
                          text=f"Findings  {len(findings)}" if findings else "Findings")

    def _on_finding_double_click(self, _event) -> None:
        sel = self.findings_tree.selection()
        if not sel:
            return
        vals = self.findings_tree.item(sel[0]).get('values', [])
        if len(vals) >= 2 and self._finding_why.get(str(vals[1])):
            messagebox.showinfo(str(vals[1]), self._finding_why[str(vals[1])], parent=self.root)

    def _build_points_tab(self) -> None:
        tab = ttk.Frame(self.notebook, style="Dark.TFrame")
        self.notebook.add(tab, text="BACnet Points")
        self._points_tab = tab
        self.points_tree = self._make_tree(tab, "points", [
            ("device", "Device", 170), ("type", "Object Type", 140),
            ("address", "Instance", 80), ("name", "Name", 300),
            ("value", "Present Value", 120), ("units", "Units", 80),
            ("status", "Status", 150), ("description", "Description", 320),
        ])
        # Points needing attention stand out: alarm and fault in red,
        # overridden and out of service in amber.
        self.points_tree.tag_configure("alarm", foreground=Colors.RED)
        self.points_tree.tag_configure("flag", foreground=Colors.YELLOW)
        # Double-click a point for its full name / description / value.
        self.points_tree.bind("<Double-Button-1>", self._on_point_double_click)
        self.points_menu = self._menu(self.root)
        self.points_menu.add_command(label="Copy row(s)", command=lambda: self._copy_rows(self.points_tree))
        self.points_menu.add_command(label="Show details", command=lambda: self._on_point_double_click(None))
        self.points_tree.bind("<Button-3>", lambda e: self._popup_for(self.points_tree, self.points_menu, e))

    def _on_point_double_click(self, _event) -> None:
        sel = self.points_tree.selection()
        if not sel:
            return
        vals = self.points_tree.item(sel[0]).get('values', [])
        if len(vals) < 8:
            return
        device, obj_type, instance, name, value, units, status, description = vals

        popup = tk.Toplevel(self.root)
        popup.title(f"Point — {obj_type} {instance}")
        popup.configure(bg=Colors.BG_DARK)
        popup.geometry("680x400")
        popup.transient(self.root)

        for label, val in [("Device", device), ("Object Type", obj_type),
                           ("Instance", instance), ("Name", name),
                           ("Present Value", f"{value} {units}".strip()),
                           ("Status", status or "normal"),
                           ("Description", description)]:
            row = tk.Frame(popup, bg=Colors.BG_DARK)
            row.pack(fill=tk.X, padx=14, pady=4)
            tk.Label(row, text=label, bg=Colors.BG_DARK, fg=Colors.TEXT_DIM,
                     font=self._f(9, "bold"), width=14, anchor='nw').pack(side=tk.LEFT)
            # A read-only Text so long values wrap and can be selected and copied
            txt = tk.Text(row, bg=Colors.BG_INPUT, fg=Colors.TEXT,
                          font=self._f(10), height=2, wrap=tk.WORD,
                          relief=tk.FLAT, highlightthickness=0, padx=6, pady=3)
            txt.insert("1.0", str(val))
            txt.configure(state='disabled')
            txt.pack(side=tk.LEFT, fill=tk.X, expand=True)
        ttk.Button(popup, text="Close", style="Ghost.TButton",
                   command=popup.destroy).pack(pady=10)
        popup.bind("<Escape>", lambda _e: popup.destroy())

    def _build_meta_tab(self) -> None:
        tab = ttk.Frame(self.notebook, style="Dark.TFrame")
        self._meta_tab = tab
        self.notebook.add(tab, text="Trends, Schedules & Alarms")
        self.meta_tree = self._make_tree(tab, "meta", [
            ("device", "Device", 170), ("type", "Object Type", 130),
            ("address", "Instance", 70), ("name", "Name", 220),
            ("what", "Logs / Controls", 320), ("when", "Interval / Weekly Programme", 300),
            ("records", "Records / Period", 130), ("state", "State", 160),
        ])
        # Trend logs that record nothing stand out.
        self.meta_tree.tag_configure("flag", foreground=Colors.YELLOW)
        self.meta_menu = self._menu(self.root)
        self.meta_menu.add_command(label="Copy row(s)", command=lambda: self._copy_rows(self.meta_tree))
        self.meta_tree.bind("<Button-3>", lambda e: self._popup_for(self.meta_tree, self.meta_menu, e))

    def _add_meta_for(self, dev: dict) -> None:
        label = self._device_label(dev)
        for t in dev.get('trend_logs') or []:
            state = trend_state(t)
            self._insert(self.meta_tree, (
                label, t.get('type', ''), t.get('instance', ''), t.get('name', ''),
                "; ".join(t.get('logs') or []), trend_interval(t), trend_records(t), state,
            ), ("flag",) if state in ('disabled', 'full, stopped') else ())
        for sch in dev.get('schedules') or []:
            when = week_summary(sch.get('weekly'))
            if sch.get('default'):
                when = f"{when}; otherwise {sch['default']}" if when else f"default {sch['default']}"
            now = sch.get('present_value')
            self._insert(self.meta_tree, (
                label, sch.get('type', ''), sch.get('instance', ''), sch.get('name', ''),
                "; ".join(sch.get('controls') or []), when, sch.get('effective', ''),
                f"now {now}" if now else '',
            ))
        for nc in dev.get('notification_classes') or []:
            recipients = nc.get('recipients')
            prio = nc.get('priority') or {}
            self._insert(self.meta_tree, (
                label, "Notification Class", nc.get('instance', ''), nc.get('name', ''),
                "; ".join(recipient_summary(r) for r in recipients or []),
                ("priority " + " / ".join(str(v) for v in prio.values())) if prio else '',
                ("ack " + ", ".join(nc['ack_required'])) if nc.get('ack_required') else '',
                "no recipients" if recipients == [] else
                (f"{len(recipients)} recipient(s)" if recipients else "not read"),
            ), ("flag",) if recipients == [] else ())

    def _build_registers_tab(self) -> None:
        tab = ttk.Frame(self.notebook, style="Dark.TFrame")
        self.notebook.add(tab, text="Modbus Registers")
        self._registers_tab = tab
        self.reg_tree = self._make_tree(tab, "registers", [
            ("device", "Device", 180), ("reg_type", "Register Type", 130),
            ("address", "Address", 80), ("value_dec", "Value (Dec)", 100),
            ("value_hex", "Value (Hex)", 100), ("value_bin", "Value (Bin)", 200),
        ])

    def _build_services_tab(self) -> None:
        tab = ttk.Frame(self.notebook, style="Dark.TFrame")
        self.notebook.add(tab, text="Services")
        self.svc_tree = self._make_tree(tab, "services", [
            ("ip", "IP Address", 120), ("port", "Port", 60),
            ("service", "Service", 140), ("vendor", "Vendor", 160),
            ("product", "Product", 170), ("title", "Page Title", 220),
            ("tls", "TLS Certificate", 260), ("banner", "Banner", 320),
        ])

    def _build_raw_tab(self) -> None:
        tab = ttk.Frame(self.notebook, style="Dark.TFrame")
        self.notebook.add(tab, text="Raw JSON")
        self._raw_tab = tab
        self.raw_text = tk.Text(tab, bg=Colors.BG_CARD, fg=Colors.TEXT,
                                font=self._f(9, mono=True), insertbackground=Colors.TEXT,
                                wrap=tk.NONE, padx=10, pady=8, relief=tk.FLAT,
                                highlightthickness=0)
        raw_hscroll = ttk.Scrollbar(tab, orient="horizontal", command=self.raw_text.xview)
        raw_vscroll = ttk.Scrollbar(tab, orient="vertical", command=self.raw_text.yview)
        self.raw_text.configure(xscrollcommand=raw_hscroll.set, yscrollcommand=raw_vscroll.set)
        raw_hscroll.pack(side=tk.BOTTOM, fill=tk.X)
        raw_vscroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.raw_text.pack(fill=tk.BOTH, expand=True)

    def _bind_keys(self) -> None:
        r = self.root
        r.bind("<Control-Return>", lambda _e: self.start_scan())
        r.bind("<F5>", lambda _e: self.start_scan())
        r.bind("<Escape>", lambda _e: self.stop_scan() if self.scan_running else None)
        r.bind("<Control-f>", lambda _e: (self.filter_entry.focus_set(),
                                          self.filter_entry.select_range(0, tk.END)))
        r.bind("<Control-s>", lambda _e: self._export('json'))
        self.network_entry.bind("<Return>", lambda _e: self.start_scan())

    # -- rows, sorting and filtering -------------------------------------

    def _insert(self, tree: ttk.Treeview, values, tags: tuple = ()) -> str:
        name = tree._hvac_name                       # type: ignore[attr-defined]
        iid = tree.insert("", tk.END, values=values, tags=tags)
        self._rows[name].append(iid)
        self._values[(name, iid)] = tuple(values)
        if tags:
            self._row_tags[(name, iid)] = tuple(tags)
        terms = self._filter_terms(name)
        if terms and not self._matches(values, terms):
            tree.detach(iid)
        else:
            if self._shown[name] % 2:
                tree.item(iid, tags=tuple(tags) + ("alt",))
                self._striped.add((name, iid))
            self._shown[name] += 1
        return iid

    def _set_values(self, tree: ttk.Treeview, iid: str, values) -> None:
        """Change a row's values, in the table and in the copy sorting reads."""
        tree.item(iid, values=values)
        self._values[(tree._hvac_name, iid)] = tuple(values)   # type: ignore[attr-defined]

    def _clear_tree(self, tree: ttk.Treeview) -> None:
        name = tree._hvac_name                       # type: ignore[attr-defined]
        tree.delete(*self._rows[name])
        for iid in self._rows[name]:
            self._row_tags.pop((name, iid), None)
            self._values.pop((name, iid), None)
            self._striped.discard((name, iid))
        self._rows[name] = []
        self._shown[name] = 0
        self._sort_state.pop(name, None)

    def _setup_sortable(self, tree: ttk.Treeview, col: str, display_name: str) -> None:
        tree.heading(col, text=display_name, anchor="w",
                     command=lambda: self._sort_treeview(tree, col))
        tree.column(col, anchor="w")

    @staticmethod
    def _sort_key(val):
        # IP addresses sort numerically by octet, numbers numerically, text
        # case-insensitively.
        if isinstance(val, str) and val.count(".") == 3 and all(p.isdigit() for p in val.split(".")):
            return (0, tuple(int(p) for p in val.split(".")), "")
        try:
            return (1, (float(str(val).split()[0]),), "")
        except (ValueError, TypeError, IndexError):
            return (2, (), str(val).lower())

    def _sort_treeview(self, tree: ttk.Treeview, col: str) -> None:
        name = tree._hvac_name                       # type: ignore[attr-defined]
        prev_col, prev_reverse = self._sort_state.get(name, (None, False))
        reverse = not prev_reverse if prev_col == col else False
        self._sort_state[name] = (col, reverse)

        # Sort keys come from the rows' values kept in Python: read back from
        # the widget one row at a time, a sort of 42,000 points froze the
        # window for 6 to 14 s (audit 2026-11-21).
        idx = list(tree["columns"]).index(col)

        def cell(iid):
            vals = self._values.get((name, iid), ())
            return "" if idx >= len(vals) or vals[idx] is None else str(vals[idx])
        rows = self._rows[name]
        rows.sort(key=lambda iid: self._sort_key(cell(iid)), reverse=reverse)
        self._apply_filter_to(tree)

        arrow = " ▼" if reverse else " ▲"
        for c in tree["columns"]:
            clean = tree.heading(c, "text").rstrip(" ▲▼")
            tree.heading(c, text=clean + arrow if c == col else clean)

    def _filter_terms(self, name: str) -> list[str]:
        return self._filters.get(name, "").lower().split()

    @staticmethod
    def _matches(values, terms: list[str]) -> bool:
        hay = " ".join(str(v) for v in values).lower()
        return all(t in hay for t in terms)

    def _current_tree(self) -> Optional[ttk.Treeview]:
        """The table on the tab now showing, found by widget (a table lives
        inside its tab), not by the tab's position, which moves when a tab
        is added; None for the raw view."""
        try:
            tab = str(self.notebook.select())
        except tk.TclError:
            return None
        for tree in (self.device_tree, self.findings_tree, self.points_tree, self.meta_tree,
                     self.reg_tree, self.svc_tree):
            if tab and str(tree).startswith(tab + "."):
                return tree
        return None

    def _on_filter_typed(self) -> None:
        """The box changed: it holds the filter of the table on screen."""
        self._show_filter_clear()
        if self._filter_loading:
            return
        tree = self._current_tree()
        if tree is None:
            return
        name = tree._hvac_name                       # type: ignore[attr-defined]
        self._filters[name] = self.filter_var.get()
        self._schedule_filter(name)

    def _on_filter_escape(self, _event=None):
        if self.filter_var.get():
            self.filter_var.set("")
            return "break"                           # not also Stop
        return None

    def _show_filter_clear(self) -> None:
        if self.filter_var.get():
            if not self.filter_clear.winfo_ismapped():
                self.filter_clear.pack(side=tk.RIGHT, before=self.filter_entry, padx=(4, 0))
        else:
            self.filter_clear.pack_forget()

    def _schedule_filter(self, name: str) -> None:
        self._filter_pending.add(name)
        if self._filter_after:
            self.root.after_cancel(self._filter_after)
        self._filter_after = self.root.after(180, self._apply_filter)

    def _apply_filter(self) -> None:
        """Apply the filters that changed, and the box's text to the table on
        screen (what a caller that set the box directly expects)."""
        if self._filter_after:
            self.root.after_cancel(self._filter_after)
        self._filter_after = None
        current = self._current_tree()
        if current is not None:
            name = current._hvac_name                # type: ignore[attr-defined]
            if self._filters.get(name, "") != self.filter_var.get():
                self._filters[name] = self.filter_var.get()
                self._filter_pending.add(name)
        pending, self._filter_pending = self._filter_pending, set()
        for tree in (self.device_tree, self.points_tree, self.meta_tree, self.reg_tree,
                     self.svc_tree):
            if tree._hvac_name in pending:           # type: ignore[attr-defined]
                self._apply_filter_to(tree)
        self._update_filter_count()

    def _apply_filter_to(self, tree: ttk.Treeview) -> None:
        """Show the rows that match the table's filter, in `_rows` order.

        One set_children call puts them in place (and detaches the rest), and
        only rows whose stripe changes are re-tagged. Until 2.16 each row took
        three widget calls (values, move, tags): 6 s to clear a filter on
        42,000 points.
        """
        name = tree._hvac_name                       # type: ignore[attr-defined]
        terms = self._filter_terms(name)
        values = self._values
        visible = [iid for iid in self._rows[name]
                   if not terms or self._matches(values.get((name, iid), ()), terms)]
        tree.set_children("", *visible)
        striped = self._striped
        for n, iid in enumerate(visible):
            alt = bool(n % 2)
            key = (name, iid)
            if alt != (key in striped):
                tree.item(iid, tags=self._row_tags.get(key, ()) + (("alt",) if alt else ()))
                if alt:
                    striped.add(key)
                else:
                    striped.discard(key)
        self._shown[name] = len(visible)
        self._update_filter_count()

    def _update_filter_count(self) -> None:
        tree = self._current_tree()
        if tree is None:
            self.filter_count.configure(text="")
            return
        total = len(self._rows[tree._hvac_name])     # type: ignore[attr-defined]
        shown = len(tree.get_children())
        text = f"{shown:,} row(s)" if shown == total else f"showing {shown:,} of {total:,}"
        self.filter_count.configure(text=text)

    def _on_tab_changed(self, _event=None) -> None:
        # The box shows the filter of the table now on screen; the raw view
        # has none.
        tree = self._current_tree()
        self._filter_loading = True
        try:
            self.filter_var.set(self._filters.get(tree._hvac_name, "")  # type: ignore[attr-defined]
                                if tree is not None else "")
        finally:
            self._filter_loading = False
        self.filter_entry.configure(state="normal" if tree is not None else "disabled")
        try:
            if self.notebook.select() == str(self._raw_tab) and self._raw_dirty:
                self._fill_raw()
        except tk.TclError:
            return
        self._update_filter_count()

    def _copy_rows(self, tree: ttk.Treeview) -> str:
        sel = tree.selection()
        if not sel:
            return "break"
        heads = [tree.heading(c, "text").rstrip(" ▲▼") for c in tree["columns"]]
        # Pasted into a spreadsheet, a device-chosen name such as
        # "=HYPERLINK(...)" would become a formula; tabs and line breaks
        # inside a value would shift it into other cells.
        lines = ["\t".join(heads)] + [
            "\t".join(spreadsheet_cell(clean_text(str(v)))
                      for v in tree.item(i, 'values'))
            for i in sel]
        self.root.clipboard_clear()
        self.root.clipboard_append("\n".join(lines))
        self._set_status(f"Copied {len(sel)} row(s)", Colors.TEXT_DIM)
        return "break"

    def _popup_for(self, tree: ttk.Treeview, menu: tk.Menu, event) -> None:
        iid = tree.identify_row(event.y)
        if iid:
            if iid not in tree.selection():
                tree.selection_set(iid)
            menu.post(event.x_root, event.y_root)

    # -- logging ----------------------------------------------------------

    def log_message(self, msg: str) -> None:
        """Queue a log line. Safe from any thread."""
        self._events.put(('log', msg))

    @staticmethod
    def _log_tag(msg: str) -> Optional[str]:
        low = msg.lower()
        stripped = msg.strip()
        if stripped.startswith("====") or _HEADING.fullmatch(stripped):
            return "heading"
        if "error" in low or "traceback" in low:
            return "error"
        if "[!]" in msg or "failed" in low or "could not" in low:
            return "warn"
        if (stripped.startswith(("Found", "Discovered", "Identified", "Scan complete",
                                 "Read ", "Unicast discovery found"))
                or "points from device" in low):
            return "success"
        if stripped.startswith(("Scanning", "Broadcasting", "Probing", "Deep-scanning",
                                "BACnet/IP scan", "Modbus scan", "Service scan", "SNMP scan")):
            return "info"
        if stripped.startswith(("Device ", "HVAC Network Scanner")):
            return "plain"
        return None

    def _write_log(self, lines: list[str]) -> None:
        t = self.log_text
        at_end = t.yview()[1] >= 0.999
        t.configure(state='normal')
        for line in lines:
            t.insert(tk.END, line + "\n", self._log_tag(line))
        excess = int(t.index('end-1c').split('.')[0]) - _LOG_MAX_LINES
        if excess > 0:
            t.delete("1.0", f"{excess + 1}.0")
        t.configure(state='disabled')
        if at_end:
            t.see(tk.END)

    def _clear_log(self) -> None:
        self.log_text.configure(state='normal')
        self.log_text.delete("1.0", tk.END)
        self.log_text.configure(state='disabled')

    def _copy_log(self) -> None:
        self.root.clipboard_clear()
        self.root.clipboard_append(self.log_text.get("1.0", tk.END))
        self._set_status("Log copied", Colors.TEXT_DIM)

    def _save_log(self) -> None:
        path = filedialog.asksaveasfilename(
            defaultextension=".log", filetypes=[("Log", "*.log"), ("Text", "*.txt")],
            initialfile=f"hvac_scan_{datetime.now():%Y%m%d_%H%M%S}.log")
        if path:
            try:
                Path(path).write_text(self.log_text.get("1.0", tk.END), encoding='utf-8')
            except OSError as e:
                messagebox.showerror("Save log", str(e))

    # -- the event pump -----------------------------------------------------

    def _pump(self) -> None:
        """Drain the worker's queue on the Tk thread, batching log output."""
        self._pump_id = None
        lines: list[str] = []
        progress = None
        done = None
        try:
            for _ in range(5000):
                kind, payload = self._events.get_nowait()
                if kind == 'log':
                    lines.append(payload)
                elif kind == 'device':
                    if lines:
                        self._write_log(lines)
                        lines = []
                    self._stream_device(payload)
                elif kind == 'progress':
                    progress = payload
                elif kind.startswith('update-'):
                    self._update_event(kind, payload)
                elif kind == 'done':
                    done = payload
                    break
        except queue.Empty:
            pass
        try:
            if lines:
                self._write_log(lines)
            if progress:
                self._show_progress(*progress)
            if done is not None:
                self._scan_finished(*done)
        except tk.TclError:
            if not self._alive():
                return                               # window is gone
            log.exception("GUI update failed")
        except Exception:
            # Anything else used to end the pump for good, leaving the window
            # on "Scanning…" with every later message stuck in the queue.
            log.exception("GUI update failed")
            if done is not None and self.scan_running:
                self.scan_running = False
                self.scan_btn.configure(state='normal')
                self.stop_btn.configure(state='disabled')
                self._set_status("Scan finished; showing results failed — see the log",
                                 Colors.RED)
        try:
            self._pump_id = self.root.after(100, self._pump)
        except tk.TclError:
            return

    def _alive(self) -> bool:
        try:
            return bool(self.root.winfo_exists())
        except tk.TclError:
            return False

    def _on_destroy(self, event) -> None:
        if event.widget is self.root and self._pump_id:
            try:
                self.root.after_cancel(self._pump_id)
            except tk.TclError:
                pass
            self._pump_id = None
        if event.widget is self.root and self._periodic_id:
            try:
                self.root.after_cancel(self._periodic_id)
            except tk.TclError:
                pass
            self._periodic_id = None

    def _show_progress(self, phase: str, done: int, total: int) -> None:
        if total > 0:
            if str(self.progress['mode']) != 'determinate':
                self.progress.stop()
                self.progress.configure(mode='determinate')
            self.progress.configure(maximum=total, value=min(done, total))
            self.progress_label.configure(text=f"{phase}  {done:,} / {total:,}")
        else:
            if str(self.progress['mode']) != 'indeterminate':
                self.progress.configure(mode='indeterminate')
                self.progress.start(12)
            self.progress_label.configure(text=phase)

    def _set_status(self, text: str, color: str) -> None:
        self.status_var.set(text)
        ttk.Style(self.root).configure("Status.TLabel", foreground=color)

    # -- scan control -----------------------------------------------------

    def start_scan(self) -> None:
        if self.scan_running:
            return
        self.stop_event = threading.Event()
        # Rows arrive during the scan, so remember which devices have already
        # been drawn and how much has landed.
        self._streamed: set[int] = set()
        self._streamed_points = 0

        opts = self._build_options()
        if opts is None:
            return
        if not self._confirm_size(opts.networks):
            return
        if not self._confirm_public(opts.networks):
            return

        self.scan_running = True
        self.result = None
        self.scan_btn.configure(state='disabled')
        self.stop_btn.configure(state='normal')
        self.export_btn.configure(state='disabled')
        self.compare_btn.configure(state='disabled')
        self._set_status("Scanning…", Colors.ACCENT)
        self._live_counts = {k: 0 for k in self._live_counts}
        self._flagged_points = 0
        self._update_chips()
        self._clear_results()
        self._show_progress("Starting", 0, 0)
        self.log_message("")
        self.log_message(f"Scan started {datetime.now():%Y-%m-%d %H:%M:%S}: "
                         f"{', '.join(opts.networks)}")
        self._save_settings()

        threading.Thread(target=self._run_scan, args=(opts,), daemon=True,
                         name="hvac-scan").start()

    def _clear_results(self) -> None:
        for tree in (self.device_tree, self.findings_tree, self.points_tree, self.meta_tree,
                     self.reg_tree, self.svc_tree):
            self._clear_tree(tree)
        self.notebook.tab(self._findings_tab, text="Findings")
        self._dev_by_iid.clear()
        self._set_details(None)
        self.raw_text.delete("1.0", tk.END)
        self._raw_dirty = False

    def open_scan(self) -> None:
        """Show a saved scan (a JSON export) as if it had just run."""
        if self.scan_running:
            return
        path = filedialog.askopenfilename(
            title="Open a saved scan (JSON)",
            filetypes=[("Scan JSON", "*.json"), ("All files", "*.*")])
        if path:
            self.load_scan_file(path)

    def load_scan_file(self, path: str) -> bool:
        from . import diff as diffmod
        try:
            result = ScanResult.from_dict(diffmod.load_scan(path))
        except (OSError, ValueError) as e:
            messagebox.showerror("Open scan", f"Could not read {path}:\n{e}")
            return False
        self._streamed = set()
        self._streamed_points = 0
        self._live_counts = {k: 0 for k in self._live_counts}
        self._flagged_points = 0
        self._clear_results()
        self.result = result
        self._populate_results()
        self.export_btn.configure(state='normal')
        self.compare_btn.configure(state='normal')
        self.progress.configure(mode='determinate', maximum=1, value=1)
        self.progress_label.configure(text="")
        self._set_status(f"Opened {Path(path).name}", Colors.ACCENT)
        self.log_message(f"Opened saved scan {path}: {result.made_by or 'unknown version'}, "
                         f"scanned {result.started_at or 'at an unknown time'}")
        return True

    def _confirm_size(self, networks: list[str]) -> bool:
        """Ask before a scan of more than _CONFIRM_HOSTS addresses in all.
        Each target is limited to a /16 on its own, but several of them, or
        one /16 typed for a /24, started without a word."""
        from .netrange import parse_targets, InvalidTargetSyntaxError
        total = 0
        for n in networks:
            try:
                total += len(parse_targets(n))
            except InvalidTargetSyntaxError:
                pass
        if total <= _CONFIRM_HOSTS:
            return True
        changes = self._advanced_changes()
        note = (f"\n\nAdvanced settings in effect: {', '.join(changes)}." if changes else "")
        return messagebox.askyesno(
            "Large scan",
            f"The targets cover {total:,} addresses. Scan all of them?{note}",
            parent=self.root)

    def _confirm_public(self, networks: list[str]) -> bool:
        """Ask before scanning public internet addresses, naming them: a
        mistyped first octet turns a site's private range into somebody
        else's network. Asked once per set of targets while the window is
        open."""
        from .netrange import public_targets
        public = public_targets(networks)
        if not public or tuple(public) in self._public_ok:
            return True
        shown = "\n".join(f"    {p}" for p in public[:8])
        if len(public) > 8:
            shown += f"\n    and {len(public) - 8} more"
        ok = messagebox.askyesno(
            "Public addresses",
            f"These targets include public internet addresses:\n\n{shown}\n\n"
            f"Scan only networks you own or are authorized to assess. Scan them?",
            icon="warning", default="no", parent=self.root)
        if ok:
            self._public_ok.add(tuple(public))
        else:
            self.log_message("  Scan not started: the targets include public addresses.")
            self._set_status("Not started: public addresses", Colors.YELLOW)
        return ok

    def stop_scan(self) -> None:
        if not self.scan_running:
            return
        self.stop_event.set()
        self.stop_btn.configure(state='disabled')
        self._set_status("Stopping…", Colors.YELLOW)
        self.log_message("Scan stop requested — finishing the current step…")

    def _read_number(self, entry, label: str, default, cast=None, minimum=None,
                     option: Optional[str] = None):
        """Read a numeric entry field: `default` when blank, ValueError (with
        a sentence for the user) when it is not a usable number. With
        `option`, the bounds are the ones the command line and saved profiles
        use (limits.py).

        A typo used to fall back to the default with only a log line, and the
        defaults are the least gentle settings (no rate limit, four devices at
        once), so a mistyped "50" became full speed on a fragile site.
        """
        raw = (entry.get() or "").strip()
        if not raw:
            return default
        if option is not None:
            return limits.parse(option, raw, label)
        try:
            value = cast(raw)
        except (TypeError, ValueError, OverflowError):
            raise ValueError(f"{label} {raw!r} is not a number") from None
        if isinstance(value, float) and not math.isfinite(value):
            raise ValueError(f"{label} must be a number, not {raw}")
        if minimum is not None and value < minimum:
            raise ValueError(f"{label} must be at least {minimum}, not {raw}")
        return value

    def _build_options(self) -> Optional[ScanOptions]:
        """ScanOptions from the controls, or None (with the reason shown) if a
        field is unusable. Nothing is sent until every field checks out."""
        from .netrange import parse_targets, InvalidTargetSyntaxError

        # Every check runs again now, so a field marked wrong earlier is
        # unmarked first: text pasted or loaded from a saved site (no key
        # press) used to leave it red through a scan that then ran fine.
        self._clear_field_errors()
        networks = [n.strip() for n in self.network_entry.get().split(",") if n.strip()]
        if not networks:
            return self._reject("Enter at least one target network.", self.network_entry)
        for n in networks:
            try:
                if not parse_targets(n):
                    raise InvalidTargetSyntaxError("no addresses")
            except InvalidTargetSyntaxError as e:
                return self._reject(f"Invalid target {n!r}: {e}", self.network_entry)

        def ip_or_none(key: str, label: str):
            raw = self.adv_vars[key].get().strip()
            if not raw:
                return None
            try:
                ipaddress.IPv4Address(raw)
            except ValueError:
                self._toggle_advanced(True)
                raise ValueError(f"{label} {raw!r} is not an IPv4 address")
            return raw

        try:
            bbmd = ip_or_none('bbmd', "BBMD")
            broadcast = ip_or_none('broadcast', "Broadcast")
        except ValueError as e:
            return self._reject(str(e))

        numbers = {}
        for key, entry, option, label, default in (
                ('max_objects', self.adv_vars['max_objects'], 'max_objects_per_device',
                 "Max objects", None),
                ('timeout', self.timeout_entry, 'timeout', "Timeout", 5.0),
                ('whois_chunk', self.whois_chunk_entry, 'whois_chunk_size', "Who-Is chunk", 0),
                ('rate_limit', self.rate_limit_entry, 'rate_limit_ms', "Rate limit", 0),
                ('workers', self.workers_entry, 'bacnet_workers', "Parallel devices", 4),
                ('device_limit', self.device_limit_entry, 'device_time_limit',
                 "Device time limit", 180.0)):
            try:
                numbers[key] = self._read_number(entry, label, default, option=option)
            except ValueError as e:
                if key != 'max_objects':
                    self._toggle_advanced(True)
                return self._reject(str(e), entry if hasattr(entry, 'configure') else None)
        # A read-only list in the window, but a damaged settings file or
        # profile can still put anything here; it used to scan as "auto".
        unicast = self.adv_vars['unicast'].get().strip() or "auto"
        if unicast not in ("auto", "always", "off"):
            self._toggle_advanced(True)
            return self._reject(f"Unicast discovery {unicast!r} is not auto, always or off")
        communities = [c.strip() for c in self.adv_vars['communities'].get().split(",")
                       if c.strip()] or ["public"]
        return ScanOptions(
            networks=networks,
            timeout=numbers['timeout'],
            scan_bacnet=self.scan_bacnet.get(),
            scan_mstp=self.scan_mstp.get(),
            scan_modbus=self.scan_modbus.get(),
            scan_services=self.scan_services.get(),
            scan_snmp=self.scan_snmp.get(),
            scan_p2=self.scan_p2.get(),
            scan_knx=self.scan_knx.get(),
            scan_lon=self.scan_lon.get(),
            scan_gateways=self.scan_gateways.get(),
            deep_scan=self.deep_scan.get(),
            use_rpm=self.use_rpm.get(),
            whois_chunk_size=numbers['whois_chunk'],
            rate_limit_ms=numbers['rate_limit'],
            scan_depth=self.scan_depth_var.get(),
            bacnet_workers=numbers['workers'],
            device_time_limit=numbers['device_limit'],
            unicast_discovery=unicast,
            bbmd=bbmd,
            bacnet_broadcast=broadcast,
            max_objects_per_device=numbers['max_objects'],
            snmp_communities=communities,
            read_bbmd_tables=self.read_bbmd_tables.get(),
            read_metadata=self.read_metadata.get(),
            mstp_mac_probe=self.mstp_mac_probe.get(),
        )

    def _clear_field_errors(self) -> None:
        for w in (self.network_entry, self.timeout_entry, self.rate_limit_entry,
                  self.workers_entry, self.whois_chunk_entry, self.device_limit_entry):
            w.configure(style="TEntry")

    def _reject(self, reason: str, widget=None) -> None:
        self.log_message(f"  [!] {reason}")
        # The reason itself, shortened if it must be (the log has all of it).
        # It used to be "Check the settings" for anything over 60 characters.
        short = reason if len(reason) <= 70 else reason[:66].rstrip(" ,.;:") + "…"
        self._set_status(short, Colors.RED)
        if widget is not None:
            widget.configure(style="Error.TEntry")
            widget.focus_set()
        return None

    def _run_scan(self, opts: ScanOptions) -> None:
        """Worker thread: run the engine, report everything through the queue."""
        result, error = None, None
        try:
            engine = ScanEngine(
                opts,
                callback=self.log_message,
                stop_event=self.stop_event,
                device_callback=self._on_device_found,
                progress_callback=lambda p, d, t: self._events.put(('progress', (p, d, t))),
            )
            result = engine.run()
        except Exception as e:                       # pragma: no cover - defensive
            import traceback
            error = str(e)
            self.log_message(f"Scan error: {e}")
            self.log_message(traceback.format_exc())
        self._events.put(('done', (result, error)))

    def _scan_finished(self, result, error) -> None:
        self.scan_running = False
        self.result = result
        self.progress.stop()
        self.progress.configure(mode='determinate', maximum=1, value=1 if result else 0)
        self.scan_btn.configure(state='normal')
        self.stop_btn.configure(state='disabled')
        self.export_btn.configure(state='normal' if result else 'disabled')
        self.compare_btn.configure(state='normal' if result else 'disabled')
        if result:
            self._populate_results()
        if error:
            self._set_status("Scan failed — see the log", Colors.RED)
            self.progress_label.configure(text="")
        elif self.stop_event.is_set():
            self._set_status("Stopped — partial results", Colors.YELLOW)
            self.progress_label.configure(text="Stopped")
        elif result and not result.complete:
            # A pass was skipped or failed. Until 2.16 this said "Scan
            # complete" in green, with the reason one line in the log.
            gaps = result.gaps()
            first = gaps[0].split(":")[0] if gaps else "a pass did not run"
            more = f" (+{len(gaps) - 1})" if len(gaps) > 1 else ""
            self._set_status(f"Finished — {first}{more}, see the log", Colors.YELLOW)
            self.progress_label.configure(text=f"Done in {result.elapsed:.1f}s")
            for gap in gaps:
                self.log_message(f"Not complete: {gap}")
        else:
            n = len({d.get('ip') for d in result.devices if d.get('ip')}) if result else 0
            self._set_status(f"Scan complete — {n} host(s)", Colors.GREEN)
            self.progress_label.configure(
                text=f"Done in {result.elapsed:.1f}s" if result else "")
            try:
                self.root.bell()
            except tk.TclError:
                pass

    # -- baseline comparison ------------------------------------------------

    def compare_to_baseline(self) -> None:
        """Compare the scan just finished against a saved JSON export.

        The CLI has --baseline for scheduled runs; this is the same comparison
        for someone working interactively, so the feature does not require
        dropping to a terminal to be useful.
        """
        if not self.result or not self.result.devices:
            messagebox.showinfo("Compare", "Run a scan first.")
            return

        path = filedialog.askopenfilename(
            title="Select a previous scan (JSON) to compare against",
            filetypes=[("Scan JSON", "*.json"), ("All files", "*.*")],
        )
        if not path:
            return

        from . import diff as diffmod
        try:
            baseline = diffmod.load_scan(path)
        except (OSError, ValueError) as e:
            messagebox.showerror("Compare", f"Could not read {path}:\n{e}")
            return

        d = diffmod.diff_scans(baseline, self.result.to_dict())
        self._show_diff_window(d, path)

    def _show_diff_window(self, d, baseline_path: str) -> None:
        from . import diff as diffmod

        win = tk.Toplevel(self.root)
        win.title("Baseline comparison")
        win.geometry("940x620")
        win.configure(bg=Colors.BG_DARK)
        win.transient(self.root)

        header = ttk.Frame(win, style="Card.TFrame")
        header.pack(fill=tk.X, padx=12, pady=(12, 6))
        for text, n, color in (("new", len(d.added), Colors.GREEN),
                               ("not responding", len(d.removed), Colors.RED),
                               ("changed", len(d.changed), Colors.YELLOW),
                               ("unchanged", d.unchanged, Colors.TEXT_DIM)):
            tk.Label(header, text=f"{n} {text}", bg=Colors.BG_PANEL, fg=color,
                     font=self._f(10, "bold"), padx=10, pady=6).pack(side=tk.LEFT)
        ttk.Label(header, text=f"vs {baseline_path}", style="Dim.TLabel").pack(side=tk.LEFT, padx=8)

        text = tk.Text(win, bg=Colors.BG_PANEL, fg=Colors.TEXT, wrap="none",
                       font=self._f(10, mono=True), relief=tk.FLAT, highlightthickness=0,
                       padx=10, pady=8)
        ysb = ttk.Scrollbar(win, orient="vertical", command=text.yview)
        text.configure(yscrollcommand=ysb.set)
        ysb.pack(side=tk.RIGHT, fill=tk.Y)
        text.pack(fill=tk.BOTH, expand=True, padx=12, pady=(0, 6))
        for line in diffmod.format_text(d).splitlines():
            tag = ("added" if line.lstrip().startswith("+ ") else
                   "removed" if line.lstrip().startswith("- ") else
                   "changed" if line.lstrip().startswith("~ ") else None)
            text.insert(tk.END, line + "\n", tag)
        text.tag_configure("added", foreground=Colors.GREEN)
        text.tag_configure("removed", foreground=Colors.RED)
        text.tag_configure("changed", foreground=Colors.YELLOW)
        text.configure(state="disabled")

        btns = ttk.Frame(win, style="Dark.TFrame")
        btns.pack(fill=tk.X, padx=12, pady=(0, 12))

        def _save_report():
            out = filedialog.asksaveasfilename(
                defaultextension=".txt",
                filetypes=[("Text report", "*.txt"), ("JSON", "*.json")])
            if not out:
                return
            try:
                if out.lower().endswith(".json"):
                    diffmod.write_json(d, out)
                else:
                    diffmod.write_text(d, out)
                self.log_message(f"Wrote comparison report: {out}")
            except OSError as e:
                messagebox.showerror("Compare", f"Could not write {out}:\n{e}")

        def _save_baseline():
            out = filedialog.asksaveasfilename(
                defaultextension=".json", filetypes=[("Scan JSON", "*.json")])
            if not out:
                return
            try:
                self.result.write_json(out)
                self.log_message(f"Saved this scan as baseline: {out}")
            except OSError as e:
                messagebox.showerror("Compare", f"Could not write {out}:\n{e}")

        ttk.Button(btns, text="Save report…", style="Ghost.TButton",
                   command=_save_report).pack(side=tk.LEFT)
        ttk.Button(btns, text="Save this scan as new baseline…", style="Ghost.TButton",
                   command=_save_baseline).pack(side=tk.LEFT, padx=6)
        ttk.Button(btns, text="Close", style="Ghost.TButton",
                   command=win.destroy).pack(side=tk.RIGHT)
        win.bind("<Escape>", lambda _e: win.destroy())

    # -- live results ------------------------------------------------------

    def _on_device_found(self, dev: dict) -> None:
        """Called from the scan thread as each device finishes. Queued for the
        Tk thread; nothing here touches a widget."""
        self._events.put(('device', dev))

    def _stream_device(self, dev: dict) -> None:
        """Draw one finished device. Runs on the Tk thread.

        Service rows go to the Services tab now but wait for the final pass
        before joining the device list: deduplicating them against the
        primary device rows needs the whole result set, and a host that
        answers on BACnet should not also appear as four separate service
        rows.
        """
        key = id(dev)
        if key in self._streamed:
            return
        self._streamed.add(key)
        proto = dev.get('protocol')

        try:
            if proto == 'Service':
                self._add_service_row(dev)
                self._live_counts['services'] += 1
            else:
                self._add_device_to_tree(dev)
                self._streamed_points += self._add_points_for(dev)
                self._add_meta_for(dev)
                self._add_registers_for(dev)
                bucket = {'BACnet/IP': 'bacnet', 'BACnet/MSTP': 'mstp',
                          'Modbus TCP': 'modbus', 'SNMP': 'snmp',
                          'APOGEE P2': 'p2', 'KNXnet/IP': 'knx',
                          'LonWorks/IP': 'lon', 'Moxa': 'gateways'}.get(proto)
                if bucket:
                    self._live_counts[bucket] += 1
        except tk.TclError:
            return          # window closed mid-scan

        n = sum(1 for _ in self._dev_by_iid)
        self.status_var.set(
            f"Scanning… {n} device(s), {self._streamed_points} point(s) so far")
        self._update_chips(points=self._streamed_points)
        self._update_filter_count()

    def _update_chips(self, counts: Optional[dict] = None, points: Optional[int] = None) -> None:
        counts = counts or self._live_counts
        labels = {'bacnet': 'BACnet', 'mstp': 'MS/TP', 'modbus': 'Modbus',
                  'services': 'Services', 'snmp': 'SNMP', 'p2': 'APOGEE', 'knx': 'KNX',
                  'lon': 'LonWorks', 'gateways': 'Gateways',
                  'points': 'Points', 'flagged': 'Flagged'}
        for key, chip in self.chips.items():
            n = points if key == 'points' else counts.get(key)
            if key == 'points' and points is None:
                n = counts.get('points')
            if key == 'flagged':
                seen = self.scan_running or self.result is not None or self._flagged_points
                n = self._flagged_points if seen else None
            chip.configure(text=f"{labels[key]}  {n:,}" if n is not None else f"{labels[key]}  –")

    def _device_label(self, dev: dict) -> str:
        """Prefer the device's own BACnet objectName over ip (instance)."""
        ip = dev.get('ip', '?')
        props = dev.get('properties', {}) or {}
        name = (props.get('object_name') or '').strip()
        return f"{name} ({ip})" if name else f"{ip} ({dev.get('instance', '?')})"

    def _add_points_for(self, dev: dict) -> int:
        label = self._device_label(dev)
        count = 0
        for pt in dev.get('objects', []) or []:
            status = pt.get('status', '')
            tags = ()
            if status:
                self._flagged_points += 1
                tags = ("alarm",) if ('alarm' in status or 'fault' in status) else ("flag",)
            self._insert(self.points_tree, (
                label, pt.get('type', '?'), pt.get('instance', '?'),
                pt.get('name', ''), pt.get('present_value', ''),
                pt.get('units', ''), status, pt.get('description', ''),
            ), tags)
            count += 1
        return count

    def _add_registers_for(self, dev: dict) -> None:
        if dev.get('protocol') != 'Modbus TCP':
            return
        label = f"{dev['ip']}:{dev['port']} unit {dev.get('unit_id')}"
        for reg in dev.get('holding_registers', []) or []:
            self._insert(self.reg_tree, (label, "Holding (FC3)", reg['register'],
                                         reg['value'], reg['hex'], format(reg['value'], '016b')))
        for reg in dev.get('input_registers', []) or []:
            self._insert(self.reg_tree, (label, "Input (FC4)", reg['register'],
                                         reg['value'], reg['hex'], format(reg['value'], '016b')))
        for coil in dev.get('coils', []) or []:
            self._insert(self.reg_tree, (label, "Coil (FC1)", coil['coil'],
                                         coil['value'], f"0x{coil['value']:04X}", coil['state']))

    def _add_service_row(self, dev: dict) -> None:
        self._insert(self.svc_tree, (
            dev.get('ip', '?'), dev.get('port', '?'),
            dev.get('service', '?'), dev.get('vendor', ''),
            dev.get('product', ''), dev.get('title', ''),
            dev.get('tls_summary', ''), dev.get('banner', ''),
        ))

    def _populate_results(self) -> None:
        if not self.result:
            return

        # Devices tab - deduplicate service ports into their owning device.
        # An IP that responds on BACnet gets ONE row (the BACnet row) even if
        # it also has HTTP/HTTPS/FTP/Telnet. The service detail still shows in
        # the Services tab; this just keeps the primary device view clean.
        primary_ips = {d.get('ip') for d in self.result.devices
                       if d.get('protocol') in ('BACnet/IP', 'BACnet/MSTP', 'Modbus TCP',
                                                'SNMP', 'APOGEE P2', 'KNXnet/IP',
                                                'LonWorks/IP', 'Moxa')}
        # One row per service-only host, so a gateway with four open ports
        # shows once, not four times.
        seen_service_ips: set[str] = set()
        streamed = getattr(self, '_streamed', set())
        for dev in self.result.devices:
            proto = dev.get('protocol')
            ip = dev.get('ip')
            if proto == 'Service':
                if id(dev) not in streamed:
                    self._add_service_row(dev)
                if ip in primary_ips or ip in seen_service_ips:
                    continue
                seen_service_ips.add(ip)
            elif id(dev) in streamed:
                continue      # already drawn while the scan was running
            self._add_device_to_tree(dev)
            if proto != 'Service':
                self._add_points_for(dev)
                self._add_meta_for(dev)
                self._add_registers_for(dev)

        # Fingerprints are computed at the very end of the scan, after the
        # rows were streamed; refresh the identification columns.
        for iid, dev in self._dev_by_iid.items():
            self._set_values(self.device_tree, iid, self._device_values(dev))
        # Rows arrived in whatever order devices finished. Unless the user has
        # sorted already, settle on address order, each router followed by the
        # MS/TP devices behind it.
        if 'devices' not in self._sort_state:
            def order(iid):
                dev = self._dev_by_iid.get(iid, {})
                inst = dev.get('instance')
                return (self._sort_key(dev.get('ip', '')),
                        dev.get('protocol') != 'BACnet/IP',
                        inst if isinstance(inst, int) else -1)
            self._rows['devices'].sort(key=order)
        self._apply_filter_to(self.device_tree)

        self._fill_findings()
        self._raw_dirty = True
        if self.notebook.select() == str(self._raw_tab):
            self._fill_raw()

        c = self.result.counts
        self._update_chips(counts=c)
        unique_ips = len({d.get('ip') for d in self.result.devices if d.get('ip')})
        self.stats_var.set(
            f"Hosts {unique_ips}   ·   BACnet {c['bacnet']}   MS/TP {c['mstp']}   "
            f"Modbus {c['modbus']}   Service ports {c['services']}   SNMP {c['snmp']}   "
            f"APOGEE {c.get('p2', 0)}   KNX {c.get('knx', 0)}   "
            f"LonWorks {c.get('lon', 0)}   Gateways {c.get('gateways', 0)}   "
            f"·   Points {c['points']:,}   ·   {self.result.elapsed:.1f}s"
        )
        self._show_selected_details()

    def _fill_raw(self) -> None:
        self._raw_dirty = False
        self.raw_text.delete("1.0", tk.END)
        if self.result:
            self.raw_text.insert("1.0", json.dumps(self.result.to_dict(), indent=2, default=str))

    def _device_values(self, dev: dict[str, Any]) -> tuple:
        protocol = dev.get('protocol', '?')
        fp = dev.get('_fingerprint', {}) or {}
        props = dev.get('properties', {}) or {}

        if str(protocol).startswith('BACnet'):
            address = str(dev.get('instance', '?'))
            if dev.get('source_network'):
                address = f"{address}  (MS/TP {dev['source_network']}:{dev.get('source_address', '?')})"
            vendor = dev.get('vendor_name', '?')
        elif protocol == 'Modbus TCP':
            address = f"unit {dev.get('unit_id', '?')}"
            if dev.get('answers_any_unit'):
                address += " (any)"
            vendor = dev.get('vendor', '?')
        elif protocol == 'SNMP':
            address = ''
            vendor = dev.get('vendor', '')
        elif protocol == 'APOGEE P2':
            address = f"TCP {dev.get('port', '?')}"
            vendor = dev.get('vendor', 'Siemens')
        elif protocol == 'KNXnet/IP':
            address = f"KNX {dev.get('knx_address', '?')}"
            vendor = dev.get('vendor', '')
        elif protocol in ('LonWorks/IP', 'Moxa'):
            address = f"UDP {dev.get('port', '?')}"
            vendor = dev.get('vendor', '')
        else:
            address = f":{dev.get('port', '?')}"
            vendor = dev.get('vendor', '') or fp.get('vendor', '')

        model = shown_model(dev) or fp.get('model', '')
        description = props.get('description', '') or fp.get('description', '')
        # The name the site gave it: a BACnet object name, or the name a KNX
        # or LonWorks/IP device reports (left blank until 2.17).
        name = props.get('object_name', '') or dev.get('name', '')
        return (protocol, dev.get('ip', '?'), address, name,
                model, vendor, fp.get('device_type', ''), fp.get('web_url', ''),
                fp.get('default_creds', ''), description)

    def _add_device_to_tree(self, dev: dict[str, Any]) -> None:
        iid = self._insert(self.device_tree, self._device_values(dev))
        self._dev_by_iid[iid] = dev

    # -- device details and actions ---------------------------------------

    def _selected_device(self) -> Optional[dict]:
        sel = self.device_tree.selection()
        return self._dev_by_iid.get(sel[0]) if sel else None

    def _get_selected_vals(self) -> tuple | None:
        selection = self.device_tree.selection()
        if not selection:
            return None
        return self.device_tree.item(selection[0])['values']

    def _show_selected_details(self) -> None:
        self._set_details(self._selected_device())

    def _set_details(self, dev: Optional[dict]) -> None:
        t = self.details_text
        t.configure(state='normal')
        t.delete("1.0", tk.END)
        if dev is None:
            t.insert(tk.END, "\nSelect a device to see everything the scan learned "
                             "about it.\n\nDouble-click a device to list its points.", "k")
            t.configure(state='disabled')
            return
        for kind, a, b in self._detail_lines(dev):
            if kind == 'h':
                t.insert(tk.END, f"\n{a}\n", "h")
            else:
                t.insert(tk.END, f"{a:<15}", ("k", "v"))
                t.insert(tk.END, f"{b}\n", ("v", "creds") if a == "Default creds" and b else "v")
        t.configure(state='disabled')

    def _detail_lines(self, dev: dict) -> list[tuple[str, str, str]]:
        fp = dev.get('_fingerprint', {}) or {}
        props = dev.get('properties', {}) or {}
        out: list[tuple[str, str, str]] = []

        def kv(k, v):
            if v not in (None, ''):
                out.append(('kv', k, str(v)))

        out.append(('h', str(props.get('object_name') or dev.get('ip', '?')), ''))
        kv("Protocol", dev.get('protocol'))
        kv("IP address", dev.get('ip'))
        kv("Port", dev.get('port'))
        kv("Instance", dev.get('instance') if str(dev.get('protocol', '')).startswith('BACnet') else None)
        kv("Unit ID", dev.get('unit_id'))
        if dev.get('answers_any_unit'):
            kv("Note", "answers every unit ID")
        if dev.get('source_network'):
            kv("MS/TP net", dev.get('source_network'))
            kv("MS/TP MAC", dev.get('source_address'))
            kv("Via router", dev.get('ip'))
        kv("Found by", {'unicast': "unicast probe",
                        'routed who-is': "Who-Is routed through a remote router",
                        'mac-probe': "MS/TP address probe"}.get(dev.get('discovered_via')))
        out.append(('h', "Identification", ''))
        kv("Model", shown_model(dev) or fp.get('model'))
        kv("Type", fp.get('device_type'))
        kv("Vendor", dev.get('vendor_name') or dev.get('vendor'))
        kv("Vendor ID", dev.get('vendor_id'))
        kv("Firmware", props.get('firmware_revision'))
        kv("App version", props.get('application_software_version'))
        kv("Location", props.get('location'))
        kv("Serial", props.get('serial_number'))
        kv("Description", props.get('description') or fp.get('description'))
        if any(k in props for k in ('system_status', 'local_time', 'database_revision')):
            out.append(('h', "Status", ''))
            kv("Status", props.get('system_status'))
            if props.get('local_time'):
                kv("Clock", f"{props['local_time']} "
                            f"({clock_difference(props.get('clock_offset_s'))})")
            kv("Database rev", props.get('database_revision'))
            kv("Last restart", props.get('last_restart_reason'))
        out.append(('h', "Access", ''))
        kv("Web UI", fp.get('web_url') or "none detected")
        kv("Default creds", fp.get('default_creds'))
        if dev.get('max_apdu') or dev.get('segmentation'):
            out.append(('h', "BACnet", ''))
            kv("Max APDU", dev.get('max_apdu'))
            kv("Segmentation", dev.get('segmentation'))
            kv("Protocol rev", props.get('protocol_revision'))
            kv("Points read", len(dev.get('objects') or []))
            flags = dev.get('point_flags') or {}
            kv("Point status", ", ".join(f"{n} {f}" for f, n in flags.items()) or "all normal"
               if dev.get('objects') else None)
            trends = dev.get('trend_logs') or []
            idle = sum(1 for t in trends if trend_state(t) in ('disabled', 'full, stopped'))
            kv("Trend logs", (f"{len(trends)}" + (f" ({idle} not recording)" if idle else ""))
               if trends else None)
            kv("Schedules", len(dev.get('schedules') or []) or None)
            classes = dev.get('notification_classes') or []
            silent = sum(1 for n in classes if n.get('recipients') == [])
            kv("Alarm classes", (f"{len(classes)}" + (f" ({silent} with no recipients)"
                                                      if silent else "")) if classes else None)
            c = dev.get('_classification') or {}
            kv("Profile", c.get('explanation'))
        bbmd = dev.get('bbmd')
        if isinstance(bbmd, dict):
            out.append(('h', "BBMD", ''))
            peers = [e.get('address', '') for e in bbmd.get('bdt') or []]
            kv("Peers", ", ".join(peers) or "none")
            fdt = bbmd.get('fdt')
            kv("Foreign devs", "table not readable" if fdt is None else (
                ", ".join(f"{e.get('address')} ({e.get('remaining')} s left)" for e in fdt)
                or "none registered"))
        ports = dev.get('network_ports') or []
        if ports:
            out.append(('h', "Network ports", ''))
        for port in ports:
            bits = [port.get('type') or '?']
            if port.get('network'):
                bits.append(f"network {port['network']}")
            if port.get('mac'):
                bits.append(f"MAC {port['mac']}")
            if port.get('max_master') is not None:
                bits.append(f"max master {port['max_master']}")
            if port.get('accepts_fd_registrations'):
                bits.append("accepts foreign devices")
            for route in port.get('routes') or []:
                bits.append(f"routes to network {route.get('network')} via "
                            f"{route.get('via', '?')} ({route.get('status', '?')})")
            if port.get('sc_primary_hub'):
                bits.append(f"hub {port['sc_primary_hub']}")
            if port.get('sc_failover_hub'):
                bits.append(f"failover hub {port['sc_failover_hub']}")
            if port.get('sc_hub_function'):
                bits.append("is a BACnet/SC hub" + (
                    f" on {', '.join(port['sc_accept_uris'])}" if port.get('sc_accept_uris')
                    else ""))
            kv(port.get('name') or f"Port {port.get('instance')}", ", ".join(bits))
        if dev.get('banner') or dev.get('title') or dev.get('tls_summary'):
            out.append(('h', "Service", ''))
            kv("Service", dev.get('service'))
            kv("Title", dev.get('title'))
            kv("Redirects to", dev.get('redirect'))
            kv("Login realm", dev.get('auth_realm'))
            kv("Server", dev.get('server'))
            kv("Banner", dev.get('banner'))
            kv("TLS", dev.get('tls_summary'))
            if dev.get('sc_role'):
                kv("BACnet/SC", f"{dev['sc_role']}, " + (
                    "accepted without a client certificate"
                    if dev.get('tls_client_cert_required') is False
                    else "client certificate required"))
        if dev.get('protocol') == 'Modbus TCP':
            out.append(('h', "Modbus", ''))
            for key, label in (('vendor', "Vendor"), ('product', "Product"),
                               ('product_name', "Product name"), ('model_name', "Model name"),
                               ('version', "Version"), ('vendor_url', "Vendor URL"),
                               ('user_application_name', "Application")):
                if dev.get(key) not in (None, '', 'Unknown'):
                    kv(label, dev.get(key))
            kv("Found by", {'device_id': "Read Device Identification",
                            'report_server_id': "Report Server ID",
                            'holding_register_read': "a register read",
                            'exception_response': "an exception reply"}.get(
                                str(dev.get('detected_via') or '')))
        if dev.get('sys_descr'):
            out.append(('h', "SNMP", ''))
            kv("sysDescr", dev.get('sys_descr'))
            kv("sysName", dev.get('sys_name'))
            kv("sysLocation", dev.get('sys_location'))
            kv("sysContact", dev.get('sys_contact'))
            kv("sysObjectID", dev.get('sys_object_id'))
            kv("Up", dev.get('uptime'))
        cip = dev.get('cip') or {}
        if cip:
            out.append(('h', "EtherNet/IP", ''))
            kv("Product", cip.get('product_name'))
            kv("Vendor ID", cip.get('vendor_id'))
            kv("Device type", cip.get('device_type'))
            kv("Product code", cip.get('product_code'))
            kv("Revision", cip.get('revision'))
            kv("Serial", cip.get('serial'))
        if dev.get('protocol') == 'KNXnet/IP':
            out.append(('h', "KNXnet/IP", ''))
            kv("Name", dev.get('name'))
            kv("KNX address", dev.get('knx_address'))
            kv("Medium", dev.get('medium'))
            kv("Serial", dev.get('serial'))
            kv("MAC", dev.get('mac'))
            kv("Services", ", ".join(s['family'] for s in dev.get('services') or []))
            kv("KNX Secure", "offered" if dev.get('secure') else "not offered")
            if dev.get('programming_mode'):
                kv("Note", "in programming mode")
        if dev.get('protocol') == 'LonWorks/IP':
            out.append(('h', "LonWorks/IP (IP-852)", ''))
            kv("Name", dev.get('name'))
            kv("Node type", dev.get('node_type'))
            kv("Router mode", dev.get('router_mode'))
            kv("Neuron ID", ", ".join(dev.get('neuron_ids') or []))
            kv("Unicast", dev.get('unicast'))
            kv("Config server", dev.get('config_server'))
            kv("Time servers", ", ".join(dev.get('time_servers') or []))
            kv("Authentication", "on" if dev.get('authenticated') else
               ("off (supported)" if dev.get('auth_supported') else "off"))
        if dev.get('protocol') == 'Moxa':
            out.append(('h', "Moxa", ''))
            kv("Model code", dev.get('model_code'))
            kv("MAC", dev.get('mac'))
            kv("Reports IP", dev.get('reported_ip'))
        fox = dev.get('fox') or {}
        if fox:
            out.append(('h', "Niagara", ''))
            kv("Station", fox.get('station.name'))
            kv("Version", fox.get('app.version'))
            kv("Host", fox.get('hostName'))
            kv("OS", " ".join(x for x in (fox.get('os.name'), fox.get('os.version')) if x))
            kv("Java VM", " ".join(x for x in (fox.get('vm.name'), fox.get('vm.version')) if x))
            kv("Host ID", fox.get('hostId'))
            kv("Brand", fox.get('brandId'))
            kv("Time zone", fox.get('timeZone'))
        ua = dev.get('opcua') or {}
        if ua:
            out.append(('h', "OPC UA", ''))
            kv("Application", ua.get('application_name'))
            kv("Product URI", ua.get('product_uri'))
            kv("Application URI", ua.get('application_uri'))
            for e in ua.get('endpoints') or []:
                kv("Endpoint", f"{e.get('security_mode')} / {e.get('security_policy')}; "
                   f"logins: {', '.join(e.get('user_tokens') or []) or 'none listed'}")
        if dev.get('p2_role'):
            out.append(('h', "APOGEE P2", ''))
            kv("Role", dev.get('p2_role'))
            kv("Evidence", dev.get('p2_evidence'))
            kv("Note", "Detected without a handshake: nothing was registered on it")
        if self.result:
            others = [d for d in self.result.devices
                      if d.get('ip') == dev.get('ip') and d.get('protocol') == 'Service']
            if others:
                out.append(('h', "Open service ports", ''))
                for s in others:
                    kv(f":{s.get('port')}", " ".join(x for x in (s.get('service'), s.get('title')) if x))
        return out

    def _on_device_double_click(self, _event=None) -> None:
        # v2.1.1: double-click does not open the web UI — for MSTP devices the
        # row's IP is the router's IP. It lists the device's points instead.
        self._ctx_show_points()

    def _on_device_right_click(self, event) -> None:
        self._popup_for(self.device_tree, self.ctx_menu, event)

    def _ctx_show_points(self) -> None:
        dev = self._selected_device()
        if not dev:
            return
        # Tabs by widget, not by number: the Trends tab added in 2.8 moved
        # Modbus Registers from 2 to 3, and Show points went to the wrong one.
        # The filter goes on the opened table only (each keeps its own).
        if dev.get('protocol') == 'Modbus TCP':
            self.notebook.select(self._registers_tab)
            self.filter_var.set(dev.get('ip', ''))
        else:
            self.notebook.select(self._points_tab)
            self.filter_var.set(self._device_label(dev))
        self._apply_filter()

    def _ctx_show_details(self) -> None:
        self._show_selected_details()

    def _ctx_open_web(self, force_http: bool = False) -> None:
        dev = self._selected_device()
        if not dev:
            return
        web_url = (dev.get('_fingerprint') or {}).get('web_url', '')
        ip = dev.get('ip')
        if force_http:
            webbrowser.open(f"http://{ip}")
        elif web_url and str(web_url).startswith('http'):
            webbrowser.open(str(web_url))
        else:
            webbrowser.open(f"https://{ip}")

    def _ctx_copy_ip(self) -> None:
        dev = self._selected_device()
        if dev:
            self.root.clipboard_clear()
            self.root.clipboard_append(str(dev.get('ip', '')))
            self._set_status("IP address copied", Colors.TEXT_DIM)

    def _ctx_copy_creds(self) -> None:
        dev = self._selected_device()
        creds = ((dev or {}).get('_fingerprint') or {}).get('default_creds')
        if creds:
            self.root.clipboard_clear()
            self.root.clipboard_append(str(creds))

    def _ctx_ping(self) -> None:
        dev = self._selected_device()
        if not dev:
            return
        ip = str(dev.get('ip'))
        self.log_message(f"Pinging {ip}...")

        def _do_ping():
            try:
                windows = os.name == 'nt'
                # The full path on Windows: a bare "ping" is looked up in the
                # program's own folder first, and the downloaded exe usually
                # sits in Downloads beside whatever else was downloaded.
                exe = (os.path.join(os.environ.get('SystemRoot', r'C:\Windows'),
                                    'System32', 'PING.EXE') if windows else 'ping')
                result = subprocess.run(
                    [exe, '-n' if windows else '-c', '4', ip],
                    capture_output=True, timeout=15,
                    # ping writes in the console's OEM code page on Windows.
                    encoding='oem' if windows else None, errors='replace',
                    text=True,
                    # The packaged GUI has no console; without this, ping
                    # flashes one up on Windows.
                    creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0) if windows else 0)
                for line in result.stdout.strip().splitlines():
                    if line.strip():
                        self.log_message(f"  {line}")
            except Exception as e:
                self.log_message(f"  Ping error: {e}")

        threading.Thread(target=_do_ping, daemon=True).start()

    def _show_about(self) -> None:
        from . import advisories
        try:
            advisory_list = advisories.describe()
        except Exception:                   # the box must open whatever the list does
            advisory_list = "not available"
        text = (
            f"HVAC Network Scanner {__version__}\n\n"
            "Multi-protocol discovery for building automation networks: "
            "BACnet/IP and MS/TP, BACnet/SC endpoints, Modbus TCP, APOGEE P2, "
            "KNXnet/IP, LonWorks/IP, serial gateways, SNMP, OPC UA and HVAC "
            "service ports. Standard library only.\n\n"
            f"Advisory list: {advisory_list}.\n\n"
            "Only scan networks you own or are authorized to assess. Small "
            "field controllers can misbehave under probe load; use the rate "
            "limit in Advanced on fragile sites.\n\n"
            "https://github.com/jamesccupps/HVAC-Network-Scanner")
        if self._offer_install():
            # The executable run from where it was downloaded: offer to put it
            # in the Start menu and Installed apps, as winget's --install does.
            if messagebox.askyesno(
                    "About HVAC Network Scanner",
                    text + "\n\nThis copy runs from where it is. Install it for your "
                    "account (Start menu and Installed apps, no administrator rights "
                    "needed)? It keeps updating itself either way.", parent=self.root):
                self._install_for_user()
            return
        messagebox.showinfo("About HVAC Network Scanner", text, parent=self.root)

    def _offer_install(self) -> bool:
        from . import updater
        if sys.platform != "win32" or updater.install_kind() != "exe":
            return False
        from . import install
        try:
            return not install.is_installed_copy()
        except Exception:
            return False

    def _install_for_user(self) -> None:
        from . import install, updater
        if install.install() == 0:
            here = updater.current_exe()
            self.log_message(f"Installed for this account at {install.install_dir()}.")
            messagebox.showinfo(
                "Installed",
                f"HVAC Network Scanner is in the Start menu and Installed apps, at "
                f"{install.install_dir()}.\n\nThis copy ({here}) is no longer needed; "
                f"you can delete it once you close it.", parent=self.root)
        else:
            messagebox.showerror(
                "Not installed",
                f"The scanner could not be installed; the reason is in "
                f"{updater.update_log()}.", parent=self.root)

    # -- updates ------------------------------------------------------------
    #
    # The check and the download run on threads and report through the event
    # queue as ('update-…', payload); see updater.py for what is checked.

    def _check_for_update(self, quiet: bool = False) -> None:
        if self._update_busy:
            return
        self._update_busy = True
        self.update_btn.configure(text="Checking…", state='disabled')

        def work():
            from . import advisories, updater
            try:
                # The advisory list (advisories.py) is checked with the app.
                self._events.put(('update-advisories', advisories.refresh()))
            except Exception as e:                       # network, bad signature
                log.info("advisory list check failed: %s", e)
            try:
                self._events.put(('update-found', (updater.check(), quiet)))
            except Exception as e:                       # network, bad manifest
                self._events.put(('update-error', (str(e), quiet)))
        threading.Thread(target=work, daemon=True, name="update-check").start()

    def _periodic_check(self) -> None:
        self._periodic_id = self.root.after(_UPDATE_RECHECK_MS, self._periodic_check)
        if (self.check_updates_var.get() and not self.scan_running and not self._update_busy
                and self._ready_path is None
                and time.time() - self.last_update_check > _UPDATE_CHECK_EVERY_S):
            self._check_for_update(quiet=True)

    def _note_silent_update(self, data: dict[str, Any]) -> None:
        """Say so when this copy was installed as the last window closed
        (no --updated note then): the version it last ran is older."""
        from .updater import parse_version
        last = data.get('last_version') if isinstance(data, dict) else None
        was, now = parse_version(last), parse_version(__version__)
        if was and now and was < now:
            self.log_message(f"Updated to {__version__} (was {last}).")

    def _update_clicked(self) -> None:
        if self._update is None:
            self._check_for_update(quiet=False)
            return
        from . import updater
        up = self._update
        if self._ready_path is not None:
            # Downloaded already: it installs as the window closes, or now.
            if self.scan_running:
                messagebox.showinfo("Update", "Finish or stop the scan first.", parent=self.root)
                return
            if messagebox.askyesno(
                    "Update", f"Restart now to install version {up.version}?\n\nIt also "
                              f"installs by itself when you close the scanner.", parent=self.root):
                self._update_event('update-ready', (self._ready_path, False))
            return
        if not up.can_install:
            # Installed from PyPI: the command that updates it, offered on the
            # clipboard. Run from a clone: the releases page.
            command = updater.upgrade_command()
            if command:
                if messagebox.askyesno(
                        "Update available",
                        f"Version {up.version} is available. Update this copy with\n\n"
                        f"    {command}\n\nthen start it again. Copy the command?",
                        parent=self.root):
                    self.root.clipboard_clear()
                    self.root.clipboard_append(command)
                return
            if messagebox.askyesno(
                    "Update available",
                    f"Version {up.version} is available. This copy runs from a "
                    f"source checkout, so update it with git pull, or download the "
                    f"executable.\n\nOpen the releases page?", parent=self.root):
                webbrowser.open(updater.RELEASES_URL)
            return
        if self.scan_running:
            messagebox.showinfo("Update", "Finish or stop the scan first.", parent=self.root)
            return
        if not messagebox.askyesno(
                "Update",
                f"Download and install version {up.version}?\n\nThe download is checked "
                f"against the release's signed manifest, then the scanner closes and "
                f"opens again as {up.version}.", parent=self.root):
            return
        self._download_update(auto=False)

    def _download_update(self, auto: bool) -> None:
        """Fetch and verify the known update on a thread. Clicked (auto
        False) it shows progress and installs when done; automatic, it is
        quiet and the update waits for the window to close."""
        from . import updater
        up = self._update
        self._update_busy = True
        self.update_btn.configure(state='disabled')

        def work():
            try:
                path = updater.download(
                    up, progress=None if auto else
                    (lambda d, t: self._events.put(('update-progress', (d, t)))))
                self._events.put(('update-ready', (path, auto)))
            except Exception as e:
                self._events.put(('update-error', (str(e), auto)))
        threading.Thread(target=work, daemon=True, name="update-download").start()

    def _update_event(self, kind: str, payload) -> None:
        from . import updater
        if kind == 'update-advisories':
            from . import advisories
            table, changed = payload
            if changed:
                self.log_message(f"Advisory list updated: {advisories.describe(table)}.")
        elif kind == 'update-found':
            up, quiet = payload
            self._update_busy = False
            self.last_update_check = time.time()
            if self._ready_path is not None and up is not None \
                    and self._update is not None and up.version == self._update.version:
                # Already downloaded and waiting for the window to close.
                self.update_btn.configure(text=f"Restart to update to {up.version}",
                                          state='normal')
                return
            self._update = up
            self._ready_path = None
            if up is None:
                self.update_btn.configure(text="Check for updates", state='normal')
                if not quiet:
                    self.log_message(f"Up to date: {__version__} is the latest release.")
            elif up.can_install and self.auto_update_var.get():
                self.update_btn.configure(text=f"Update to {up.version}", style="Warn.TButton")
                self.log_message(f"Version {up.version} is available; downloading it.")
                self._download_update(auto=True)
            else:
                self.update_btn.configure(text=f"Update to {up.version}", state='normal',
                                          style="Warn.TButton")
                self.log_message(f"Version {up.version} is available "
                                 f"({updater.how_to_update(up)}).")
        elif kind == 'update-progress':
            done, total = payload
            self._show_progress(f"Downloading {self._update.version}", done, total)
        elif kind == 'update-ready':
            path, auto = payload
            if auto:
                self._update_busy = False
                self._ready_path = path
                self.update_btn.configure(text=f"Restart to update to {self._update.version}",
                                          state='normal')
                self.log_message(f"Version {self._update.version} is downloaded and verified; it "
                                 f"installs when you close the scanner (or press Restart to "
                                 f"update now).")
                return
            try:
                updater.apply(self._update, path)
            except Exception as e:
                self._update_event('update-error', (str(e), False))
                return
            self.log_message(f"Installing {self._update.version}; the scanner will reopen.")
            self._save_settings()
            self.root.after(300, self.root.destroy)
        elif kind == 'update-error':
            msg, quiet = payload
            self._update_busy = False
            self.update_btn.configure(state='normal',
                                      text=(f"Update to {self._update.version}" if self._update
                                            else "Check for updates"))
            self.progress_label.configure(text="")
            if quiet:
                log.info("update check failed: %s", msg)
            else:
                self.log_message(f"  [!] Update: {msg}")
                messagebox.showwarning("Update", msg, parent=self.root)

    # -- export -----------------------------------------------------------

    def _export(self, kind: str) -> None:
        # A scan that found nothing still exports: "these addresses, these
        # protocols, nothing answered" is a result worth keeping.
        if not self.result:
            messagebox.showinfo("Export", "Run a scan first.")
            return
        stamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        spec = {
            'csv': ("Devices CSV", ".csv", f"hvac_scan_{stamp}_devices", self.result.write_csv),
            'points': ("Point list CSV", ".csv", f"hvac_scan_{stamp}_points",
                       self.result.write_points_csv),
            'findings': ("Findings CSV", ".csv", f"hvac_scan_{stamp}_findings",
                         self.result.write_findings),
            'json': ("Scan JSON", ".json", f"hvac_scan_{stamp}", self.result.write_json),
            'html': ("Survey report", ".html", f"hvac_survey_{stamp}", self.result.write_html),
            'txt': ("Classification report", ".txt", f"hvac_scan_{stamp}_classification",
                    self.result.write_classification_report),
        }[kind]
        label, ext, initial, writer = spec
        path = filedialog.asksaveasfilename(
            defaultextension=ext, initialfile=initial + ext,
            filetypes=[(label, f"*{ext}"), ("All files", "*.*")])
        if not path:
            return
        try:
            writer(path)
        except Exception as e:
            self.log_message(f"Export error: {e}")
            messagebox.showerror("Export", str(e))
            return
        self.log_message(f"Exported {label.lower()}: {path}")
        self._set_status(f"Saved {Path(path).name}", Colors.GREEN)
        if kind == 'html':
            webbrowser.open(Path(path).resolve().as_uri())

    # -- settings ---------------------------------------------------------

    _PROTOCOL_VARS = settings_mod.TOGGLE_OPTIONS

    def _collect_settings(self) -> dict[str, Any]:
        data = {
            'targets': self.network_entry.get(),
            'depth': self.scan_depth_var.get(),
            'advanced_open': self._adv_open,
            'advanced': {k: v.get() for k, v in self.adv_vars.items()},
            'toggles': {k: getattr(self, k).get() for k in self._PROTOCOL_VARS},
            'profiles': self._profiles,
            'profile': self.profile_var.get(),
            'check_updates': self.check_updates_var.get(),
            'auto_update': self.auto_update_var.get(),
            'last_update_check': self.last_update_check,
            'last_version': __version__,
        }
        try:
            if self.root.state() == 'normal':
                data['geometry'] = self.root.geometry()
        except tk.TclError:
            pass
        return data

    def _apply_settings(self, data: dict[str, Any]) -> None:
        if not data:
            return
        self._clear_field_errors()                   # new values, not yet checked
        if isinstance(data.get('targets'), str) and data['targets'].strip():
            self.network_entry.delete(0, tk.END)
            self.network_entry.insert(0, data['targets'])
        if data.get('depth') in SCAN_DEPTHS:
            self.scan_depth_var.set(data['depth'])
        if isinstance(data.get('check_updates'), bool):
            self.check_updates_var.set(data['check_updates'])
        if isinstance(data.get('auto_update'), bool):
            self.auto_update_var.set(data['auto_update'])
        if isinstance(data.get('last_update_check'), (int, float)):
            self.last_update_check = float(data['last_update_check'])
        for k, v in (data.get('advanced') or {}).items():
            if k in self.adv_vars and isinstance(v, str):
                self.adv_vars[k].set(v)
        for k, v in (data.get('toggles') or {}).items():
            if k in self._PROTOCOL_VARS and isinstance(v, bool):
                getattr(self, k).set(v)
        if 'profiles' in data:
            self._profiles = settings_mod.profiles(data)
            self._refresh_profiles()
            self.profile_var.set(data.get('profile') if data.get('profile') in self._profiles
                                 else '')
        if data.get('advanced_open'):
            self._toggle_advanced(True)
        geo = data.get('geometry')
        if isinstance(geo, str) and geo.count('x') == 1:
            geo = _onscreen_geometry(geo, self._virtual_screen())
            if geo:
                try:
                    self.root.geometry(geo)
                except tk.TclError:
                    pass

    def _virtual_screen(self) -> "tuple[int, int, int, int]":
        """x, y, width and height of the desktop across every monitor."""
        if sys.platform == "win32":
            try:
                import ctypes
                m = ctypes.windll.user32.GetSystemMetrics
                box = (m(76), m(77), m(78), m(79))     # SM_X/Y/CX/CYVIRTUALSCREEN
                if box[2] > 0 and box[3] > 0:
                    return box
            except (AttributeError, OSError):
                pass
        r = self.root
        return (r.winfo_vrootx(), r.winfo_vrooty(),
                r.winfo_vrootwidth() or r.winfo_screenwidth(),
                r.winfo_vrootheight() or r.winfo_screenheight())

    def _save_settings(self) -> None:
        settings_mod.save(self.settings_path, self._collect_settings())

    # -- site profiles --------------------------------------------------------

    def _profile_data(self) -> dict[str, Any]:
        return {
            'targets': self.network_entry.get(),
            'depth': self.scan_depth_var.get(),
            'advanced': {k: v.get() for k, v in self.adv_vars.items()},
            'toggles': {k: getattr(self, k).get() for k in self._PROTOCOL_VARS},
        }

    def _refresh_profiles(self) -> None:
        self.profile_combo.configure(values=sorted(self._profiles, key=str.lower))

    def _load_profile(self, name: str) -> None:
        prof = self._profiles.get(name)
        if prof is None:
            return
        self._apply_settings(prof)
        self.log_message(f"Site profile {name!r}: {prof.get('targets', '')}")
        self._save_settings()

    def _change_profiles(self, change) -> None:
        """Apply `change` to the saved profiles. With a settings file, to the
        profiles in the file as it is now, so a profile another window saved
        meanwhile is kept rather than written over."""
        saved = settings_mod.update_profiles(self.settings_path, change)
        if saved is None:
            change(self._profiles)
        else:
            self._profiles = saved

    def _store_profile(self, name: str) -> None:
        data = self._profile_data()
        self._change_profiles(lambda profs: profs.__setitem__(name, data))
        self.profile_var.set(name)
        self._refresh_profiles()
        self._save_settings()

    def _save_profile(self) -> None:
        name = simpledialog.askstring(
            "Save site profile", "Name for these targets and options:",
            initialvalue=self.profile_var.get(), parent=self.root)
        name = (name or '').strip()
        if not name:
            return
        if (name in self._profiles and name != self.profile_var.get()
                and not messagebox.askyesno("Replace profile",
                                            f"Replace the saved profile {name!r}?",
                                            parent=self.root)):
            return
        self._store_profile(name)
        self.log_message(f"Saved site profile {name!r} (CLI: hvac-scanner --profile \"{name}\")")

    def _remove_profile(self, name: str) -> None:
        self._change_profiles(lambda profs: profs.pop(name, None))
        if self.profile_var.get() == name:
            self.profile_var.set('')
        self._refresh_profiles()
        self._save_settings()

    def _delete_profile(self) -> None:
        name = self.profile_var.get()
        if not name:
            messagebox.showinfo("Delete profile", "Choose a saved site first.", parent=self.root)
            return
        if messagebox.askyesno("Delete profile", f"Delete the saved profile {name!r}?",
                               parent=self.root):
            self._remove_profile(name)

    def _on_close(self) -> None:
        if self.scan_running:
            if not messagebox.askyesno("Scan running",
                                       "A scan is still running. Stop it and quit?",
                                       parent=self.root):
                return
            self.stop_event.set()
        self._save_settings()
        if self._ready_path is not None and self._update is not None:
            # Installs once this window has gone; the next start is the new version.
            from . import updater
            try:
                if Path(self._ready_path).is_file():
                    updater.apply(self._update, Path(self._ready_path), restart=False)
            except Exception as e:                       # a read-only folder: next time
                log.warning("update not installed on close: %s", e)
        self.root.destroy()


def _update_args(argv: list[str]) -> "tuple[Optional[int], Optional[str]]":
    """Handle the updater's command-line arguments (see updater.py).
    Returns (exit code, or None to go on and open the window; a note for
    the log)."""
    from . import updater
    if len(argv) >= 4 and argv[1] == "--finish-update":
        return updater.finish_update(argv[2], argv[3],
                                     restart="--no-restart" not in argv[4:]), None
    if "--self-test" in argv[1:]:
        return _self_test(), None
    # Installing for this user, and removing it (install.py): winget, the
    # Store and Installed apps run these, and nothing opens.
    if "--install" in argv[1:]:
        from . import install
        return install.install(), None
    if "--uninstall" in argv[1:]:
        from . import install
        return install.uninstall(quiet="--quiet" in argv[1:]), None
    if "--updated" in argv[1:]:
        updater.cleanup_after_update()
        return None, f"Updated to {__version__}."
    if "--update-failed" in argv[1:]:
        return None, (f"  [!] The update could not be installed; this is still "
                      f"{__version__}. Details: {updater.update_log()}")
    return None, None


def _self_test() -> int:
    """What CI runs on the built exe: the parts a bundle can miss (data
    files, lazily imported modules) load. 0 when they do."""
    try:
        from . import advisories, report  # noqa: F401
        if not advisories.bundled().advisories:
            return 1
        return 0
    except Exception:
        return 1


def main() -> None:
    code, start_note = _update_args(sys.argv)
    if code is not None:
        sys.exit(code)
    from . import updater
    if updater.install_kind() == "exe":
        updater.tidy()
        # The version Installed apps shows, if this is the installed copy
        # and an update changed it while the scanner wasn't the one running.
        from . import install
        install.refresh_version()
    # Windows DPI awareness — must be before Tk() creation
    try:
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    except (AttributeError, OSError):
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except (AttributeError, OSError):
            pass
    if sys.platform.startswith('win'):
        # Group the taskbar button under our own icon, not python.exe's.
        try:
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(
                "jamesccupps.HVACNetworkScanner")
        except (AttributeError, OSError):
            pass

    root = tk.Tk()
    try:
        dpi = root.winfo_fpixels('1i')
        root.tk.call('tk', 'scaling', dpi / 72.0)
    except Exception:
        pass

    HVACNetworkScannerGUI(root, settings_path=settings_mod.default_path(),
                          start_note=start_note)
    root.mainloop()


if __name__ == "__main__":
    main()
