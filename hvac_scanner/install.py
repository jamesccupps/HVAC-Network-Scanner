"""Install the Windows executable for the current user, and remove it again.

The executable is one portable file and runs from anywhere. Installing it is
for winget, the Microsoft Store and anyone who wants it in the Start menu:

    HVACNetworkScanner.exe --install             # silent; exit code 0 or 1
    HVACNetworkScanner.exe --uninstall [--quiet]

`--install` copies the running exe to ``%LOCALAPPDATA%\\Programs\\HVAC Network
Scanner``, puts a shortcut in the Start menu, and adds the scanner to
Installed apps (Settings > Apps) under HKCU, so no administrator rights are
needed. The installed copy keeps updating itself as any copy does, and the
version Installed apps shows follows it (`refresh_version`, run by the
updater after a swap and by the window as it starts).

`--uninstall` removes the shortcut and the Installed apps entry, and the
installed copy with its folder once it has ended. The settings folder
(``%APPDATA%\\HVACNetworkScanner``) stays; the message says where it is.

The names here are what winget and the Store know the scanner by (the
Installed apps key is winget's ProductCode): never change them.

Windows only; a copy run from Python has nothing to install (pip or pipx
installed it). Standard library only: the shortcut is made through the
shell's own IShellLink, by ctypes.
"""

from __future__ import annotations

import datetime as _dt
import os
import sys
from pathlib import Path
from typing import Optional

from . import __version__

APP_NAME = "HVAC Network Scanner"
EXE_NAME = "HVACNetworkScanner.exe"
PUBLISHER = "James Cupps"                 # the name the exe is signed with
HOMEPAGE = "https://github.com/jamesccupps/HVAC-Network-Scanner"
UNINSTALL_KEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\HVAC Network Scanner"
# Win+R "HVACNetworkScanner" starts it.
APP_PATH_KEY = r"Software\Microsoft\Windows\CurrentVersion\App Paths\HVACNetworkScanner.exe"
SHORTCUT_NAME = f"{APP_NAME}.lnk"

# Tests point these somewhere of their own.
INSTALL_DIR_ENV = "HVAC_INSTALL_DIR"
START_MENU_ENV = "HVAC_START_MENU_DIR"


class InstallError(Exception):
    pass


def install_dir() -> Path:
    if os.environ.get(INSTALL_DIR_ENV):
        return Path(os.environ[INSTALL_DIR_ENV])
    base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    return Path(base) / "Programs" / APP_NAME


def start_menu_dir() -> Path:
    if os.environ.get(START_MENU_ENV):
        return Path(os.environ[START_MENU_ENV])
    base = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
    return Path(base) / "Microsoft" / "Windows" / "Start Menu" / "Programs"


def _log(msg: str) -> None:
    """Into the update log, beside what the updater writes: winget and the
    Store show nothing a silent install says."""
    from .updater import _ulog
    _ulog(msg)


def _same_file(a: Path, b: Path) -> bool:
    try:
        return os.path.samefile(a, b)
    except OSError:
        return False


# ---------------------------------------------------------------------------
# The registry (HKCU)
# ---------------------------------------------------------------------------

def _set_values(key_path: str, values: dict) -> None:
    import winreg
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, key_path, 0,
                            winreg.KEY_SET_VALUE) as key:
        for name, value in values.items():
            kind = winreg.REG_DWORD if isinstance(value, int) else winreg.REG_SZ
            winreg.SetValueEx(key, name, 0, kind, value)


def _read_value(key_path: str, name: str) -> Optional[object]:
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path) as key:
            return winreg.QueryValueEx(key, name)[0]
    except (OSError, ImportError):
        return None


def _delete_key(key_path: str) -> None:
    """Delete a key and everything under it (ours have no subkeys)."""
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0,
                            winreg.KEY_ALL_ACCESS) as key:
            while True:
                try:
                    sub = winreg.EnumKey(key, 0)
                except OSError:
                    break
                _delete_key(f"{key_path}\\{sub}")
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key_path)
    except FileNotFoundError:
        pass


def register(exe: Path) -> None:
    """The Installed apps entry and App Paths for `exe`."""
    exe = Path(exe)
    try:
        kb = (exe.stat().st_size + 1023) // 1024
    except OSError:
        kb = 0
    _set_values(UNINSTALL_KEY, {
        'DisplayName': APP_NAME,
        'DisplayVersion': __version__,
        'Publisher': PUBLISHER,
        'DisplayIcon': f'"{exe}",0',
        'InstallLocation': str(exe.parent),
        'UninstallString': f'"{exe}" --uninstall',
        'QuietUninstallString': f'"{exe}" --uninstall --quiet',
        'URLInfoAbout': HOMEPAGE,
        'HelpLink': f"{HOMEPAGE}/issues",
        'InstallDate': _dt.date.today().strftime("%Y%m%d"),
        'EstimatedSize': kb,
        'NoModify': 1,
        'NoRepair': 1,
    })
    _set_values(APP_PATH_KEY, {'': str(exe), 'Path': str(exe.parent)})


def installed_exe() -> Optional[Path]:
    """The installed copy Installed apps names, if it is there."""
    where = _read_value(UNINSTALL_KEY, 'InstallLocation')
    if not isinstance(where, str) or not where:
        return None
    exe = Path(where) / EXE_NAME
    return exe if exe.exists() else None


def is_installed_copy(exe: Optional[Path] = None) -> bool:
    """Whether `exe` (the running one) is the copy Installed apps names."""
    from .updater import current_exe
    installed = installed_exe()
    return installed is not None and _same_file(installed, Path(exe or current_exe()))


def refresh_version(exe: Optional[Path] = None) -> bool:
    """After an update: the version Installed apps shows is this one's, when
    `exe` (the running exe, or the one an update just put in place) is the
    installed copy. Returns whether it changed anything."""
    if sys.platform != "win32":
        return False
    try:
        from .updater import current_exe
        exe = Path(exe or current_exe())
        where = _read_value(UNINSTALL_KEY, 'InstallLocation')
        if not isinstance(where, str) or not _same_file(Path(where), exe.parent):
            return False
        if _read_value(UNINSTALL_KEY, 'DisplayVersion') == __version__:
            return False
        _set_values(UNINSTALL_KEY, {'DisplayVersion': __version__})
        return True
    except (OSError, ImportError):
        return False


# ---------------------------------------------------------------------------
# The Start menu shortcut, through the shell's IShellLink
# ---------------------------------------------------------------------------

_CLSID_SHELL_LINK = "{00021401-0000-0000-C000-000000000046}"
_IID_ISHELL_LINK_W = "{000214F9-0000-0000-C000-000000000046}"
_IID_IPERSIST_FILE = "{0000010B-0000-0000-C000-000000000046}"
# Method slots in the interfaces' vtables (IUnknown's three come first).
_RELEASE, _QUERY = 2, 0
_SL_GET_PATH, _SL_SET_DESCRIPTION, _SL_SET_WORKING_DIR = 3, 7, 9
_SL_SET_ICON, _SL_SET_PATH = 17, 20
_PF_LOAD, _PF_SAVE = 5, 6


def _com():
    import ctypes
    from ctypes import wintypes

    class GUID(ctypes.Structure):
        _fields_ = [('a', wintypes.DWORD), ('b', wintypes.WORD), ('c', wintypes.WORD),
                    ('d', ctypes.c_ubyte * 8)]

    ole32 = ctypes.OleDLL('ole32')
    # OleDLL takes every function to return an HRESULT and raises on a
    # failing one. CoUninitialize returns nothing, so whatever happened to be
    # in the register was read as its result: now and then a "failure" that
    # made a finished install report an error.
    ole32.CoUninitialize.restype = None

    def guid(text: str) -> GUID:
        g = GUID()
        ole32.CLSIDFromString(ctypes.c_wchar_p(text), ctypes.byref(g))
        return g

    def method(obj, slot: int, restype, *argtypes):
        vtable = ctypes.cast(obj, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p)))[0]
        proto = ctypes.WINFUNCTYPE(restype, ctypes.c_void_p, *argtypes)(vtable[slot])
        return lambda *args: proto(obj, *args)

    return ctypes, wintypes, ole32, GUID, guid, method


def _with_link(work):
    """Run work(link, persist_file, ...) on a new ShellLink object, COM set
    up and released around it."""
    ctypes, wintypes, ole32, GUID, guid, method = _com()
    try:
        ole32.CoInitialize(None)
        uninit = True
    except OSError:                        # already set up another way on this thread
        uninit = False
    link, persist = ctypes.c_void_p(), ctypes.c_void_p()
    try:
        ole32.CoCreateInstance(ctypes.byref(guid(_CLSID_SHELL_LINK)), None, 1,
                               ctypes.byref(guid(_IID_ISHELL_LINK_W)), ctypes.byref(link))
        method(link, _QUERY, ctypes.HRESULT, ctypes.POINTER(GUID),
               ctypes.POINTER(ctypes.c_void_p))(ctypes.byref(guid(_IID_IPERSIST_FILE)),
                                                ctypes.byref(persist))
        return work(link, persist, ctypes, wintypes, method)
    finally:
        for obj in (persist, link):
            if obj:
                method(obj, _RELEASE, ctypes.c_ulong)()
        if uninit:
            ole32.CoUninitialize()


def make_shortcut(lnk: Path, target: Path, description: str = "") -> None:
    """Write a shortcut at `lnk` that starts `target`."""
    def work(link, persist, ctypes, wintypes, method):
        method(link, _SL_SET_PATH, ctypes.HRESULT, ctypes.c_wchar_p)(str(target))
        method(link, _SL_SET_WORKING_DIR, ctypes.HRESULT, ctypes.c_wchar_p)(str(target.parent))
        method(link, _SL_SET_ICON, ctypes.HRESULT, ctypes.c_wchar_p, ctypes.c_int)(
            str(target), 0)
        if description:
            method(link, _SL_SET_DESCRIPTION, ctypes.HRESULT, ctypes.c_wchar_p)(description)
        method(persist, _PF_SAVE, ctypes.HRESULT, ctypes.c_wchar_p, wintypes.BOOL)(
            str(lnk), True)
    lnk.parent.mkdir(parents=True, exist_ok=True)
    _with_link(work)


def shortcut_target(lnk: Path) -> str:
    """The program a shortcut starts ('' if it can't be read)."""
    def work(link, persist, ctypes, wintypes, method):
        method(persist, _PF_LOAD, ctypes.HRESULT, ctypes.c_wchar_p, wintypes.DWORD)(str(lnk), 0)
        buf = ctypes.create_unicode_buffer(1024)
        method(link, _SL_GET_PATH, ctypes.HRESULT, ctypes.c_wchar_p, ctypes.c_int,
               ctypes.c_void_p, wintypes.DWORD)(buf, len(buf), None, 0)
        return buf.value
    try:
        return _with_link(work)
    except OSError:
        return ''


# ---------------------------------------------------------------------------
# Installing and removing
# ---------------------------------------------------------------------------

def copy_into_place(exe: Path, folder: Path) -> Path:
    """Copy `exe` to `folder`/HVACNetworkScanner.exe and return that path.

    Copied under another name first and renamed into place, so a failure
    leaves an installed copy as it was. One that is running (installing
    again over it) is renamed aside first: Windows lets a running exe be
    renamed, not overwritten; the next start of the scanner removes it.
    """
    folder.mkdir(parents=True, exist_ok=True)
    dest = folder / EXE_NAME
    if dest.exists() and _same_file(exe, dest):
        return dest
    tmp = folder / f"HVACNetworkScanner.install-{os.getpid()}.exe"
    try:
        with open(exe, 'rb') as src, open(tmp, 'wb') as out:
            while chunk := src.read(1 << 20):
                out.write(chunk)
            out.flush()
            os.fsync(out.fileno())       # on the disk before it takes the name
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    old = folder / f"HVACNetworkScanner.old-{os.getpid()}.exe"
    moved = False
    try:
        if dest.exists():
            os.replace(dest, old)
            moved = True
        os.replace(tmp, dest)
    except BaseException:
        tmp.unlink(missing_ok=True)
        if moved:
            os.replace(old, dest)
        raise
    if moved:
        try:
            old.unlink()
        except OSError:
            pass                          # still running: removed at its next start
    return dest


def install(exe: Optional[Path] = None) -> int:
    """`--install`: the running exe (or `exe`) installed for this user, with
    nothing shown. 0 when all of it worked, else 1 (and why in the update
    log)."""
    from .updater import current_exe, install_kind
    if sys.platform != "win32" or (exe is None and install_kind() != "exe"):
        print("--install is for the Windows executable; a copy run from Python is "
              "installed and updated with pip or pipx.", file=sys.stderr)
        return 1
    source = Path(exe or current_exe())
    try:
        target = copy_into_place(source, install_dir())
        make_shortcut(start_menu_dir() / SHORTCUT_NAME, target,
                      "Find and identify building automation devices")
        register(target)
    except Exception as e:                # winget only sees the exit code
        _log(f"install: failed: {e!r}")
        return 1
    _log(f"install: {__version__} installed at {target}")
    return 0


def remove_registration() -> None:
    """The Start menu shortcut, Installed apps and App Paths, gone."""
    for key in (UNINSTALL_KEY, APP_PATH_KEY):
        try:
            _delete_key(key)
        except OSError:
            pass
    try:
        (start_menu_dir() / SHORTCUT_NAME).unlink(missing_ok=True)
    except OSError:
        pass


def uninstall(quiet: bool = False) -> int:
    """`--uninstall`: what --install added, gone. The installed copy and its
    folder go too: at once if it isn't the one running, else once this
    process has ended. The settings folder stays."""
    if sys.platform != "win32":
        return 1
    from .updater import current_exe
    from .settings import default_path
    installed = installed_exe()
    running = current_exe()
    remove_registration()
    folder = install_dir()
    if installed is not None:
        folder = installed.parent
    if installed is not None and _same_file(installed, running):
        remove_after_exit(installed)
    elif installed is not None:
        try:
            installed.unlink()
            _remove_leftovers(folder)
        except OSError:
            remove_after_exit(installed)
    _log(f"uninstall: {__version__} removed from {folder}")
    if not quiet:
        _tell(f"{APP_NAME} was removed.\n\nYour settings are in "
              f"{default_path().parent}; delete that folder too if you don't need them.")
    return 0


def _remove_leftovers(folder: Path) -> None:
    for pattern in ("HVACNetworkScanner.exe.old", "HVACNetworkScanner.old-*.exe",
                    "HVACNetworkScanner.install-*.exe"):
        for p in folder.glob(pattern):
            try:
                p.unlink()
            except OSError:
                pass
    try:
        folder.rmdir()                    # only if nothing else is in it
    except OSError:
        pass


def cleanup_command(exe: Path, folder: Path) -> tuple[str, dict]:
    """The hidden cmd that deletes `exe` once it can (every second for half
    a minute), the leftovers of updates beside it, and `folder` if nothing
    else is in it. The paths go in through environment variables, read with
    delayed expansion (``!VAR!``), so a ``%``, ``!``, ``^`` or ``&`` in a
    folder's name is just a character. Returns (command line, environment)."""
    system = Path(os.environ.get("SystemRoot") or r"C:\Windows")
    script = ('for /l %i in (1,1,30) do @(if exist "!HVAC_EXE!" (del /f /q "!HVAC_EXE!" 2>nul '
              '& ping -n 2 127.0.0.1 >nul)) & del /f /q "!HVAC_DIR!\\HVACNetworkScanner.exe.old" '
              '"!HVAC_DIR!\\HVACNetworkScanner.old-*.exe" '
              '"!HVAC_DIR!\\HVACNetworkScanner.install-*.exe" 2>nul & rd "!HVAC_DIR!" 2>nul')
    env = dict(os.environ, HVAC_EXE=str(exe), HVAC_DIR=str(folder))
    return f'"{system / "System32" / "cmd.exe"}" /d /v:on /c "{script}"', env


def remove_after_exit(exe: Path) -> None:
    """Delete `exe` and its folder once this process has ended: a running exe
    can't delete itself. It is renamed first, so a copy installed again
    meanwhile (winget uninstall, then install) isn't the one deleted."""
    import subprocess
    own = exe.with_name(f"HVACNetworkScanner.old-{os.getpid()}.exe")
    try:
        os.replace(exe, own)
        exe = own
    except OSError:
        pass
    line, env = cleanup_command(exe, exe.parent)
    system = Path(os.environ.get("SystemRoot") or r"C:\Windows")
    subprocess.Popen(line, env=env, cwd=str(system), close_fds=True,
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL,
                     creationflags=0x08000000 | 0x00000200)   # no window, own group


def _tell(text: str) -> None:
    """A message box without Tk (the exe runs --uninstall with no window)."""
    try:
        import ctypes
        ctypes.windll.user32.MessageBoxW(None, text, APP_NAME, 0x40)   # MB_ICONINFORMATION
    except (AttributeError, OSError):
        print(text, file=sys.stderr)
