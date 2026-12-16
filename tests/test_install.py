"""Installing the executable for this user (install.py). Windows only: the
registry keys are scratch ones under HKCU\\Software, the folders temporary."""
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest

from hvac_scanner import __version__, install, updater

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows installs only")


@pytest.fixture
def place(tmp_path, monkeypatch):
    """Install folder, Start menu and registry keys of the test's own."""
    root = rf"Software\HVACNetworkScannerTest-{uuid.uuid4().hex[:8]}"
    monkeypatch.setattr(install, "UNINSTALL_KEY", rf"{root}\Uninstall\HVAC Network Scanner")
    monkeypatch.setattr(install, "APP_PATH_KEY", rf"{root}\App Paths\HVACNetworkScanner.exe")
    monkeypatch.setenv(install.INSTALL_DIR_ENV, str(tmp_path / "Programs" / "HVAC Network Scanner"))
    monkeypatch.setenv(install.START_MENU_ENV, str(tmp_path / "Start Menu"))
    monkeypatch.setenv("APPDATA", str(tmp_path / "AppData"))     # the update log
    # A real program (Python's own) stands in for the scanner's exe: the shell
    # won't save a shortcut to a file that only looks like one.
    exe = tmp_path / "Downloads" / "HVACNetworkScanner.exe"
    exe.parent.mkdir()
    exe.write_bytes(Path(sys.executable).read_bytes())
    yield exe
    install._delete_key(root)


def test_install_puts_it_in_the_start_menu_and_installed_apps(place):
    assert install.install(place) == 0
    target = install.install_dir() / "HVACNetworkScanner.exe"
    assert target.read_bytes() == place.read_bytes()
    lnk = install.start_menu_dir() / "HVAC Network Scanner.lnk"
    assert Path(install.shortcut_target(lnk)) == target
    read = lambda name: install._read_value(install.UNINSTALL_KEY, name)  # noqa: E731
    assert read('DisplayName') == "HVAC Network Scanner"
    assert read('DisplayVersion') == __version__
    assert read('Publisher') == "James Cupps"
    assert read('UninstallString') == f'"{target}" --uninstall'
    assert read('QuietUninstallString') == f'"{target}" --uninstall --quiet'
    assert read('NoModify') == 1
    assert read('EstimatedSize') == (place.stat().st_size + 1023) // 1024
    assert install._read_value(install.APP_PATH_KEY, '') == str(target)
    assert install.installed_exe() == target
    assert install.is_installed_copy(target) and not install.is_installed_copy(place)
    assert "installed at" in updater.update_log().read_text(encoding='utf-8')


def test_installing_again_replaces_the_copy(place):
    assert install.install(place) == 0
    newer = Path(sys.executable).with_name("pythonw.exe").read_bytes()
    place.write_bytes(newer)
    assert install.install(place) == 0
    folder = install.install_dir()
    assert (folder / "HVACNetworkScanner.exe").read_bytes() == newer
    assert sorted(p.name for p in folder.iterdir()) == ["HVACNetworkScanner.exe"]


def test_uninstall_removes_it_all_but_the_settings(place):
    assert install.install(place) == 0
    folder = install.install_dir()
    (folder / "HVACNetworkScanner.exe.old").write_bytes(b"left by an update")
    assert install.uninstall(quiet=True) == 0
    assert not folder.exists()
    assert not (install.start_menu_dir() / "HVAC Network Scanner.lnk").exists()
    assert install._read_value(install.UNINSTALL_KEY, 'DisplayName') is None
    assert install._read_value(install.APP_PATH_KEY, '') is None
    assert install.installed_exe() is None
    assert place.exists()                        # the downloaded copy is the user's


def test_the_version_installed_apps_shows_follows_updates(place, monkeypatch):
    assert install.install(place) == 0
    target = install.install_dir() / "HVACNetworkScanner.exe"
    install._set_values(install.UNINSTALL_KEY, {'DisplayVersion': '2.0.0'})
    assert not install.refresh_version(place)    # not the installed copy: left alone
    assert install.refresh_version(target)
    assert install._read_value(install.UNINSTALL_KEY, 'DisplayVersion') == __version__
    assert not install.refresh_version(target)   # already right


def test_an_update_of_the_installed_copy_refreshes_the_version(place, monkeypatch):
    """finish_update, run by the downloaded exe, after the swap."""
    assert install.install(place) == 0
    target = install.install_dir() / "HVACNetworkScanner.exe"
    install._set_values(install.UNINSTALL_KEY, {'DisplayVersion': '2.0.0'})
    monkeypatch.setattr(updater, "_wait_for_exit", lambda pid: True)
    assert updater.finish_update(target, 1, new_exe=place, restart=False) == 0
    assert install._read_value(install.UNINSTALL_KEY, 'DisplayVersion') == __version__


def test_cleanup_takes_any_folder_name_literally(tmp_path):
    """The hidden cmd that removes the installed copy after it has ended:
    a name cmd would otherwise read (a variable, the loop's own, an escape,
    a command separator) is just a name."""
    folder = tmp_path / "scan %i 50% !x! ^a &b (c) %PATH%"
    folder.mkdir()
    exe = folder / "HVACNetworkScanner.old-1.exe"
    for f in (exe, folder / "HVACNetworkScanner.exe.old"):
        f.write_bytes(b"MZ")
    line, env = install.cleanup_command(exe, folder)
    subprocess.run(line, env=env, timeout=60)
    assert not folder.exists()
    # A folder with something else in it stays.
    folder.mkdir()
    exe.write_bytes(b"MZ")
    (folder / "notes.txt").write_text("mine")
    subprocess.run(line, env=env, timeout=60)
    assert not exe.exists() and (folder / "notes.txt").exists()


def test_a_running_copy_is_removed_once_it_has_ended(tmp_path):
    folder = tmp_path / "Programs" / "HVAC Network Scanner"
    folder.mkdir(parents=True)
    exe = folder / "HVACNetworkScanner.exe"
    exe.write_bytes(b"MZ")
    install.remove_after_exit(exe)
    deadline = time.monotonic() + 20
    while folder.exists() and time.monotonic() < deadline:
        time.sleep(0.2)
    assert not folder.exists()


def test_install_from_python_says_what_to_use_instead(capsys):
    assert updater.install_kind() == "source"
    assert install.install() == 1
    assert "pip" in capsys.readouterr().err


def test_the_exe_takes_install_and_uninstall(monkeypatch):
    from hvac_scanner import gui
    called = []
    monkeypatch.setattr(install, "install", lambda: called.append("install") or 0)
    monkeypatch.setattr(install, "uninstall", lambda quiet=False: called.append(quiet) or 0)
    assert gui._update_args(["x.exe", "--install"]) == (0, None)
    assert gui._update_args(["x.exe", "--uninstall", "--quiet"]) == (0, None)
    assert gui._update_args(["x.exe", "--uninstall"]) == (0, None)
    assert called == ["install", True, False]


def test_start_tidies_what_installing_over_a_running_copy_left(tmp_path):
    exe = tmp_path / "HVACNetworkScanner.exe"
    exe.write_bytes(b"MZ")
    for name in ("HVACNetworkScanner.old-123.exe", "HVACNetworkScanner.install-9.exe"):
        (tmp_path / name).write_bytes(b"MZ")
    updater.tidy(exe)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["HVACNetworkScanner.exe"]


def test_shortcuts_are_made_reliably(tmp_path):
    """CoUninitialize returns nothing: read as an HRESULT, what was left in
    the register failed an install now and then (seen on the built exe)."""
    target = tmp_path / "HVACNetworkScanner.exe"
    target.write_bytes(Path(sys.executable).read_bytes())
    for i in range(40):
        install.make_shortcut(tmp_path / f"s{i}.lnk", target, "x")
    assert install.shortcut_target(tmp_path / "s39.lnk") == str(target)


def test_about_offers_to_install_the_downloaded_exe(gui_app, monkeypatch):
    from hvac_scanner import gui
    asked, done = [], []
    monkeypatch.setattr(updater, "install_kind", lambda: "exe")
    monkeypatch.setattr(install, "is_installed_copy", lambda exe=None: False)
    monkeypatch.setattr(install, "install", lambda exe=None: done.append(1) or 0)
    monkeypatch.setattr(gui.messagebox, "askyesno", lambda *a, **kw: asked.append(a[1]) or True)
    monkeypatch.setattr(gui.messagebox, "showinfo", lambda *a, **kw: None)
    gui_app._show_about()
    assert "Install it for your account" in asked[0] and done == [1]
    # The installed copy itself is not offered it.
    asked.clear()
    monkeypatch.setattr(install, "is_installed_copy", lambda exe=None: True)
    gui_app._show_about()
    assert not asked
