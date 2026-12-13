"""The window's command on a Python without Tk (most Linux distributions
package tkinter separately): it says what to install, not a traceback."""
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

# Run as a fresh Python with tkinter made unimportable, from the source tree.
NO_TK = "import sys; sys.modules['tkinter'] = None\n"


def _run(code: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-c", NO_TK + code], cwd=ROOT, capture_output=True,
                          text=True, timeout=60)


def _says_what_to_install(r: subprocess.CompletedProcess) -> None:
    assert r.returncode == 1, r.stderr
    assert "Traceback" not in r.stderr
    for line in ("needs Tk (Python's tkinter)", "sudo apt install python3-tk",
                 "sudo dnf install python3-tkinter", "sudo pacman -S tk",
                 "sudo zypper install python3-tk", "The command line needs no Tk: hvac-scanner --help"):
        assert line in r.stderr, line


def test_the_gui_command_runs_the_launcher():
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    section = text.split("[project.gui-scripts]", 1)[1].split("\n[", 1)[0]
    assert re.search(r'^hvac-scanner-gui = "hvac_scanner\.launch:main"$', section, re.M)


def test_without_tk_the_command_says_what_to_install():
    r = _run("from hvac_scanner.launch import main\n"
             "try:\n    main()\n"
             "finally:\n    print('gui imported:', 'hvac_scanner.gui' in sys.modules)\n")
    _says_what_to_install(r)
    assert "gui imported: False" in r.stdout


def test_without_tk_python_m_says_what_to_install():
    _says_what_to_install(_run("import runpy; runpy.run_module('hvac_scanner', run_name='__main__')"))


def test_the_command_line_needs_no_tk():
    r = _run("from hvac_scanner.cli import main; sys.exit(main(['--version']))")
    assert r.returncode == 0 and "Traceback" not in r.stderr, r.stderr


def test_with_tk_the_launcher_opens_the_window(monkeypatch):
    pytest.importorskip("tkinter")
    from hvac_scanner import gui, launch
    opened = []
    monkeypatch.setattr(gui, "main", lambda: opened.append(True))
    launch.main()
    assert opened == [True]
