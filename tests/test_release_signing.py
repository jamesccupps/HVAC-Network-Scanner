"""The executable's signing in ci.yml keeps to its rules.

Two jobs hold a signing identity: authenticode (Azure Artifact Signing, as
James Cupps) and attest (Sigstore, the build attestation). Anything running in
such a job could sign whatever it liked, so they run only pinned actions and
the repository's own PowerShell: nothing from PyPI, and never the program. The
SHA-256 published beside the exe, and the attestation, must be of the file
that was tested, which is the signed one. See the comment above windows-exe in
ci.yml.

Read as text (the project has no YAML dependency): a job is everything under
a two-space-indented ``name:`` line in ``jobs:``.
"""

import re
from pathlib import Path

import pytest

CI = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "ci.yml"


def _jobs():
    text = CI.read_text(encoding="utf-8").replace("\r\n", "\n")
    jobs, name = {}, None
    for line in text[text.index("\njobs:\n"):].split("\n")[2:]:
        head = re.match(r"^ {2}([A-Za-z][\w-]*):\s*$", line)
        if head:
            name = head.group(1)
            jobs[name] = []
        elif name and not re.match(r"^\s*#", line):
            jobs[name].append(re.sub(r"\s+#\s.*$", "", line))  # trailing comments too
    return {k: "\n".join(v) for k, v in jobs.items()}


JOBS = _jobs()


def _with(pattern):
    return sorted(k for k, v in JOBS.items() if re.search(pattern, v))


def test_only_the_signing_jobs_get_an_identity():
    assert _with(r"id-token:\s*write") == ["attest", "authenticode"]


def test_only_authenticode_signs_in_to_azure_from_the_release_environment():
    assert _with(r"secrets\.AZURE_") == ["authenticode"]
    assert _with(r"(?m)^\s*environment:\s*release\s*$") == ["authenticode"]
    assert re.search(r"(?m)^\s*if:\s*startsWith\(github\.ref, 'refs/tags/v'\)\s*$", JOBS["authenticode"])
    assert "./packaging/authenticode.ps1 -File dist\\HVACNetworkScanner.exe" in JOBS["authenticode"]


@pytest.mark.parametrize("job", ["authenticode", "attest"])
def test_signing_jobs_run_no_pypi_code_and_never_the_program(job):
    ran = re.findall(r"\bpip\b|\bpython\b|setup-python|PyInstaller|requirements|Start-Process|test_update|self-test", JOBS[job])
    assert ran == []


def test_the_signing_module_is_pinned_by_hash():
    """Install-Module pins a version, not the bytes; the job installs the
    module through a script that checks the package's SHA-256 (2.15)."""
    job = JOBS["authenticode"]
    assert "Install-Module" not in job
    assert "./packaging/install_artifactsigning.ps1" in job
    root = CI.parent.parent.parent / "packaging"
    script = (root / "install_artifactsigning.ps1").read_text(encoding="utf-8")
    assert re.search(r"(?m)^\$Sha256 = '[0-9a-f]{64}'$", script)
    version = re.search(r"(?m)^\$Version = '([\d.]+)'$", script).group(1)
    imports = (root / "authenticode.ps1").read_text(encoding="utf-8")
    assert f"Import-Module ArtifactSigning -RequiredVersion {version}" in imports


def test_the_build_job_has_no_secrets_and_no_identity():
    assert "secrets." not in JOBS["windows-exe"]
    assert "id-token" not in JOBS["windows-exe"]


def test_the_signed_file_is_tested_then_hashed_then_attested():
    verify = JOBS["verify"]
    assert "needs: [windows-exe, authenticode]" in verify
    assert "'HVACNetworkScanner-signed'" in verify
    order = [verify.index(step) for step in (
        "check_signatures.ps1 -Publisher 'CN=James Cupps, O=James Cupps'",
        "--self-test",
        "./packaging/test_update.ps1",
        "./packaging/test_install.ps1",
        "HVACNetworkScanner.exe.sha256",
        "name: HVACNetworkScanner-windows-exe",
    )]
    assert order == sorted(order)
    attest = JOBS["attest"]
    assert "needs: verify" in attest
    assert "name: HVACNetworkScanner-windows-exe" in attest
    assert "subject-path: dist/HVACNetworkScanner.exe" in attest


def test_virustotal_scans_the_release_file_with_its_key_only():
    """The verified artifact, on release tags only (not -signtest), with the
    VirusTotal key and nothing else: no identity, no other secret, nothing
    installed (packaging/virustotal.py is standard library)."""
    job = JOBS["virustotal"]
    assert "needs: verify" in job and "name: HVACNetworkScanner-windows-exe" in job
    assert "startsWith(github.ref, 'refs/tags/v')" in job and "-signtest" in job
    assert re.findall(r"secrets\.\w+", job) == ["secrets.VT_API_KEY"]
    assert _with(r"secrets\.VT_API_KEY") == ["virustotal"]
    assert "id-token" not in job and "environment:" not in job
    assert re.findall(r"\bpip\b|setup-python|requirements|Start-Process", job) == []
    assert "python3 packaging/virustotal.py dist/HVACNetworkScanner.exe" in job
