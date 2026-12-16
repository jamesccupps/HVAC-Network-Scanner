# Install the built exe for this user and remove it again, the way winget,
# the Microsoft Store and Installed apps do:
#
#   1. dist\HVACNetworkScanner.exe --install, twice (an install over an
#      installed copy is an upgrade): exit code 0, the copy in
#      %LOCALAPPDATA%\Programs\HVAC Network Scanner, a Start menu shortcut
#      to it, and the Installed apps entry (HKCU) with this version and the
#      uninstall commands;
#   2. the installed copy starts and stays up;
#   3. the entry's QuietUninstallString: exit code 0, and the shortcut, the
#      entry and the installed copy with its folder gone.
#
# CI runs it on the built exe (ci.yml, after the update test). On a PC of your
# own it installs and removes the scanner for your account: don't run it
# where you use an installed copy.
#
#   pwsh packaging/test_install.ps1 [-Exe path\to\HVACNetworkScanner.exe]
param([string]$Exe = '')
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$built = if ($Exe) { (Resolve-Path $Exe).Path } else { Join-Path $root 'dist\HVACNetworkScanner.exe' }
if (-not (Test-Path $built)) { throw "build the exe first: $built is missing" }
$version = [regex]::Match((Get-Content (Join-Path $root 'hvac_scanner\__init__.py') -Raw),
    '__version__\s*=\s*"([^"]+)"').Groups[1].Value
$folder = Join-Path $env:LOCALAPPDATA 'Programs\HVAC Network Scanner'
$installed = Join-Path $folder 'HVACNetworkScanner.exe'
$lnk = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\HVAC Network Scanner.lnk'
$key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\HVAC Network Scanner'

function Fail([string]$message) {
    if ($env:GITHUB_ACTIONS) { "::error title=Install test::$message" }
    throw $message
}

if (Test-Path $key) { Fail "an Installed apps entry is already there; this test would remove it" }

foreach ($round in 1, 2) {
    $p = Start-Process -FilePath $built -ArgumentList '--install' -PassThru -Wait
    if ($p.ExitCode -ne 0) { Fail "--install (round $round) exited $($p.ExitCode)" }
}
if (-not (Test-Path $installed)) { Fail "$installed is missing" }
if ((Get-FileHash $installed).Hash -ne (Get-FileHash $built).Hash) { Fail "the installed copy isn't the built exe" }
$target = (New-Object -ComObject WScript.Shell).CreateShortcut($lnk).TargetPath
if ($target -ne $installed) { Fail "the Start menu shortcut points at '$target'" }
$entry = Get-ItemProperty $key
if ($entry.DisplayName -ne 'HVAC Network Scanner') { Fail "DisplayName is '$($entry.DisplayName)'" }
if ($entry.DisplayVersion -ne $version) { Fail "DisplayVersion is '$($entry.DisplayVersion)', not $version" }
if ($entry.Publisher -ne 'James Cupps') { Fail "Publisher is '$($entry.Publisher)'" }
if ($entry.QuietUninstallString -ne "`"$installed`" --uninstall --quiet") {
    Fail "QuietUninstallString is '$($entry.QuietUninstallString)'"
}
$left = Get-ChildItem $folder | Where-Object Name -ne 'HVACNetworkScanner.exe'
if ($left) { Fail "left beside the installed copy: $($left.Name -join ', ')" }
"installed: $installed, $version, Start menu shortcut and Installed apps entry"

$app = Start-Process -FilePath $installed -PassThru
Start-Sleep -Seconds 8
if ($app.HasExited) { Fail "the installed copy exited at once (code $($app.ExitCode))" }
# The window runs in a child of the exe's launcher (PyInstaller): stopping
# the launcher alone leaves it running, and the installed file in use.
Get-CimInstance Win32_Process -Filter "ParentProcessId=$($app.Id)" |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Stop-Process -Id $app.Id -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2
"the installed copy started and stayed running"

# What Installed apps and winget run: the entry's own command.
$p = Start-Process -FilePath $installed -ArgumentList '--uninstall', '--quiet' -PassThru -Wait
if ($p.ExitCode -ne 0) { Fail "--uninstall --quiet exited $($p.ExitCode)" }
if (Test-Path $key) { Fail "the Installed apps entry is still there" }
if (Test-Path $lnk) { Fail "the Start menu shortcut is still there" }
$deadline = (Get-Date).AddSeconds(45)
while ((Test-Path $folder) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
if (Test-Path $folder) { Fail "$folder is still there: $((Get-ChildItem $folder).Name -join ', ')" }
"uninstalled: the shortcut, the entry and $folder are gone"
