#requires -Version 5.1
<#
.SYNOPSIS
  Seam 2: deploys the main repo's 02-integrity-monitor (the CafeSec integrity monitor) into a lab Windows VM,
  builds a baseline of the billing path and scans it, using real Sysmon/event logs in place of its synthetic fixtures.
.DESCRIPTION
  Run inside a lab Windows client. It creates its own venv, installs the tool in editable mode (with the windows extras),
  generates an HMAC signing key and a baseline, then scans a billing-style path.
  The entry point is `python -m integrity_monitor` (the package ships __main__), so it works whether or not the Scripts directory is on PATH.

  Two phases: the pip dependencies (blake3/click/psutil/pyyaml/requests/pywin32/python-evtx) need the network,
  so deploy during [phase one (temporarily online)], or install offline with -WheelDir pointing at a wheel directory.
  The tool is a conservative defensive monitor: it only reads, hashes, and compares; it never modifies, bypasses, or tampers with any billing software.

.PARAMETER SourceDir
  Source directory of 02-integrity-monitor. Defaults to Repo.IntegrityMonitor in lab.psd1;
  inside a VM you usually copy that folder in first with Copy-VMFile/ISO, then point -SourceDir at it.
.PARAMETER BillingPath
  Billing-style path to baseline and scan, default C:\CafeBilling.
.PARAMETER WorkDir
  Working directory for the venv, baseline, and key, default C:\CafeSec\integrity.
.PARAMETER WheelDir
  (Optional) Offline wheel directory; if given, installs offline with --no-index --find-links.
.PARAMETER InstallOnly
  Install only; no baseline or scan.
.EXAMPLE
  .\Deploy-IntegrityMonitor.ps1 -SourceDir C:\CafeSec\02-integrity-monitor -BillingPath C:\CafeBilling
.NOTES
  Run as administrator if possible (reads protected paths / event logs). Python 3.10+ must be installed (see docs\downloads.md).
#>
[CmdletBinding()]
param(
    [string]$SourceDir,
    [string]$BillingPath = 'C:\CafeBilling',
    [string]$WorkDir     = 'C:\CafeSec\integrity',
    [string]$WheelDir,
    [switch]$InstallOnly
)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\..\lib\Common.ps1"

$moduleRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
if (-not $SourceDir) {
    try { $cfg = Get-LabConfig; $rel = $cfg.Repo.IntegrityMonitor } catch { $rel = '..\02-integrity-monitor' }
    $cand = Join-Path $moduleRoot $rel
    $rp = Resolve-Path -LiteralPath $cand -ErrorAction SilentlyContinue
    $SourceDir = if ($rp) { $rp.ProviderPath } else { $cand }
}

Write-Step "Deploying the integrity monitor (02-integrity-monitor)"
if (-not (Test-Path (Join-Path $SourceDir 'pyproject.toml'))) {
    Write-Fail "No pyproject.toml found in $SourceDir. Copy the 02-integrity-monitor folder onto this machine and point -SourceDir at it."
    return
}
$py = Get-Command python -ErrorAction SilentlyContinue
if (-not $py) { Write-Fail "python not found. Install Python 3.10+ first (see docs\downloads.md)."; return }

# 1) venv
if (-not (Test-Path $WorkDir)) { New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null }
$venv = Join-Path $WorkDir '.venv'
$venvPy = Join-Path $venv 'Scripts\python.exe'
if (-not (Test-Path $venvPy)) {
    Write-Host "Creating venv: $venv" -ForegroundColor Cyan
    & python -m venv $venv
}
if (-not (Test-Path $venvPy)) { Write-Fail "venv creation failed."; return }

# 2) Install (online, or from an offline wheelhouse)
Write-Host "Installing cafesec-integrity-monitor (editable + windows extras)..." -ForegroundColor Cyan
& $venvPy -m pip install --upgrade pip | Out-Null
if ($WheelDir) {
    if (-not (Test-Path $WheelDir)) { Write-Fail "WheelDir does not exist: $WheelDir"; return }
    & $venvPy -m pip install --no-index --find-links $WheelDir -e "$SourceDir[windows]"
} else {
    & $venvPy -m pip install -e "$SourceDir[windows]"
}
if ($LASTEXITCODE -ne 0) {
    Write-Warn2 "Install with the [windows] extras failed; falling back to the core dependencies only (event log parsing may be limited)."
    & $venvPy -m pip install -e $SourceDir
    if ($LASTEXITCODE -ne 0) { Write-Fail "Install failed. If you are offline, point -WheelDir at an offline wheel directory."; return }
}
# Check the entry point works
& $venvPy -m integrity_monitor --help *> $null
if ($LASTEXITCODE -ne 0) { Write-Warn2 "`python -m integrity_monitor` self-check returned non-zero; check the installation." }
else { Write-Ok "Integrity monitor installed; entry point works (python -m integrity_monitor)." }

if ($InstallOnly) { Write-Step "Install-only run complete."; return }

# 3) Baseline + scan
if (-not (Test-Path $BillingPath)) {
    Write-Warn2 "Billing path does not exist: $BillingPath. Create one for the demo first (with a few sample files), or point -BillingPath at a real path."
    New-Item -ItemType Directory -Path $BillingPath -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $BillingPath 'billing-agent.cfg') -Value 'demo=true' -Encoding ASCII
}
$store = Join-Path $WorkDir 'baseline.json'
$hmac  = Join-Path $WorkDir 'hmac.key'
if (-not (Test-Path $hmac)) {
    # Generate a 32-byte random HMAC key (keep the key and the baseline out of the same writable directory; this is a demo, separate them in production)
    $bytes = New-Object byte[] 32
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    [System.IO.File]::WriteAllBytes($hmac, $bytes)
    Write-Ok "Generated HMAC key: $hmac (in production, put it where the billing user cannot write)."
}

Write-Step "Building baseline: $BillingPath"
& $venvPy -m integrity_monitor baseline create --path $BillingPath --store $store --hmac-key-file $hmac
Write-Step "Comparison scan"
& $venvPy -m integrity_monitor scan --path $BillingPath --store $store --hmac-key-file $hmac
Write-Step "Verifying the baseline signature"
& $venvPy -m integrity_monitor verify --store $store --hmac-key-file $hmac

Write-Step "Done"
Write-Host "Change a billing file in the lab and scan again to see the drift detected (validating the integrity monitor on real telemetry)." -ForegroundColor Gray
Write-Host "The process / event log anomaly checks consume this machine's real Sysmon/Security logs (see 02-integrity-monitor\docs)." -ForegroundColor Gray
