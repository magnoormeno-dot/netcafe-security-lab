#requires -Version 5.1
<#
.SYNOPSIS
  Prepares the Sigma and YARA runtimes and directory layout on the analysis side (CSL-Server or a dedicated analysis VM).
.DESCRIPTION
  Defensive only: Sigma = a generic detection rule language (converts to Wazuh / SIEM queries); YARA = file/memory signature matching.
  This script sets up only [the engines and directories] and ships no detection rules; you put your own rules into rules\sigma and rules\yara later.
  The isolated network cannot pip/choco install online, so two sources are supported:
    (A) online install during the temporarily online phase (default)
    (B) a local offline installer path
.PARAMETER YaraZip
  (Optional) Path to a local YARA release zip (offline install).
#>
[CmdletBinding()]
param([string]$YaraZip)
$ErrorActionPreference = 'Continue'
. "$PSScriptRoot\..\lib\Common.ps1"   # for Get-LabArtifactManifest / Test-LabArtifactChecksum (LabLogic)

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)   # Project root
$rulesSigma = Join-Path $root 'rules\sigma'
$rulesYara  = Join-Path $root 'rules\yara'
$tools      = Join-Path $root 'downloads\tools'
New-Item -ItemType Directory -Force -Path $rulesSigma,$rulesYara,$tools | Out-Null

Write-Host "=== Sigma engine (sigma-cli) ===" -ForegroundColor Cyan
if (Get-Command python -ErrorAction SilentlyContinue) {
    # Temporarily online phase: install sigma-cli + the OpenSearch backend.
    # Important: there is no official 'wazuh' sigma backend; the Wazuh indexer/Dashboard is built on OpenSearch,
    # so the opensearch backend produces queries that work directly in the Wazuh Dashboard / OpenSearch.
    python -m pip install --upgrade pip
    python -m pip install sigma-cli
    # sigma is a pip-installed console script; if its Scripts directory is not on PATH yet, calling it throws CommandNotFound,
    # and $LASTEXITCODE keeps the previous command's (pip's) 0, falsely reporting success. So resolve the command first, reset to zero explicitly, then check only the exit code.
    # Note: 'sigma plugin install' runs pip underneath, which writes progress to stderr and flips $? to $false,
    # so success [cannot] be judged by $? (a successful backend install would be misreported as WARN); trust only $LASTEXITCODE.
    # Consistent with the same fix in Invoke-RuleValidation.ps1.
    $sigmaCmd = Get-Command sigma -ErrorAction SilentlyContinue
    if ($sigmaCmd) {
        $global:LASTEXITCODE = 0
        & $sigmaCmd plugin install opensearch
        $ok = ($LASTEXITCODE -eq 0)
    } else {
        Write-Host "[WARN] sigma was not found on PATH after installing (the Python Scripts directory may not be on PATH). Reopen PowerShell or add that directory to PATH, then retry: sigma plugin install opensearch" -ForegroundColor Yellow
        $ok = $false
    }
    if ($ok) {
        Write-Host "[ OK ] sigma-cli + opensearch backend installed. Example conversions:" -ForegroundColor Green
        Write-Host "  # Generate a Lucene query (usable in the Wazuh Dashboard / OpenSearch):" -ForegroundColor Gray
        Write-Host "  sigma convert -t opensearch_lucene -p ecs_windows --disable-pipeline-check $rulesSigma\your_rule.yml" -ForegroundColor Gray
        Write-Host "  # Generate OpenSearch alerting monitor rule JSON:" -ForegroundColor Gray
        Write-Host "  sigma convert -t opensearch_lucene -f monitor_rule -p ecs_windows --disable-pipeline-check $rulesSigma\your_rule.yml" -ForegroundColor Gray
    } else {
        Write-Host "[WARN] The sigma opensearch backend did not install (possibly offline right now, or sigma is not on PATH). Retry during the temporarily online phase: sigma plugin install opensearch" -ForegroundColor Yellow
    }
} else {
    Write-Host "[WARN] python not detected. Install Python 3 first, then rerun; or install the sigma-cli wheel offline." -ForegroundColor Yellow
}

Write-Host "`n=== YARA engine ===" -ForegroundColor Cyan
$yaraExe = Join-Path $tools 'yara64.exe'
if ($YaraZip -and (Test-Path $YaraZip)) {
    Expand-Archive -Path $YaraZip -DestinationPath $tools -Force
    Write-Host "[ OK ] Extracted YARA from $YaraZip to $tools" -ForegroundColor Green
} elseif (Test-Path $yaraExe) {
    Write-Host "[ OK ] $yaraExe already exists" -ForegroundColor Green
} else {
    Write-Host "[WARN] No YARA provided. Download the VirusTotal/yara Windows release zip (link in docs\downloads.md)," -ForegroundColor Yellow
    Write-Host "       then rerun with -YaraZip pointing at it, or extract yara64.exe to $tools by hand" -ForegroundColor Yellow
}

# Reproducibility: if config\versions.psd1 pins a SHA256 for yara64.exe, check it, so the same build that produced the evidence is used.
if (Test-Path $yaraExe) {
    try {
        $pin   = (Get-LabArtifactManifest).Yara.ExeSha256
        $match = Test-LabArtifactChecksum -Path $yaraExe -ExpectedSha256 $pin
        if ($match -eq $true)      { Write-Host "[ OK ] yara64.exe matches the SHA256 pinned in versions.psd1 (reproducible)." -ForegroundColor Green }
        elseif ($match -eq $false) { Write-Host "[WARN] yara64.exe's SHA256 does not match versions.psd1: this is a different build from the one that produced the evidence, so results may not reproduce." -ForegroundColor Yellow }
        else                       { Write-Host "[INFO] versions.psd1 pins no yara64.exe hash; skipping the check." -ForegroundColor Gray }
    } catch {
        Write-Host "[INFO] Could not load versions.psd1 ($($_.Exception.Message)); skipping the yara check." -ForegroundColor Gray
    }
}

# Placeholder notes for the directories
Set-Content -Path (Join-Path $rulesSigma 'README.txt') -Value "Put your Sigma rules (.yml) in this directory. Convert with sigma convert -t opensearch_lucene -p ecs_windows --disable-pipeline-check <rule>.yml (see the Setup-RuleEngines.ps1 output and README.md)." -Encoding UTF8
Set-Content -Path (Join-Path $rulesYara  'README.txt') -Value "Put your YARA rules (.yar/.yara) in this directory. Scan with scripts\analysis\Invoke-YaraScan.ps1." -Encoding UTF8

Write-Host "`nDirectories ready:" -ForegroundColor Gray
Write-Host "  Sigma rules -> $rulesSigma" -ForegroundColor Gray
Write-Host "  YARA  rules -> $rulesYara" -ForegroundColor Gray
