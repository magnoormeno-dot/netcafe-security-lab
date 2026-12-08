#requires -Version 5.1
<#
.SYNOPSIS
  Seam 1: validates the [real] Sigma / YARA rules under the main repo's 01-hardening-checklist/detection directly, and writes a report.
.DESCRIPTION
  This is the seam between the validation lab and the detection rules. It does not copy the rules; it reads them in place from the repo's detection directory:
    * Sigma: `sigma convert` with sigma-cli's opensearch backend. Converts = the rule's syntax and fields are usable.
    * YARA : compiles each rule with yara64.exe (scanning an empty temp file; exit code 0 = compiles); optionally scans -Target for real.
  Writes reports\rule-validation-<timestamp>.md and .jsonl.

  Honest boundary: this script does [offline convert/compile checks of the rules] (catching syntax/field errors).
  "Does the rule fire on real telemetry" has to be checked in the [running lab]: after deploying Sysmon/WEF/Wazuh,
  you trigger a benign action by hand inside the isolated environment (such as stopping a test service), then confirm the hit in Wazuh/ForwardedEvents.
  This script performs no attack or trigger action.

.PARAMETER SigmaDir
  Sigma rule directory. Defaults to Repo.DetectionSigma in lab.psd1 (resolved relative to the module root to ../01-.../detection/sigma).
.PARAMETER YaraDir
  YARA rule directory. Defaults to Repo.DetectionYara in lab.psd1.
.PARAMETER Target
  (Optional) Directory/file to scan with the YARA rules; without it only the compile check runs.
.PARAMETER YaraExe
  Path to yara64.exe, default downloads\tools\yara64.exe (see Setup-RuleEngines.ps1).
.PARAMETER Pipeline
  Processing pipeline for sigma convert, default ecs_windows (matches Sysmon/Windows fields).
.EXAMPLE
  .\Invoke-RuleValidation.ps1                       # Validate every Sigma/YARA rule in the repo
.EXAMPLE
  .\Invoke-RuleValidation.ps1 -Target C:\Samples    # Also scan a directory with YARA
.NOTES
  No administrator needed. Needs sigma-cli (opensearch backend) and yara64.exe, installed by Setup-RuleEngines.ps1 during the temporarily online phase.
#>
[CmdletBinding()]
param(
    [string]$SigmaDir,
    [string]$YaraDir,
    [string]$Target,
    [string]$YaraExe,
    [string]$Pipeline = 'ecs_windows',
    # OpenSearch backend target. Current pySigma-backend-opensearch exposes 'opensearch_lucene'
    # (the older 'opensearch' target name was removed). ecs_windows ECS mappings are valid for
    # OpenSearch (an Elasticsearch fork), so we pass --disable-pipeline-check on the convert below.
    [string]$SigmaTarget = 'opensearch_lucene'
)
$ErrorActionPreference = 'Continue'   # A failed rule conversion/compile is data and must not end the script
. "$PSScriptRoot\..\lib\Common.ps1"

$moduleRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)   # 04-validation-lab\
$cfg = Get-LabConfig

function Resolve-RepoPath {
    param([string]$Relative)
    $p = Join-Path $moduleRoot $Relative
    $rp = Resolve-Path -LiteralPath $p -ErrorAction SilentlyContinue
    if ($rp) { return $rp.ProviderPath } else { return $p }
}

if (-not $SigmaDir) { $SigmaDir = Resolve-RepoPath $cfg.Repo.DetectionSigma }
if (-not $YaraDir)  { $YaraDir  = Resolve-RepoPath $cfg.Repo.DetectionYara }
if (-not $YaraExe)  { $YaraExe  = Join-Path $moduleRoot 'downloads\tools\yara64.exe' }

Write-Step "Rule validation (consuming the main repo's 01-hardening-checklist/detection)"
Write-Host "  Sigma dir: $SigmaDir" -ForegroundColor Gray
Write-Host "  YARA  dir: $YaraDir"  -ForegroundColor Gray

$results = @()

# ---------- Sigma ----------
Write-Step "Sigma -> opensearch conversion check"
$sigmaCmd = Get-Command sigma -ErrorAction SilentlyContinue
if (-not $sigmaCmd) {
    Write-Warn2 "sigma not found (run analysis\Setup-RuleEngines.ps1 during the temporarily online phase first). Skipping the Sigma check."
} elseif (-not (Test-Path $SigmaDir)) {
    Write-Warn2 "Sigma directory does not exist: $SigmaDir. Skipping."
} else {
    $sigmaFiles = Get-ChildItem -Path $SigmaDir -Recurse -Filter *.yml -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notlike '*example*' }   # Skip the *.example.yml tuning samples
    foreach ($f in $sigmaFiles) {
        $global:LASTEXITCODE = 0
        # sigma-cli writes progress ("Parsing Sigma rules") to stderr, so $? is unreliable here
        # (it would flip to $false on any stderr write); judge success by the native exit code only.
        $out = & $sigmaCmd convert -t $SigmaTarget -p $Pipeline --disable-pipeline-check $f.FullName 2>&1
        $ok = ($LASTEXITCODE -eq 0)
        $msg = 'converted'
        if (-not $ok) {
            # sigma-cli prints the actual error (its own message or a Python exception) last, after the
            # "Parsing Sigma rules" progress line on stderr. Keep that last line so the report says what broke.
            $lines = @($out | ForEach-Object { "$_".Trim() } | Where-Object { $_ -and $_ -notmatch '^Parsing Sigma rules' })
            $msg = if ($lines.Count) { "exit $($LASTEXITCODE): $($lines[-1])" } else { "exit $($LASTEXITCODE)" }
        }
        $results += [pscustomobject]@{ kind='sigma'; rule=$f.Name; ok=$ok; detail=$msg }
        Write-Host ("  {0} {1}" -f $(if($ok){'[ OK ]'}else{'[FAIL]'}), $f.Name) -ForegroundColor $(if($ok){'Green'}else{'Red'})
        if (-not $ok) { Write-Host ("        $msg") -ForegroundColor DarkYellow }
    }
}

# ---------- YARA ----------
$yaraHeader = 'YARA compile check'
if ($Target) { $yaraHeader += " + live scan of $Target" }
Write-Step $yaraHeader
if (-not (Test-Path $YaraExe)) {
    Write-Warn2 "yara64.exe not found ($YaraExe). Run analysis\Setup-RuleEngines.ps1 first. Skipping the YARA check."
} elseif (-not (Test-Path $YaraDir)) {
    Write-Warn2 "YARA directory does not exist: $YaraDir. Skipping."
} else {
    # Empty temp file for the compile check (yara needs a scan target)
    $tmp = Join-Path $env:TEMP ("cafesec_yara_probe_{0}.bin" -f $PID)
    Set-Content -LiteralPath $tmp -Value 'cafesec-rule-compile-probe' -Encoding ASCII
    try {
        $yaraFiles = Get-ChildItem -Path $YaraDir -Recurse -Include *.yar,*.yara -ErrorAction SilentlyContinue
        foreach ($r in $yaraFiles) {
            $scanPath = if ($Target) { $Target } else { $tmp }
            $global:LASTEXITCODE = 0
            $out = & $YaraExe -w $r.FullName $scanPath 2>&1
            # yara: 0 = success (0 whether or not anything matched); non-zero = compile/run error
            $ok = ($LASTEXITCODE -eq 0)
            $hits = if ($ok -and $Target) { @($out | Where-Object { $_ -and $_ -notmatch '^yara' }).Count } else { 0 }
            $msg = if ($ok) { if ($Target) { "compiled; matches=$hits" } else { 'compiled' } } else { (($out | Out-String).Trim() -split "`n" | Select-Object -First 2) -join ' ' }
            $results += [pscustomobject]@{ kind='yara'; rule=$r.Name; ok=$ok; detail=$msg }
            Write-Host ("  {0} {1}  {2}" -f $(if($ok){'[ OK ]'}else{'[FAIL]'}), $r.Name, $(if($ok -and $Target){"(matches=$hits)"}else{''})) -ForegroundColor $(if($ok){'Green'}else{'Red'})
            if (-not $ok) { Write-Host ("        $msg") -ForegroundColor DarkYellow }
        }
    } finally {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    }
}

# ---------- Report ----------
$stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
$reportDir = Join-Path $moduleRoot 'reports'
if (-not (Test-Path $reportDir)) { New-Item -ItemType Directory -Path $reportDir -Force | Out-Null }
$mdPath  = Join-Path $reportDir "rule-validation-$stamp.md"
$jsonl   = Join-Path $reportDir "rule-validation-$stamp.jsonl"

$pass = @($results | Where-Object ok).Count
$fail = @($results | Where-Object { -not $_.ok }).Count

$md = @()
$md += "# Rule validation report ($stamp)"
$md += ""
$md += "> Synthetic lab evidence (rule convert/compile check). Not field validation; requires human review before it is cited."
$md += ""
$md += "Source rules: ``01-hardening-checklist/detection`` | Pipeline: ``$Pipeline`` | Pass: **$pass** Fail: **$fail**"
$md += ""
$md += "| Kind | Rule | Result | Detail |"
$md += "| --- | --- | --- | --- |"
foreach ($r in $results) {
    $md += ("| {0} | {1} | {2} | {3} |" -f $r.kind, $r.rule, $(if($r.ok){'✅'}else{'❌'}), ($r.detail -replace '\|','\\|'))
}
Set-Content -LiteralPath $mdPath -Value ($md -join "`r`n") -Encoding UTF8
$results | ForEach-Object { $_ | ConvertTo-Json -Compress } | Set-Content -LiteralPath $jsonl -Encoding UTF8

Write-Step "Done: Pass=$pass Fail=$fail"
Write-Host "  Report: $mdPath" -ForegroundColor Gray
Write-Host "  Data:   $jsonl"  -ForegroundColor Gray
Write-Host "  Next: after deploying Sysmon/WEF/Wazuh in the running lab, trigger benign actions by hand for [live-fire] hit validation (see COVERAGE.md)." -ForegroundColor Gray
