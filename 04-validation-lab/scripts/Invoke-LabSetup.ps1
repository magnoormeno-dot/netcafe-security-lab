#requires -Version 5.1
<#
.SYNOPSIS
  CafeSec Lab one-step host-side orchestration: runs the 00->04 host scripts in order (preflight -> enable Hyper-V -> create the isolated switch
  -> create the VMs -> host-side isolation check), handles the reboot gate after Hyper-V is enabled, and prints the in-VM / domain next steps at the end.

.DESCRIPTION
  This script orchestrates only the [host-side] steps that can be automated. The in-VM steps (installing the OS, static IPs, DC promotion / domain join,
  deploying Sysmon/Wazuh/WEF, rule engines) cannot be run from the host; a checklist and doc pointers are printed at the end.

  Design:
    * Each step runs in [its own powershell.exe child process], which contains any `exit` in the child script (04 uses exit $fail, for example)
      so it cannot end this orchestration session; success is judged by the child's ExitCode. Child output shows live in this console.
    * Idempotent: every child script can be rerun. If enabling Hyper-V needs a reboot, this script stops; run it again after rebooting to resume.
    * Safe: -DryRun only prints the plan and runs nothing (and needs no administrator); a failed required step stops at once; nothing destructive runs here.

.PARAMETER StartAt
  First step number (0-4), default 0. After the reboot, -StartAt 2 skips completed steps (simply rerunning is also safe; child scripts are idempotent).
.PARAMETER StopAt
  Last step number (0-4), default 4.
.PARAMETER DryRun
  Print the steps and commands that would run, without running any child script (no administrator needed; good for a preview).
.PARAMETER VmWhatIf
  Pass -WhatIf to step 3 (create VMs) to preview the VMs without creating them.
.PARAMETER NoPrompt
  Non-interactive: skip the confirmation before starting.
.EXAMPLE
  .\Invoke-LabSetup.ps1 -DryRun          # Look at the plan first (no administrator needed)
.EXAMPLE
  .\Invoke-LabSetup.ps1                   # Orchestrate 00->04 for real, as administrator
.EXAMPLE
  .\Invoke-LabSetup.ps1 -StartAt 2        # After the Hyper-V reboot, continue from "create the switch"
.NOTES
  Running for real needs administrator (except -DryRun). This script covers only the host side; for the domain / defensive stack see D-G in the README and docs\03.
#>
[CmdletBinding()]
param(
    [ValidateRange(0,4)][int]$StartAt = 0,
    [ValidateRange(0,4)][int]$StopAt  = 4,
    [switch]$DryRun,
    [switch]$VmWhatIf,
    [switch]$NoPrompt
)
. "$PSScriptRoot\lib\Common.ps1"

# Run one host script in its own child process: contain its exit, capture ExitCode, pass output through to the console.
function Invoke-HostStep {
    param(
        [int]$Num,
        [string]$Title,
        [string]$ScriptName,
        [string[]]$ScriptArgs = @()
    )
    $path = Join-Path $PSScriptRoot $ScriptName
    Write-Host ""
    Write-Host ("===== Step {0} / {1} =====" -f $Num, $Title) -ForegroundColor Magenta
    Write-Host ("  -> {0} {1}" -f $ScriptName, ($ScriptArgs -join ' ')) -ForegroundColor DarkGray
    if (-not (Test-Path $path)) { Write-Fail "Script not found: $path"; return 1 }
    if ($DryRun) { Write-Warn2 "  [DryRun] not running."; return 0 }

    $argLine = '-NoProfile -ExecutionPolicy Bypass -File "{0}"' -f $path
    if ($ScriptArgs.Count) { $argLine += ' ' + ($ScriptArgs -join ' ') }
    $p = Start-Process -FilePath 'powershell.exe' -ArgumentList $argLine -NoNewWindow -Wait -PassThru
    if ($null -ne $p.ExitCode) { return [int]$p.ExitCode } else { return 0 }
}

# DryRun needs no administrator (preview only); only a real run requires administrator.
if (-not $DryRun) { Assert-Admin }
Get-LabConfig | Out-Null   # Check early that lab.psd1 loads (each child script reads it again when it runs)

Write-Step "CafeSec Lab host-side orchestration (Invoke-LabSetup)"
Write-Host ("Range: step {0} -> {1}{2}" -f $StartAt, $StopAt, $(if ($DryRun) { '   [DryRun]' } else { '' })) -ForegroundColor Gray
if ($StartAt -gt $StopAt) { Write-Fail "StartAt ($StartAt) is greater than StopAt ($StopAt)."; return }

# ---- Required preconditions (locale-safe; stop if not met) ----
$edition = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name EditionID -ErrorAction SilentlyContinue).EditionID
if (Test-IsHomeEdition -EditionId $edition) {
    Write-Fail "This is a Home edition ($edition), which does not include Hyper-V. Pro/Enterprise/Education/Server is required."
    return
}
$hvPresent = (Get-CimInstance Win32_ComputerSystem).HypervisorPresent
$vtFw = (Get-CimInstance Win32_Processor | Select-Object -First 1).VirtualizationFirmwareEnabled
if (-not ($hvPresent -or $vtFw)) {
    Write-Fail "No virtualization (VT-x) detected. Enable Intel VT-x in BIOS/UEFI and try again."
    return
}
Write-Ok ("Preconditions passed: EditionID={0}, HypervisorPresent={1}" -f $edition, $hvPresent)

# ---- Step plan ----
$vmArgs = if ($VmWhatIf) { @('-WhatIf') } else { @() }
$steps = @(
    @{ Num = 0; Title = 'Preflight (read-only)';       Script = '00-Preflight-Check.ps1';   Args = @();           Advisory = $true;  RebootGate = $false }
    @{ Num = 1; Title = 'Enable Hyper-V';              Script = '01-Enable-HyperV.ps1';     Args = @('-NoPrompt');Advisory = $false; RebootGate = $true  }
    @{ Num = 2; Title = 'Create isolated switch';      Script = '02-New-IsolatedSwitch.ps1';Args = @();           Advisory = $false; RebootGate = $false }
    @{ Num = 3; Title = 'Create the 4 lab VMs';         Script = '03-New-LabVMs.ps1';        Args = $vmArgs;       Advisory = $false; RebootGate = $false }
    @{ Num = 4; Title = 'Host-side isolation check';   Script = '04-Verify-Isolation.ps1';  Args = @();           Advisory = $true;  RebootGate = $false }
)

# Print the plan
Write-Host "`nSteps to run in order (host side only):" -ForegroundColor Cyan
$steps | Where-Object { $_.Num -ge $StartAt -and $_.Num -le $StopAt } |
    ForEach-Object { Write-Host ("  [{0}] {1}  ({2})" -f $_.Num, $_.Title, $_.Script) -ForegroundColor Gray }

if (-not $NoPrompt -and -not $DryRun) {
    $ans = Read-Host "`nStart? [y/N]"
    if ($ans -notmatch '^(y|Y)') { Write-Warn2 "Cancelled."; return }
}

# ---- Run ----
$results = @()
foreach ($s in $steps) {
    if ($s.Num -lt $StartAt -or $s.Num -gt $StopAt) { continue }

    $code = Invoke-HostStep -Num $s.Num -Title $s.Title -ScriptName $s.Script -ScriptArgs $s.Args
    $ok = ($code -eq 0)
    $status = if ($ok) { 'OK' } elseif ($s.Advisory) { 'WARN' } else { 'FAIL' }
    $results += [pscustomobject]@{ Step = $s.Num; Title = $s.Title; ExitCode = $code; Status = $status }

    # Hyper-V reboot gate: once enabled, creating the switch/VMs needs the vmms service running and the Hyper-V module ready.
    if ($s.RebootGate -and -not $DryRun) {
        $vmms = Get-Service vmms -ErrorAction SilentlyContinue
        $rebootPending = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
        # The reboot-gate decision lives in LabLogic\Test-HyperVRebootGate (a pure function; see tests\LabLogic.Tests.ps1).
        $needsReboot = Test-HyperVRebootGate -VmmsStatus ([string]$vmms.Status) -HasSwitchCmdlet ([bool](Get-Command New-VMSwitch -ErrorAction SilentlyContinue)) -RebootPending $rebootPending
        if ($needsReboot) {
            Write-Host ""
            Write-Warn2 "Hyper-V is enabled, but a [reboot] is needed before continuing (the vmms service / Hyper-V module is not ready yet)."
            Write-Host  "Reboot this machine, then run it again (child scripts are idempotent and skip completed steps):" -ForegroundColor Yellow
            Write-Host  "    .\Invoke-LabSetup.ps1            # or   .\Invoke-LabSetup.ps1 -StartAt 2" -ForegroundColor Yellow
            Write-Step "Paused at the reboot gate"
            $results | Format-Table Step, Title, ExitCode, Status -AutoSize
            return
        }
        Write-Ok "Hyper-V ready (vmms running); continuing."
    }

    # A failed required step stops the run; a failed advisory step only warns and continues.
    if (-not $ok -and -not $s.Advisory) {
        Write-Host ""
        Write-Fail "Step $($s.Num) ($($s.Title)) failed (ExitCode=$code). Orchestration stopped; investigate and rerun."
        break
    }
    if (-not $ok -and $s.Advisory) {
        Write-Warn2 "Step $($s.Num) ($($s.Title)) returned non-zero (ExitCode=$code); this step is advisory, continuing."
    }
}

# ---- Summary ----
Write-Step "Orchestration summary"
$results | Format-Table Step, Title, ExitCode, Status -AutoSize

if ($DryRun) {
    Write-Warn2 "DryRun finished: the above is the plan; nothing was changed. Drop -DryRun and run as administrator to orchestrate for real."
}

# ---- Next steps (in-VM / domain; cannot be run from the host) ----
Write-Step "Next steps (in-VM / domain)"
Write-Host @'
Once the host-side scaffolding is in place (isolated switch + 4 VMs), continue with D-G in the README:

  Phase one (temporarily online to install the OS and tools):
    .\Switch-LabNetwork.ps1 -Phase Provisioning -ProvisioningSwitch <your NAT switch>
    - Start each VM and install the OS; download and install Sysmon / Wazuh agent / tools per docs\downloads.md
    - To inject tools offline, pack them into an ISO with .\New-PayloadIso.ps1

  Build the domain (see docs\03-domain-and-wef.md):
    CSL-Server:  .\domain\Install-DomainController.ps1 -SafeModePassword (Read-Host -AsSecureString)
                 After reboot: .\domain\Set-DcDnsAirgap.ps1
    Clients:     .\domain\Join-LabDomain.ps1 -DomainCredential (Get-Credential CAFESEC\Administrator)

  Defensive stack:
    Ubuntu:      bash scripts/wazuh/install-wazuh-manager.sh
    Windows:     guest\Deploy-Sysmon.ps1  /  guest\Install-WazuhAgent.ps1
    DC:          guest\Configure-WEC-Collector.ps1  ->  domain\New-WefGpo.ps1
    Analysis:    analysis\Setup-RuleEngines.ps1

  Phase two (lock down isolation and verify):
    .\Switch-LabNetwork.ps1 -Phase Isolated
    Static IP on each VM (domain members add -DnsServer 10.10.10.20; the DC uses -DnsServer 127.0.0.1)
    Host side:   .\04-Verify-Isolation.ps1
    Inside each VM: Windows -> guest\Test-GuestIsolation.ps1 ; Ubuntu -> wazuh/test-guest-isolation.sh
    >> Isolation is compliant only when both the host side and the guest side PASS; only then may research begin. <<
'@ -ForegroundColor Gray
