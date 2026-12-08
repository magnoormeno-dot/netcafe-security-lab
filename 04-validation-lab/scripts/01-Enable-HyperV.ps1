#requires -Version 5.1
<#
.SYNOPSIS
  Enable the Hyper-V platform and management tools. Needs administrator; usually requires a reboot afterwards.
.NOTES
  This machine reports HypervisorPresent=True, so Hyper-V/VBS/WSL2 may already be present.
  Even so, explicitly enabling Microsoft-Hyper-V-All makes sure the PowerShell module,
  the vmms service, and virtual switch management are all in place. The script is idempotent: it skips if already enabled.
#>
[CmdletBinding()]
param([switch]$NoPrompt)
. "$PSScriptRoot\lib\Common.ps1"
Assert-Admin

Write-Step "Enable Hyper-V"

$feature = Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All
if ($feature.State -eq 'Enabled') {
    Write-Ok "Hyper-V is already enabled; nothing to do."
} else {
    Write-Host "About to enable feature: Microsoft-Hyper-V-All (including management tools)"
    if (-not $NoPrompt) {
        $ans = Read-Host "Continue? A reboot may be required afterwards [y/N]"
        if ($ans -notmatch '^(y|Y)') { Write-Warn2 "Cancelled."; return }
    }
    $r = Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All -All -NoRestart
    Write-Ok "Hyper-V feature enabled."
    if ($r.RestartNeeded) {
        Write-Warn2 "A reboot is required for this to take effect. Reboot, then run 02-New-IsolatedSwitch.ps1"
    }
}

# Confirm the core service and module
$svc = Get-Service vmms -ErrorAction SilentlyContinue
if ($svc) { Write-Ok "Hyper-V management service vmms status: $($svc.Status)" }
if (Get-Command New-VMSwitch -ErrorAction SilentlyContinue) { Write-Ok "Hyper-V PowerShell module available (New-VMSwitch is ready)" }
else { Write-Warn2 "Hyper-V PowerShell module not detected; you may need to reboot and try again." }

Write-Step "Done. After rebooting (if asked), run: 02-New-IsolatedSwitch.ps1"
