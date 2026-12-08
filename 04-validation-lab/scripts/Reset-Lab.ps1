#requires -Version 5.1
<#
.SYNOPSIS
  [DESTRUCTIVE] Tear down CafeSec Lab: delete the 4 CSL virtual machines, their VHDX files, and the isolated switch.
.DESCRIPTION
  This is a teardown script that [permanently deletes] data. It is guarded in layers so it deletes only what it should:

    * What gets deleted is strictly limited to the CSL VMs listed in config\lab.psd1, their virtual disks
      (under Paths.VmRoot, default E:\CafeSec-Lab\VMs), and the isolated switch
      (Network.SwitchName, default CafeSec-Isolated).
    * It [never] touches any non-CSL virtual machine and [never] deletes any switch other than the isolated switch
      (for example the NAT/External switch you used in phase one is left as it is).
    * Running target VMs are shut down before deletion (graceful shutdown first, forced shutdown after a timeout).
    * After a VM is deleted its VHDX files are deleted separately, because Remove-VM removes only the configuration/registration, not the VHDX files.
    * Only empty VM subdirectories are deleted; a non-empty directory (which may hold things you added) is kept and reported.

  Confirmation (one of three is required):
    -WhatIf         Only previews what would be deleted and changes nothing (can be used alone; the safest "take a look").
    -Force          Explicitly says "I confirm the deletion" and skips the interactive prompt (for scripting / unattended runs).
    Interactive     If neither is given, the script lists everything and runs only after you [type DELETE in capitals].
.PARAMETER WhatIf
  Dry-run mode: prints every object that would be deleted, but deletes nothing. Takes top priority (if given, the run only previews).
.PARAMETER Force
  Non-interactive confirmation switch. Giving -Force counts as consent to delete; no DELETE prompt.
  (Renamed from -Confirm: -Confirm is a reserved PowerShell common parameter whose agreed meaning is "ask before each deletion",
   the opposite of "skip the prompt and delete" here, and easy to misuse, so -Force is used instead.)
.PARAMETER ShutdownTimeoutSec
  Seconds to wait for a graceful shutdown before forcing it (Stop-VM -Force). Default 120.
.EXAMPLE
  # Look at what would be deleted first (strongly recommended as the first step)
  .\Reset-Lab.ps1 -WhatIf
.EXAMPLE
  # Interactive confirmation: the script lists everything, then asks you to type DELETE
  .\Reset-Lab.ps1
.EXAMPLE
  # Unattended: you know the consequences; run it directly
  .\Reset-Lab.ps1 -Force
.NOTES
  Needs administrator. Follows the Get-LabConfig / Write-* conventions of lib\Common.ps1.
  This script does [not] use CmdletBinding's SupportsShouldProcess; it handles -WhatIf / -Force itself,
  to implement exactly the "explicit -Force or interactive DELETE" double-confirmation semantics.
#>
[CmdletBinding()]
param(
    [switch]$WhatIf,
    [switch]$Force,            # Non-interactive confirmation: if given, counts as consent to delete. Renamed from -Confirm to avoid the reserved name and its opposite meaning.
    [int]$ShutdownTimeoutSec = 120
)

. "$PSScriptRoot\lib\Common.ps1"
Assert-Admin
$cfg = Get-LabConfig

$vmRoot         = $cfg.Paths.VmRoot
$isolatedSwitch = $cfg.Network.SwitchName
$cslNames       = @($cfg.VMs | ForEach-Object { $_.Name })

Write-Step "CafeSec Lab teardown (Reset-Lab): destructive operation"
Write-Warn2 "This operation [permanently deletes] the objects below. Check the list carefully."

# =====================================================================
# 1) Inventory what would be deleted (read-only, no changes)
# =====================================================================

# --- 1a. Target VMs: only CSL VMs that are in the config inventory and actually exist on the host ---
$targetVMs = @()
foreach ($name in $cslNames) {
    $vm = Get-VM -Name $name -ErrorAction SilentlyContinue
    if ($vm) { $targetVMs += $vm }
}

# --- 1b. VHDX files currently attached to these VMs (Remove-VM does not delete them; delete them separately) ---
$targetVhds = @()
foreach ($vm in $targetVMs) {
    foreach ($hd in (Get-VMHardDiskDrive -VMName $vm.Name -ErrorAction SilentlyContinue)) {
        if ($hd.Path) { $targetVhds += $hd.Path }
    }
}

# --- 1c. Fallback: scan *.vhdx / *.avhdx in each CSL VM subdirectory under Paths.VmRoot (including checkpoint differencing disks, so nothing is left behind) ---
if (Test-Path $vmRoot) {
    foreach ($name in $cslNames) {
        $vmDir = Join-Path $vmRoot $name
        if (Test-Path $vmDir) {
            Get-ChildItem -Path $vmDir -Recurse -File -Include *.vhdx,*.avhdx -ErrorAction SilentlyContinue |
                ForEach-Object { $targetVhds += $_.FullName }
        }
    }
}
# De-duplicate (the same disk may be both attached and found by the directory scan)
$targetVhds = @($targetVhds | Sort-Object -Unique)

# --- 1d. The isolated switch (only this one; NAT/External and others are never included) ---
$targetSwitch = Get-VMSwitch -Name $isolatedSwitch -ErrorAction SilentlyContinue

# --- 1e. [Empty] subdirectories that can be cleaned up after the VMs are deleted ---
$targetDirs = @()
if (Test-Path $vmRoot) {
    foreach ($name in $cslNames) {
        $vmDir = Join-Path $vmRoot $name
        if (Test-Path $vmDir) { $targetDirs += $vmDir }
    }
}

# =====================================================================
# 2) Print the list
# =====================================================================
Write-Step "[Virtual machines] to delete (CSL only, in the config inventory and present)"
if ($targetVMs.Count -gt 0) {
    $targetVMs | Format-Table Name, State,
        @{n = 'MemGB'; e = { [math]::Round($_.MemoryStartup / 1GB, 0) } },
        @{n = 'Switch'; e = { (Get-VMNetworkAdapter -VMName $_.Name | Select-Object -First 1).SwitchName } } -AutoSize
} else {
    Write-Host "  (none: none of these CSL VMs exist right now)" -ForegroundColor Gray
}

Write-Step "[VHDX virtual disks] to delete (under $vmRoot)"
if ($targetVhds.Count -gt 0) {
    $targetVhds | ForEach-Object {
        $size = if (Test-Path $_) { '{0:N1} GB' -f ((Get-Item $_).Length / 1GB) } else { '?' }
        Write-Host ("  - {0}  [{1}]" -f $_, $size)
    }
} else {
    Write-Host "  (none)" -ForegroundColor Gray
}

Write-Step "[Isolated switch] to delete (only this one)"
if ($targetSwitch) {
    Write-Host ("  - {0}  (type {1})" -f $targetSwitch.Name, $targetSwitch.SwitchType)
} else {
    Write-Host "  (none: '$isolatedSwitch' does not exist right now)" -ForegroundColor Gray
}

Write-Step "[Empty directories] to clean up (only if they are empty after the disks are deleted)"
if ($targetDirs.Count -gt 0) {
    $targetDirs | ForEach-Object { Write-Host ("  - {0}" -f $_) }
} else {
    Write-Host "  (none)" -ForegroundColor Gray
}

# State clearly what will not be touched.
Write-Host ""
Write-Warn2 "These are [not] touched: any non-CSL virtual machine, any switch other than the isolated switch (including your NAT/External), and non-empty or unrelated directories under $vmRoot."

# Nothing to delete; finish now.
if ($targetVMs.Count -eq 0 -and $targetVhds.Count -eq 0 -and -not $targetSwitch) {
    Write-Ok "No deletable CafeSec objects found; the environment is already clean. Nothing to do."
    return
}

# =====================================================================
# 3) -WhatIf: preview only, never change anything
# =====================================================================
if ($WhatIf) {
    Write-Step "WhatIf dry run"
    Write-Ok "The above is the complete list of what would be deleted. This is -WhatIf; nothing was changed."
    Write-Host "Once you have checked it, rerun without -WhatIf (and type DELETE when asked), or add -Force to run directly." -ForegroundColor Gray
    return
}

# =====================================================================
# 4) Confirmation gate: -Force means explicit consent; otherwise require typing DELETE in capitals interactively
# =====================================================================
if (-not $Force) {
    Write-Step "Final confirmation"
    Write-Warn2 "This will [permanently delete] the VMs, VHDX files, and isolated switch listed above. It cannot be undone."
    $answer = Read-Host "To confirm the deletion, type [DELETE in capitals, in full] and press Enter (any other input cancels)"
    if ($answer -cne 'DELETE') {
        Write-Fail "DELETE was not entered (got: '$answer'). Cancelled; nothing was changed."
        return
    }
    Write-Ok "DELETE confirmation received."
} else {
    Write-Warn2 "Explicitly confirmed with -Force; skipping the interactive prompt and starting the deletion."
}

# =====================================================================
# 5) Delete
# =====================================================================

# --- 5a. Shut down first (only the target VMs) ---
Write-Step "Stopping running target VMs"
foreach ($vm in $targetVMs) {
    $live = Get-VM -Name $vm.Name -ErrorAction SilentlyContinue
    if ($live -and $live.State -ne 'Off') {
        Write-Host "  Shutting down $($vm.Name) (currently $($live.State))..."
        # Try a graceful shutdown first (through integration services), with some time to wait.
        Stop-VM -Name $vm.Name -ErrorAction SilentlyContinue
        $deadline = (Get-Date).AddSeconds($ShutdownTimeoutSec)
        while ((Get-Date) -lt $deadline) {
            $st = (Get-VM -Name $vm.Name -ErrorAction SilentlyContinue).State
            if ($st -eq 'Off') { break }
            Start-Sleep -Seconds 3
        }
        if ((Get-VM -Name $vm.Name -ErrorAction SilentlyContinue).State -ne 'Off') {
            Write-Warn2 "  $($vm.Name) graceful shutdown timed out ($ShutdownTimeoutSec s); forcing it off."
            Stop-VM -Name $vm.Name -TurnOff -Force -ErrorAction SilentlyContinue
        }
        Write-Ok "  $($vm.Name) stopped."
    } else {
        Write-Ok "  $($vm.Name) is already off."
    }
}

# --- 5b. Delete the VMs (note: Remove-VM removes only the configuration/registration, not the VHDX) ---
Write-Step "Deleting virtual machines (CSL only)"
foreach ($vm in $targetVMs) {
    # try/catch: if one VM fails to delete, report it and continue, so the teardown does not stop halfway (matches the disk deletion in 5c).
    try {
        Remove-VM -Name $vm.Name -Force -ErrorAction Stop
        Write-Ok "  Deleted VM '$($vm.Name)' (its VHDX files are deleted separately in the next step)."
    } catch {
        Write-Fail "  Could not delete VM '$($vm.Name)': $($_.Exception.Message)"
    }
}

# --- 5c. Delete the VHDX files ---
Write-Step "Deleting VHDX virtual disks"
foreach ($path in $targetVhds) {
    if (Test-Path $path) {
        try {
            Remove-Item -LiteralPath $path -Force -ErrorAction Stop
            Write-Ok "  Deleted $path"
        } catch {
            Write-Fail "  Could not delete $path : $($_.Exception.Message)"
        }
    } else {
        Write-Warn2 "  Skipped (file no longer exists): $path"
    }
}

# --- 5d. Clean up empty VM subdirectories (kept if not empty) ---
Write-Step "Cleaning up empty directories"
foreach ($dir in $targetDirs) {
    if (Test-Path $dir) {
        $remaining = @(Get-ChildItem -LiteralPath $dir -Force -Recurse -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer })
        if ($remaining.Count -eq 0) {
            Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
            Write-Ok "  Deleted empty directory $dir"
        } else {
            Write-Warn2 "  Kept $dir (it still has $($remaining.Count) file(s); content not created by CafeSec is not deleted)."
        }
    }
}

# --- 5e. Delete the isolated switch (and only this one) ---
Write-Step "Deleting the isolated switch"
if ($targetSwitch) {
    # Safety guard: only the isolated switch from the config may be deleted (LabLogic\Test-LabSwitchRemovable, unit-tested);
    # and, like the VM/VHDX deletion, wrapped in try/catch so an uncaught exception at the end cannot leave a half-torn-down state.
    if (Test-LabSwitchRemovable -SwitchName $targetSwitch.Name -IsolatedSwitchName $isolatedSwitch) {
        try {
            Remove-VMSwitch -Name $targetSwitch.Name -Force -ErrorAction Stop
            Write-Ok "  Deleted switch '$($targetSwitch.Name)'."
        } catch {
            Write-Fail "  Could not delete switch '$($targetSwitch.Name)': $($_.Exception.Message)"
        }
    } else {
        Write-Fail "  Blocked by the safety guard: '$($targetSwitch.Name)' is not the isolated switch '$isolatedSwitch'; refusing to delete it."
    }
} else {
    Write-Host "  (no isolated switch to delete)" -ForegroundColor Gray
}

# =====================================================================
# 6) Finish
# =====================================================================
Write-Step "Teardown complete"
Write-Ok "CafeSec Lab has been cleared. Non-CSL VMs and switches other than the isolated switch were not affected."
Write-Host "To rebuild: 02-New-IsolatedSwitch.ps1  ->  03-New-LabVMs.ps1." -ForegroundColor Gray
