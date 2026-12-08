#requires -Version 5.1
<#
.SYNOPSIS
  Safely switches the NIC connection of every CSL-* virtual machine between the phases of the [two-phase build].
.DESCRIPTION
  Follows the two-phase model in docs\02-network-isolation.md:

    Phase one, Provisioning (temporarily online): attach each CSL VM's NIC to a temporary
        switch (NAT/External, created by you beforehand) to install the OS, patch, install defensive tools, and download rules.
    Phase two, Isolated (fully isolated): reattach each CSL VM's NIC to CafeSec-Isolated (Private);
        only after that is any research allowed.

  This script changes only the SwitchName of the NICs of the CSL VMs listed in config\lab.psd1.
  It does [not] create, delete, or modify any switch itself, and does [not] touch any non-CSL virtual machine.

  -Phase Provisioning:
      Attach each CSL VM's NIC to the temporary switch named by -ProvisioningSwitch.
      That switch [must already exist]. If it does not, the script only prints how to create it and stops;
      it [never] silently creates an External switch for you (that would bridge a physical NIC and break the air gap).

  -Phase Isolated:
      Reattach each CSL VM's NIC to CafeSec-Isolated (read from Network.SwitchName in the config).
      When done, it reminds you to run 04-Verify-Isolation.ps1 for the host-side check.

  Idempotent: NICs already attached to the target switch are skipped (reported as "already in place"); safe to run repeatedly.
.PARAMETER Phase
  Provisioning = the temporarily online phase; Isolated = the fully isolated phase. Required.
.PARAMETER ProvisioningSwitch
  Name of the temporary switch to attach in phase one (your NAT/External switch).
  Used only with -Phase Provisioning; defaults to the placeholder name 'CafeSec-Provisioning'.
.PARAMETER WhatIf
  Only print the NIC switch actions that would run; change nothing.
.EXAMPLE
  # Phase one: attach to the NAT switch you created, to go online and install things
  .\Switch-LabNetwork.ps1 -Phase Provisioning -ProvisioningSwitch 'CafeSec-NAT'
.EXAMPLE
  # Phase two: switch everything back to the isolated switch, then verify
  .\Switch-LabNetwork.ps1 -Phase Isolated
  .\04-Verify-Isolation.ps1
.NOTES
  Needs administrator. Reads only config\lab.psd1 and follows the Get-LabConfig convention of lib\Common.ps1.
  Connect-VMNetworkAdapter -SwitchName reattaches a NIC to the given switch (same as phase E in the README).
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Provisioning', 'Isolated')]
    [string]$Phase,

    # Temporary online switch name (your NAT/External); used only in phase one.
    [string]$ProvisioningSwitch = 'CafeSec-Provisioning'
)

. "$PSScriptRoot\lib\Common.ps1"
Assert-Admin
$cfg = Get-LabConfig

$isolatedSwitch = $cfg.Network.SwitchName   # 'CafeSec-Isolated'

# ---- Resolve this phase's target switch (logic lives in LabLogic\Resolve-PhaseSwitch; see tests) ----
$phaseInfo    = Resolve-PhaseSwitch -Phase $Phase -IsolatedSwitch $isolatedSwitch -ProvisioningSwitch $ProvisioningSwitch
$targetSwitch = $phaseInfo.TargetSwitch

Write-Step "Phase switch: -Phase $Phase  ->  target switch '$targetSwitch'"

# =====================================================================
# 1) Check the target switch exists (never silently create an External switch)
# =====================================================================
$sw = Get-VMSwitch -Name $targetSwitch -ErrorAction SilentlyContinue
if (-not $sw) {
    if ($Phase -eq 'Isolated') {
        # A missing isolated switch means 02 has not been run yet; point to the existing script instead of creating it here.
        Write-Fail "Isolated switch '$targetSwitch' does not exist. Run 02-New-IsolatedSwitch.ps1 first to create the Private switch."
        return
    }

    # Phase one: the temporary switch is missing. Only explain; never create an External switch for the user (avoids bridging a physical NIC by mistake).
    Write-Fail "Temporary online switch '$targetSwitch' does not exist."
    Write-Warn2 "For isolation safety this script will [not] create an External/NAT switch for you (to avoid bridging a physical NIC by mistake and breaking the air gap)."
    Write-Host  ""
    Write-Host  "Create one of these by hand as needed, then rerun this script with -ProvisioningSwitch pointing at it:" -ForegroundColor Gray
    Write-Host  ""
    Write-Host  "  Option A: Internal + NAT (recommended: online only while installing, under your control)" -ForegroundColor Gray
    Write-Host  "    New-VMSwitch -Name '$targetSwitch' -SwitchType Internal" -ForegroundColor Gray
    Write-Host  "    # Give that host vNIC a gateway address (example subnet 172.31.250.0/24; must not overlap the isolated 10.10.10.0/24):" -ForegroundColor Gray
    Write-Host  "    New-NetIPAddress -IPAddress 172.31.250.1 -PrefixLength 24 -InterfaceAlias 'vEthernet ($targetSwitch)'" -ForegroundColor Gray
    Write-Host  "    New-NetNat -Name '${targetSwitch}-NAT' -InternalIPInterfaceAddressPrefix '172.31.250.0/24'" -ForegroundColor Gray
    Write-Host  "    # Inside the VM set by hand: IP 172.31.250.x / prefix 24 / gateway 172.31.250.1 / DNS your upstream (such as 1.1.1.1)" -ForegroundColor Gray
    Write-Host  ""
    Write-Host  "  Option B: External (bridges a physical NIC; least effort but the largest exposure; switch back to isolated when done)" -ForegroundColor Gray
    Write-Host  "    Get-NetAdapter | ft Name,InterfaceDescription,Status   # first confirm the name of the physical NIC to bridge" -ForegroundColor Gray
    Write-Host  "    New-VMSwitch -Name '$targetSwitch' -NetAdapterName '<your physical NIC name>' -AllowManagementOS `$true" -ForegroundColor Gray
    Write-Host  ""
    Write-Warn2 "Reminder: the temporary switch's subnet must not overlap the isolated subnet $($cfg.Network.Subnet). Once everything is installed, immediately run:"
    Write-Warn2 "  .\Switch-LabNetwork.ps1 -Phase Isolated   then   .\04-Verify-Isolation.ps1"
    return
}

# In phase one, give an explicit safety warning when attaching to an External switch (known to break isolation; temporary online use only).
if ($Phase -eq 'Provisioning' -and $sw.SwitchType -eq 'External') {
    Write-Warn2 "Target '$targetSwitch' is an External switch: in this phase the VMs [can reach the real network / internet]. Use it only to install the OS and tools."
    Write-Warn2 "When done, switch back to isolated immediately:  .\Switch-LabNetwork.ps1 -Phase Isolated"
}

# Guard: in phase one, stop anyone passing the isolated switch itself as the temporary switch.
if ($phaseInfo.ProvisioningEqualsIsolated) {
    Write-Fail "You passed the isolated switch '$isolatedSwitch' as the temporary online switch. The isolated switch cannot go online; specify a real NAT/External switch."
    return
}

Write-Ok "Target switch '$targetSwitch' exists, type = $($sw.SwitchType)."

# =====================================================================
# 2) Switch the NICs of each CSL VM (only VMs in the config inventory)
# =====================================================================
$switched = 0    # NICs actually reattached
$already  = 0    # NICs already in place, skipped
$missing  = 0    # VMs in the config but not on the host

foreach ($vmDef in $cfg.VMs) {
    $vmName = $vmDef.Name
    Write-Step "VM: $vmName  [$($vmDef.Role)]"

    $vm = Get-VM -Name $vmName -ErrorAction SilentlyContinue
    if (-not $vm) {
        Write-Warn2 "${vmName}: this VM has not been created on the host yet; skipping (run 03-New-LabVMs.ps1 first)."
        $missing++
        continue
    }

    $adapters = @(Get-VMNetworkAdapter -VMName $vmName)
    if ($adapters.Count -eq 0) {
        Write-Warn2 "${vmName}: has no NICs; skipping."
        continue
    }

    foreach ($a in $adapters) {
        $current = if ([string]::IsNullOrEmpty($a.SwitchName)) { '<not connected>' } else { $a.SwitchName }

        if ($a.SwitchName -eq $targetSwitch) {
            Write-Ok "$vmName / NIC '$($a.Name)': already attached to '$targetSwitch'; no change needed."
            $already++
            continue
        }

        if ($PSCmdlet.ShouldProcess("$vmName / NIC '$($a.Name)'", "Reattach from '$current' to '$targetSwitch'")) {
            # Connect-VMNetworkAdapter attaches the NIC straight to the target switch (whatever it was connected to before, or none).
            Connect-VMNetworkAdapter -VMNetworkAdapter $a -SwitchName $targetSwitch
            Write-Ok "$vmName / NIC '$($a.Name)': '$current'  ->  '$targetSwitch'"
            $switched++
        }
    }
}

# =====================================================================
# 3) Summary + current connection overview
# =====================================================================
Write-Step "Switch summary"
Write-Host "  NICs reattached: $switched   Already in place: $already   VMs not created: $missing"

Write-Host ""
Get-VM | Where-Object Name -like 'CSL-*' | ForEach-Object {
    $vmName = $_.Name
    Get-VMNetworkAdapter -VMName $vmName | Select-Object `
        @{n = 'VM'; e = { $vmName } }, `
        @{n = 'Adapter'; e = { $_.Name } }, `
        @{n = 'Switch'; e = { if ([string]::IsNullOrEmpty($_.SwitchName)) { '<not connected>' } else { $_.SwitchName } } }, `
        @{n = 'State'; e = { $_.Status } }
} | Format-Table -AutoSize

# =====================================================================
# 4) Next-step hints
# =====================================================================
if ($Phase -eq 'Isolated') {
    Write-Step "Now in [phase two: fully isolated]"
    Write-Warn2 "Run the host-side isolation check now:  .\04-Verify-Isolation.ps1"
    Write-Host  "Then run guest\Test-GuestIsolation.ps1 inside each Windows guest for the guest-side check." -ForegroundColor Gray
    Write-Host  "Isolation is compliant only when both the host side and the guest side PASS; only then may research begin." -ForegroundColor Gray
} else {
    Write-Step "Now in [phase one: temporarily online (Provisioning)]"
    Write-Host  "You can now install the OS, patches, and defensive tools inside each VM, and download rules (see docs\downloads.md)." -ForegroundColor Gray
    Write-Warn2 "Once everything is installed, you [must] switch back to isolated:  .\Switch-LabNetwork.ps1 -Phase Isolated"
}
