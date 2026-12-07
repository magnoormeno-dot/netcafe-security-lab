#requires -Version 5.1
<#
.SYNOPSIS
  Create a fully isolated Hyper-V private virtual switch. This is the foundation of the whole environment's compliance.
.DESCRIPTION
  Why Private and not Internal:
    - Private  : VM <-> VM only. The host does [not] get a vEthernet adapter,
                 so at the network-stack level the host has no interface into this subnet at all: the strongest isolation.
    - Internal : VM <-> VM and VM <-> host. The host gets an extra vEthernet adapter (and can ping VMs).
    - External : bridged to a physical NIC, with internet access. [Strictly forbidden in this lab.]
  It corresponds to the VirtualBox "Internal Network" in the original plan (VM-only, never touches the host);
  the equivalent, and stricter, Hyper-V option is Private.
.NOTES
  Needs administrator. Idempotent: if a switch with the same name exists, its type is checked instead of rebuilding it.
#>
[CmdletBinding()]
param()
. "$PSScriptRoot\lib\Common.ps1"
Assert-Admin
$cfg = Get-LabConfig
$name = $cfg.Network.SwitchName

Write-Step "Creating isolated private switch: $name ($($cfg.Network.Subnet))"

$existing = Get-VMSwitch -Name $name -ErrorAction SilentlyContinue
if ($existing) {
    if ($existing.SwitchType -eq 'Private') {
        Write-Ok "Switch '$name' already exists and is of type Private."
    } else {
        Write-Fail "Switch '$name' already exists but its type is $($existing.SwitchType) (not Private)!"
        Write-Fail "This breaks isolation. Delete it first: Remove-VMSwitch -Name '$name' -Force, then rerun this script."
        return
    }
} else {
    New-VMSwitch -Name $name -SwitchType Private | Out-Null
    Write-Ok "Created Private switch '$name'."
}

# --- Immediate self-check: confirm the host did not gain an adapter into the isolated subnet ---
Write-Step "Self-check: confirm the host is not exposed on the isolated subnet"
$hostAdapter = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "*$name*" -or $_.InterfaceDescription -like "*$name*" }
if ($hostAdapter) {
    Write-Fail "The host has a virtual adapter tied to this switch: $($hostAdapter.Name)"
    Write-Fail "A Private switch should not create a host vNIC. Check the switch type!"
} else {
    Write-Ok "The host has [no] vEthernet adapter for this switch: the isolation precondition holds."
    Write-Ok "That is, the host cannot ping any VM on the isolated network at the network layer."
}

Write-Host ""
Get-VMSwitch -Name $name | Format-Table Name, SwitchType, AllowManagementOS -AutoSize
Write-Step "Next: 03-New-LabVMs.ps1  (create the 4 VMs and attach them to this switch)"
