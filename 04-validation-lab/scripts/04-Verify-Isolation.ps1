#requires -Version 5.1
<#
.SYNOPSIS
  Host-side isolation check. Confirms the isolated switch is configured correctly and the host cannot reach the isolated subnet.
.DESCRIPTION
  This is the host-side evidence that isolation really works. The checks inside the guests (pinging the internet fails, etc.)
  are done by guest\Test-GuestIsolation.ps1. Both sides must pass for the lab to be compliant.
.NOTES
  Read-only; changes nothing. Run it after every structural change.
#>
[CmdletBinding()]
param()
. "$PSScriptRoot\lib\Common.ps1"
$cfg  = Get-LabConfig
$name = $cfg.Network.SwitchName
$fail = 0

Write-Step "Host-side isolation check: $name"

# 1) The switch exists and is Private
$sw = Get-VMSwitch -Name $name -ErrorAction SilentlyContinue
if (-not $sw) { Write-Fail "Switch '$name' does not exist."; return }
if ($sw.SwitchType -eq 'Private') { Write-Ok "Switch type = Private (VM-only; no path to the host or the internet)" }
else { Write-Fail "Switch type = $($sw.SwitchType); it should be Private!"; $fail++ }

# 2) The switch is not bound to any physical NIC (no external uplink)
if ([string]::IsNullOrEmpty($sw.NetAdapterInterfaceDescription)) {
    Write-Ok "Switch is not bound to a physical NIC (no external uplink -> no internet)"
} else {
    Write-Fail "Switch is bound to a physical NIC: $($sw.NetAdapterInterfaceDescription). There is a path to the internet!"; $fail++
}

# 3) The host has no vEthernet adapter for this switch
$hostNic = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceDescription -like "*$name*" -or $_.Name -like "*$name*" }
if ($hostNic) { Write-Fail "The host has an associated virtual adapter '$($hostNic.Name)'. The host may be able to reach the isolated network!"; $fail++ }
else { Write-Ok "The host has no vEthernet adapter for this switch (the host cannot ping VMs on the isolated network)" }

# 4) The host cannot reach the isolated subnet at layer 3 either: test with Find-NetRoute's longest-prefix match,
#    which catches summary/covering routes (such as 10.0.0.0/8, 10.10.0.0/16, /32) that exact string matching misses.
# NB: $cfg.VMs items are hashtables — member access ($_.IP) reads the key, but
# Select-Object -ExpandProperty IP throws ("property IP cannot be found") because a Hashtable's
# keys are not surfaced as properties. Project the value with ForEach-Object instead.
$probeIp = ($cfg.VMs | Where-Object { $_.IP } | ForEach-Object { $_.IP } | Select-Object -First 1)
if (-not $probeIp) { $probeIp = '10.10.10.10' }
$nr = Find-NetRoute -RemoteIPAddress $probeIp -ErrorAction SilentlyContinue
# Find-NetRoute returns both route objects and the source NetIPAddress object; the latter has no DestinationPrefix.
# DestinationPrefix must be required to be non-empty first (otherwise that object always passes the filter -> a permanent false FAIL),
# then every form of the default route (including the /1 split default routes) and loopback is excluded.
# The filter logic lives in LabLogic\Select-IsolationLeakRoute (a pure function; see tests\LabLogic.Tests.ps1).
$reach = Select-IsolationLeakRoute -Route $nr
if ($reach) { Write-Fail "The host has a specific route to $probeIp ($(($reach.DestinationPrefix) -join ', ')). The isolated network may be reachable at layer 3!"; $fail++ }
else { Write-Ok "The host has no specific route into the isolated subnet (cannot reach $probeIp at layer 3)" }

# 5) Every CSL VM's NIC is attached to the isolated switch (none "leaked" onto another network)
Write-Step "VM NIC connection check"
foreach ($vm in $cfg.VMs) {
    $g = Get-VM -Name $vm.Name -ErrorAction SilentlyContinue
    if (-not $g) { Write-Warn2 "$($vm.Name): not created yet; skipping"; continue }
    $adapters = Get-VMNetworkAdapter -VMName $vm.Name
    foreach ($a in $adapters) {
        if ($a.SwitchName -eq $name) { Write-Ok "$($vm.Name): NIC attached to '$name' [OK]" }
        elseif ([string]::IsNullOrEmpty($a.SwitchName)) { Write-Warn2 "$($vm.Name): has a disconnected NIC (acceptable)" }
        else { Write-Fail "$($vm.Name): NIC attached to '$($a.SwitchName)' instead of the isolated switch!"; $fail++ }
    }
}

Write-Step "Result"
if ($fail -eq 0) {
    Write-Ok "All host-side checks passed: the isolation precondition holds."
    Write-Host "Now run guest\Test-GuestIsolation.ps1 inside any Windows guest to complete the guest-side check." -ForegroundColor Gray
} else {
    Write-Fail "Found $fail problem(s). Do [not] do any research in the environment until they are fixed."
}
exit $fail
