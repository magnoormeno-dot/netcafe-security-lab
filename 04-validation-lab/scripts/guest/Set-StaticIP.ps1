#requires -Version 5.1
<#
.SYNOPSIS
  [Run inside each Windows client/server] Sets the static IP on the isolated subnet, deliberately with no gateway or DNS.
.DESCRIPTION
  The isolated network has no DHCP, no gateway, and no DNS (by design). Having no default gateway is itself an isolation safeguard.
  Ubuntu (Wazuh) is configured with netplan; see the header comment of scripts\wazuh\install-wazuh-manager.sh.
.PARAMETER IPAddress
  This machine's address within 10.10.10.0/24, for example 10.10.10.31
.EXAMPLE
  .\Set-StaticIP.ps1 -IPAddress 10.10.10.31
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$IPAddress,
    [int]$Prefix = 24,
    [string]$InterfaceAlias,   # Name the isolated NIC explicitly when there are several, so the wrong one is not picked and a second, outbound NIC is not missed
    [string]$DnsServer         # Domain mode: domain members and the DC should point DNS at the DC (such as 10.10.10.20); empty = no DNS (the isolated default)
)
$ErrorActionPreference = 'Stop'

# Pick the target NIC: an explicit one first; otherwise require exactly one Up physical NIC.
# Ambiguity is an error (not a blind -First 1); otherwise the isolated NIC could be configured while a second, still-outbound NIC is missed,
# keeping a default gateway and internet access on that NIC while Set-StaticIP reports "no gateway", which would hide the leak.
if ($InterfaceAlias) {
    $nic = Get-NetAdapter -Name $InterfaceAlias -ErrorAction Stop
} else {
    $candidates = @(Get-NetAdapter -Physical | Where-Object Status -eq 'Up')
    if ($candidates.Count -eq 0) { throw 'No physical NIC in the Up state was found.' }
    if ($candidates.Count -gt 1) {
        throw "Found $($candidates.Count) Up NICs: $($candidates.Name -join ', '). Remove the extra NICs first (Remove-VMNetworkAdapter), or name the isolated NIC with -InterfaceAlias."
    }
    $nic = $candidates[0]
}
Write-Host "Target NIC: $($nic.Name) ($($nic.InterfaceDescription))"

# Clear the old IP/gateway/DNS so the setup is clean
Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
Get-NetRoute -InterfaceIndex $nic.ifIndex -ErrorAction SilentlyContinue |
    Where-Object DestinationPrefix -eq '0.0.0.0/0' |
    Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue

# Set the static IP. Note: [no -DefaultGateway]; that is part of the isolation
New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $IPAddress -PrefixLength $Prefix | Out-Null

# DNS: not set by default (the isolated network has no DNS; to use host names between VMs, edit the hosts file).
# In domain mode pass -DnsServer <DC IP> to point this machine at the internal AD DNS (which has no forwarders/root hints; still air-gapped).
if ($DnsServer) {
    Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses $DnsServer
} else {
    Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ResetServerAddresses
}

# IPv6 hardening: turn off router discovery / stateless autoconfiguration, so no IPv6 default route is picked up by accident
# (isolation should not rely on "there just happens to be no IPv6 router").
Set-NetIPInterface -InterfaceIndex $nic.ifIndex -AddressFamily IPv6 -RouterDiscovery Disabled -ErrorAction SilentlyContinue
Set-NetIPInterface -InterfaceIndex $nic.ifIndex -AddressFamily IPv6 -ManagedAddressConfiguration Disabled -OtherStatefulConfiguration Disabled -ErrorAction SilentlyContinue
Get-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix '::/0' -ErrorAction SilentlyContinue |
    Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue

# Turn "no default gateway" from a claim into a system-level check: if any interface still has a default route (IPv4/IPv6),
# a second NIC has most likely not been switched or removed. Fail right away so the operator investigates first.
$stale = Get-NetRoute -DestinationPrefix '0.0.0.0/0','::/0' -ErrorAction SilentlyContinue
if ($stale) {
    throw "This machine still has a default gateway (a second NIC may not have been switched or removed): $(($stale | ForEach-Object { '{0} via {1}' -f $_.DestinationPrefix, $_.NextHop }) -join '; '). Investigate and retry."
}

$dnsMsg = if ($DnsServer) { "DNS=$DnsServer" } else { "no DNS" }
Write-Host "[ OK ] Set $IPAddress/$Prefix, no default gateway, $dnsMsg, IPv6 autoconfiguration off." -ForegroundColor Green
Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 | Format-Table IPAddress, PrefixLength

Write-Host "Next, run Test-GuestIsolation.ps1 to verify this machine really cannot reach the network." -ForegroundColor Gray
