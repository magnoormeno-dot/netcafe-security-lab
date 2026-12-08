#requires -Version 5.1
<#
.SYNOPSIS
  [Run on each Windows client (CSL-Client01/02)] Joins this machine to the cafesec.lab domain.
  First points DNS at the DC, then joins the domain and reboots.
.DESCRIPTION
  Domain-join precondition: the client's DNS must resolve the DC (or the domain cannot be located). The isolated network has no separate DNS,
  so this script points the isolated NIC's DNS at the DC CSL-Server (10.10.10.20, which runs AD-integrated DNS).
  This [does not break the air gap]: that DNS has no forwarders and no root hints (see Set-DcDnsAirgap.ps1) and resolves only the internal domain;
  Test-GuestIsolation.ps1 still probes 1.1.1.1 directly and checks that egress is blocked.
  After joining, WEF/Sysmon/audit policy can be pushed centrally by the domain GPO (New-WefGpo.ps1).
.PARAMETER DomainName
  Target domain FQDN, default cafesec.lab.
.PARAMETER DcIp
  DC IP (also the DNS server), default 10.10.10.20.
.PARAMETER DomainCredential
  A domain account allowed to join computers (such as CAFESEC\Administrator). Required, PSCredential.
.PARAMETER InterfaceAlias
  Name the isolated NIC explicitly when there are several NICs.
.EXAMPLE
  $cred = Get-Credential CAFESEC\Administrator
  .\Join-LabDomain.ps1 -DomainCredential $cred
.NOTES
  Needs administrator. A successful join [reboots automatically]. After the reboot, sign in with a domain account.
#>
[CmdletBinding()]
param(
    [string]$DomainName = 'cafesec.lab',
    [string]$DcIp       = '10.10.10.20',
    [Parameter(Mandatory)][System.Management.Automation.PSCredential]$DomainCredential,
    [string]$InterfaceAlias
)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\..\lib\Common.ps1"
Assert-Admin

Write-Step "Joining domain: $DomainName (DC/DNS = $DcIp)"

# Pick the isolated NIC (explicit first; otherwise require exactly one Up NIC)
if ($InterfaceAlias) {
    $nic = Get-NetAdapter -Name $InterfaceAlias -ErrorAction Stop
} else {
    $candidates = @(Get-NetAdapter -Physical | Where-Object Status -eq 'Up')
    if ($candidates.Count -eq 0) { throw 'No physical NIC in the Up state was found.' }
    if ($candidates.Count -gt 1) { throw "Found $($candidates.Count) Up NICs: $($candidates.Name -join ', '). Name the isolated NIC with -InterfaceAlias." }
    $nic = $candidates[0]
}

# 1) Point DNS at the DC (or the domain cannot be located)
Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses $DcIp
Write-Ok "Set the DNS of $($nic.Name) to $DcIp."

# 2) Precheck: can the domain be resolved
try {
    Resolve-DnsName -Name $DomainName -Server $DcIp -ErrorAction Stop | Out-Null
    Write-Ok "Domain $DomainName resolves."
} catch {
    Write-Fail "Cannot resolve domain $DomainName through $DcIp. Make sure the DC is ready (Install-DomainController.ps1 + Set-DcDnsAirgap.ps1) and the network is connected."
    return
}

# 3) Join the domain and reboot
Write-Step "Add-Computer (will reboot automatically)"
Add-Computer -DomainName $DomainName -Credential $DomainCredential -Restart -Force
