#requires -Version 5.1
<#
.SYNOPSIS
  [Run on CSL-Server (10.10.10.20)] Promotes this machine to the first domain controller (DC) of the new forest cafesec.lab,
  and installs AD-integrated DNS. Reboots automatically when done.
.DESCRIPTION
  Why a domain: [source-initiated WEF over Kerberos does not work] between workgroup (non-domain) machines. With a domain:
    * WEF source -> collector uses Kerberos (HTTP/5985) natively, no certificates needed.
    * Sysmon / audit policy / WEF subscriptions can be pushed centrally by GPO (the GPO requirement in step five).

  Air gap kept: the DC runs AD-integrated DNS that resolves only the internal domain cafesec.lab.
  This script configures [no] DNS forwarders; after promotion and reboot, run Set-DcDnsAirgap.ps1
  to clear the root hints, so DNS never tries to recurse outward. The network layer has no exit anyway; this is defence in depth.

  Preconditions (meet these first):
    * This machine has the static IP 10.10.10.20/24 and no default gateway (guest\Set-StaticIP.ps1).
    * This machine's [host name] is already CSL-Server and it has rebooted once (settle the computer name before DC promotion).
    * This machine's preferred DNS points at itself (the script sets it to 127.0.0.1).
.PARAMETER DomainName
  FQDN of the new forest, default cafesec.lab (an internal-only domain that does not collide with any real domain).
.PARAMETER NetbiosName
  NetBIOS domain name, default CAFESEC.
.PARAMETER SafeModePassword
  DSRM (Directory Services Restore Mode) administrator password. Required, SecureString. Keep it safe.
.EXAMPLE
  $dsrm = Read-Host -AsSecureString "Set the DSRM password"
  .\Install-DomainController.ps1 -SafeModePassword $dsrm
.NOTES
  Needs administrator. Promotion [reboots automatically]. After the reboot:
    1) Run Set-DcDnsAirgap.ps1 (clears root hints / confirms no forwarders).
    2) Run ..\guest\Configure-WEC-Collector.ps1 (configures the WEF collector).
    3) Run New-WefGpo.ps1 (pushes the WEF / audit policy GPO).
  A Windows Server evaluation edition works fine as a DC.
#>
[CmdletBinding()]
param(
    [string]$DomainName  = 'cafesec.lab',
    [string]$NetbiosName = 'CAFESEC',
    [Parameter(Mandatory)][System.Security.SecureString]$SafeModePassword,
    [string]$InterfaceAlias    # Name the isolated NIC explicitly when there are several NICs
)
. "$PSScriptRoot\..\lib\Common.ps1"
Assert-Admin

Write-Step "Promoting to domain controller: new forest $DomainName ($NetbiosName)"

# 0) Check the static IP (the DC must be 10.10.10.20; other scripts hard-code that address). Abort if not, to avoid installing on the wrong address.
$ipOk = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object IPAddress -eq '10.10.10.20'
if (-not $ipOk) { Write-Fail "This machine's IPv4 is not 10.10.10.20. Run guest\Set-StaticIP.ps1 -IPAddress 10.10.10.20 -DnsServer 127.0.0.1 first, then retry."; return }

# 1) Point the preferred DNS at itself. Several Up NICs may mean an outbound NIC is still attached (an air-gap risk):
#    either name the isolated NIC with -InterfaceAlias or abort; never promote a DC (irreversible) with an uncertain NIC layout.
if ($InterfaceAlias) {
    $nic = Get-NetAdapter -Name $InterfaceAlias -ErrorAction Stop
} else {
    $cands = @(Get-NetAdapter -Physical | Where-Object Status -eq 'Up')
    if ($cands.Count -eq 0) { Write-Fail "No physical NIC in the Up state was found."; return }
    if ($cands.Count -gt 1) { Write-Fail "Found $($cands.Count) Up NICs: $($cands.Name -join ', '). Remove the extra NICs first, or name the isolated NIC with -InterfaceAlias."; return }
    $nic = $cands[0]
}
Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses '127.0.0.1'
Write-Ok "Set this machine's preferred DNS to 127.0.0.1 (the DC itself)."

# 2) Install the AD DS + DNS roles
Write-Step "Installing the AD DS / DNS roles"
$feat = Install-WindowsFeature -Name AD-Domain-Services, DNS -IncludeManagementTools
if (-not $feat.Success) { Write-Fail "Role installation failed; stopping."; return }
Write-Ok "AD-Domain-Services + DNS roles installed."

# 3) Promote to the first DC of the new forest (with AD-integrated DNS). Reboots automatically when done.
Write-Step "Install-ADDSForest (will reboot automatically)"
Import-Module ADDSDeployment
Install-ADDSForest `
    -DomainName $DomainName `
    -DomainNetbiosName $NetbiosName `
    -SafeModeAdministratorPassword $SafeModePassword `
    -InstallDns:$true `
    -DatabasePath 'C:\Windows\NTDS' `
    -SysvolPath  'C:\Windows\SYSVOL' `
    -LogPath     'C:\Windows\NTDS' `
    -Force `
    -NoRebootOnCompletion:$false

# Note: Install-ADDSForest reboots by itself on success, so the hint below is usually never shown.
Write-Host "If it did not reboot automatically, reboot by hand. After the reboot run, in order: Set-DcDnsAirgap.ps1 -> ..\guest\Configure-WEC-Collector.ps1 -> New-WefGpo.ps1" -ForegroundColor Gray
