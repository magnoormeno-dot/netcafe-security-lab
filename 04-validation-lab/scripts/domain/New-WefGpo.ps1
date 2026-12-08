#requires -Version 5.1
<#
.SYNOPSIS
  [Run on the DC CSL-Server] Creates and pushes a GPO that configures clients as WEF event sources:
  sets SubscriptionManager (pointing at the collector) + enables the WinRM remote management policy, and links it to the domain.
.DESCRIPTION
  Covers the "GPO configuration points" required in step five. This script uses the GroupPolicy module for the high-confidence, [scriptable] parts:
    1) Registry policy: Configure target Subscription Manager
       HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager
       value "1" = Server=http://<collector FQDN>:5985/wsman/SubscriptionManager/WEC,Refresh=<seconds>
       -- inside a domain this uses Kerberos, no certificates/IssuerCA needed (which is the point of building a domain).
    2) Registry policy: Allow remote server management through WinRM
       HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service  AllowAutoConfig=1 / IPv4Filter=* / IPv6Filter=*
       -- configures WinRM listener auto-configuration (AllowAutoConfig) + sets the service start type to automatic (takes effect from the next reboot);
          note: this does not start the WinRM service in the current session right away; that has to be ensured separately (see "to add by hand" below).
    3) Links the GPO to the domain root (change it to link to an OU to narrow the scope if needed).

  [Three items to add by hand or with GPP] (not fully expressible with Set-GPRegistryValue alone; see docs\03-domain-and-wef.md):
    * Make sure the WinRM service on the sources [is running]: this script sets the start type policy to automatic (effective after the next reboot),
      but does not start the service in the current session. For an immediate effect, run ..\guest\Configure-WEF-Source.ps1 on each source
      (includes winrm quickconfig + restarting the service), or use the GPP "Services" item set to Automatic + Start.
    * Add NT AUTHORITY\NETWORK SERVICE to the local "Event Log Readers" group on each source
      (needed to forward the Security log): use GPP "Local Users and Groups", or run ..\guest\Configure-WEF-Source.ps1 on each machine.
    * Advanced audit policy (4688 process creation with command line, logon events, etc.): see the GUI paths given in the docs.
.PARAMETER CollectorFqdn
  FQDN of the WEF collector (= the DC); must match its Kerberos name. Default CSL-Server.cafesec.lab.
.PARAMETER RefreshSeconds
  How often, in seconds, sources pull the subscription config. Default 60.
.PARAMETER GpoName
  GPO name, default 'CafeSec-WEF-Source'.
.PARAMETER TargetOU
  Distinguished name (DN) of the GPO link target. Defaults to the domain root (derived from the domain FQDN).
.EXAMPLE
  .\New-WefGpo.ps1
.EXAMPLE
  .\New-WefGpo.ps1 -CollectorFqdn CSL-Server.cafesec.lab -RefreshSeconds 60
.NOTES
  Needs administrator and must run on the DC (needs the GroupPolicy module, installed with RSAT/AD DS). Idempotent: an existing GPO gets its values updated.
#>
[CmdletBinding()]
param(
    [string]$CollectorFqdn  = 'CSL-Server.cafesec.lab',
    [int]   $RefreshSeconds = 60,
    [string]$GpoName        = 'CafeSec-WEF-Source',
    [string]$TargetOU
)
. "$PSScriptRoot\..\lib\Common.ps1"
Assert-Admin

if (-not (Get-Module -ListAvailable -Name GroupPolicy)) {
    Write-Fail "GroupPolicy module not found. Run this on the DC (AD DS/RSAT include the module)."; return
}
Import-Module GroupPolicy -ErrorAction Stop

# Derive the domain root DN (unless -TargetOU was given)
if (-not $TargetOU) {
    try { $TargetOU = (Get-ADDomain -ErrorAction Stop).DistinguishedName }
    catch {
        # Fallback: build the DN from the computer's DNS domain name
        $dns = (Get-CimInstance Win32_ComputerSystem).Domain
        if (-not $dns) { Write-Fail "Could not determine the domain DN; pass it with -TargetOU."; return }
        $TargetOU = ($dns.Split('.') | ForEach-Object { "DC=$_" }) -join ','
    }
}

Write-Step "Creating/updating GPO: $GpoName"
$gpo = Get-GPO -Name $GpoName -ErrorAction SilentlyContinue
if (-not $gpo) { $gpo = New-GPO -Name $GpoName -Comment 'CafeSec Lab: configures WEF event sources (SubscriptionManager + WinRM)'; Write-Ok "Created GPO '$GpoName'." }
else { Write-Ok "GPO '$GpoName' already exists; updating its settings." }

# 1) SubscriptionManager (source-initiated, Kerberos/HTTP/5985)
$subValue = "Server=http://$CollectorFqdn`:5985/wsman/SubscriptionManager/WEC,Refresh=$RefreshSeconds"
$subKey   = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager'
Set-GPRegistryValue -Name $GpoName -Key $subKey -ValueName '1' -Type String -Value $subValue | Out-Null
Write-Ok "SubscriptionManager = $subValue"

# 2) Allow remote server management through WinRM (lets WinRM auto-configure listeners at run time)
#    Note: this is only the "allow listener auto-configuration" policy; by itself it [does not start] the WinRM service.
$winrmKey = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service'
Set-GPRegistryValue -Name $GpoName -Key $winrmKey -ValueName 'AllowAutoConfig' -Type DWord  -Value 1   | Out-Null
Set-GPRegistryValue -Name $GpoName -Key $winrmKey -ValueName 'IPv4Filter'      -Type String -Value '*' | Out-Null
Set-GPRegistryValue -Name $GpoName -Key $winrmKey -ValueName 'IPv6Filter'      -Type String -Value '*' | Out-Null
Write-Ok "Configured the WinRM listener auto-configuration policy (AllowAutoConfig=1)."

# 2b) Set the WinRM service start type to [automatic]. On Win11 desktop editions WinRM defaults to manual (trigger start),
#     and AllowAutoConfig alone does not make the service run; source-initiated WEF needs the WinRM service actually running.
#     A registry policy sets the service Start to 2 (automatic); it takes effect on the client [after the next reboot]
#     (joining the domain reboots once anyway). Note: this [does not start] the service in the current session right away; see "still to add" at the end.
$winrmSvcKey = 'HKLM\SYSTEM\CurrentControlSet\Services\WinRM'
Set-GPRegistryValue -Name $GpoName -Key $winrmSvcKey -ValueName 'Start' -Type DWord -Value 2 | Out-Null
Write-Ok "Set the WinRM service start type policy to automatic (effective from the next reboot)."

# 3) Link to the target (domain root or the given OU)
$linked = (Get-GPInheritance -Target $TargetOU -ErrorAction SilentlyContinue).GpoLinks | Where-Object DisplayName -eq $GpoName
if (-not $linked) {
    New-GPLink -Name $GpoName -Target $TargetOU -LinkEnabled Yes | Out-Null
    Write-Ok "Linked the GPO to $TargetOU"
} else { Write-Ok "GPO is already linked to $TargetOU (skipped)." }

Write-Step "GPO deployed"
Write-Host "After 'gpupdate /force' on the clients, [and with the WinRM service running], the sources push events to $CollectorFqdn." -ForegroundColor Gray
Write-Host "Still to add (see docs\03-domain-and-wef.md):" -ForegroundColor Yellow
Write-Host "  * The WinRM service must be running: this GPO sets it to automatic (effective from the next reboot); for an immediate effect run ..\guest\Configure-WEF-Source.ps1 on each source." -ForegroundColor Yellow
Write-Host "  * Add NETWORK SERVICE to 'Event Log Readers' on each source (needed to forward the Security log)." -ForegroundColor Yellow
Write-Host "  * Advanced audit policy (4688 with command line / logon events, etc.)." -ForegroundColor Yellow
Write-Host "On the collector side, make sure ..\guest\Configure-WEC-Collector.ps1 has run and the subscription is imported." -ForegroundColor Gray
