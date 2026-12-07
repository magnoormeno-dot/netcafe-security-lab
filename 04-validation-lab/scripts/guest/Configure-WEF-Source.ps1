#requires -Version 5.1
<#
.SYNOPSIS
  [Run on each Windows client (10.10.10.31/32)] Configures this machine as a WEF event source
  that pushes key security events to the collector CSL-Server.
.DESCRIPTION
  Source-initiated subscription: the client contacts the collector periodically to pull the subscription and push events.
  Needs: WinRM enabled + SubscriptionManager pointing at the collector + log read access for the Network Service account.
  Defensive configuration only; changes no business behaviour.
  [Domain mode] This machine has joined cafesec.lab; WEF uses Kerberos (HTTP/5985), no certificates needed.
  This script is the [manual, per-machine] way; prefer ..\domain\New-WefGpo.ps1 on the DC to push it centrally through GPO.
  Key point: Kerberos must use the collector's [FQDN] (matching its SPN), not a bare IP.
.PARAMETER CollectorFqdn
  FQDN of the collector (= the DC), default CSL-Server.cafesec.lab. The client has joined the domain and its DNS points at the DC, so it resolves.
#>
[CmdletBinding()]
param(
    [string]$CollectorFqdn = 'CSL-Server.cafesec.lab'
)
$ErrorActionPreference = 'Stop'
function Test-Admin { (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
if (-not (Test-Admin)) { throw "Administrator rights are required." }

Write-Host "=== Configuring WEF event source -> collector $CollectorFqdn ===" -ForegroundColor Cyan

# 1) Enable WinRM (the source also needs the WinRM service running)
winrm quickconfig -quiet

# 2) Configure SubscriptionManager (source-initiated). 5985 = WinRM HTTP; Kerberos inside the domain.
#    Refresh=60 pulls the subscription config every 60 seconds. Use the FQDN (not an IP) to match the collector's Kerberos SPN.
$server = "Server=http://$CollectorFqdn`:5985/wsman/SubscriptionManager/WEC,Refresh=60"
$regPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager'
if (-not (Test-Path $regPath)) { New-Item -Path $regPath -Force | Out-Null }
Set-ItemProperty -Path $regPath -Name '1' -Value $server
Write-Host "[ OK ] SubscriptionManager = $server" -ForegroundColor Green

# 3) Let the NETWORK SERVICE account read the Security log (needed to forward security events)
#    by adding NETWORK SERVICE to the local 'Event Log Readers' group. ('已经是' below matches the Chinese-Windows "already a member" message.)
try {
    $grp = [ADSI]"WinNT://./Event Log Readers,group"
    $grp.Add("WinNT://NT AUTHORITY/NETWORK SERVICE")
    Write-Host "[ OK ] Added NETWORK SERVICE to 'Event Log Readers'." -ForegroundColor Green
} catch {
    if ($_.Exception.Message -match 'already a member|已经是') { Write-Host "[ OK ] NETWORK SERVICE is already in Event Log Readers." -ForegroundColor Green }
    else { Write-Host "[WARN] Adding to Event Log Readers failed: $($_.Exception.Message)" -ForegroundColor Yellow }
}

# 4) Restart WinRM so the configuration takes effect
Restart-Service WinRM

Write-Host "`nOn the collector, run 'wecutil gr CafeSec-Security' to see this source's status (this machine should be listed)." -ForegroundColor Gray
Write-Host "Troubleshooting: on the source, run eventvwr -> Applications and Services Logs\Microsoft\Windows\Eventlog-ForwardingPlugin\Operational" -ForegroundColor Gray
