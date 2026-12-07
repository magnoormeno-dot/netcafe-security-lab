#requires -Version 5.1
<#
.SYNOPSIS
  [Run on CSL-Server (10.10.10.20)] Configures this server as the Windows Event Collector (WEC).
.DESCRIPTION
  WEF = Windows Event Forwarding. Clients (WEF sources) push key security events
  to this collector for central storage. It is a purely defensive log aggregation mechanism that complements Wazuh:
  WEF uses native WinRM and needs no third-party agent.
  This script: enables WinRM, initializes the collector service, and imports the source-initiated subscription.
  [Domain mode] This machine is already the DC / a member of cafesec.lab; source-initiated WEF uses Kerberos (HTTP/5985),
  no certificates needed. The source side is configured by ..\domain\New-WefGpo.ps1 through GPO (or by running Configure-WEF-Source.ps1 on each machine).
.PARAMETER SubscriptionXml
  Path to the subscription definition XML; defaults to config\wef\cafesec-subscription.xml in the project.
#>
[CmdletBinding()]
param(
    [string]$SubscriptionXml = "$PSScriptRoot\..\..\config\wef\cafesec-subscription.xml"
)
$ErrorActionPreference = 'Stop'
function Test-Admin { (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
if (-not (Test-Admin)) { throw "Administrator rights are required." }

Write-Host "=== Configuring the Windows Event Collector (WEC) ===" -ForegroundColor Cyan

# 1) WinRM (the collector must listen to receive pushes)
Write-Host "Enabling WinRM..." -ForegroundColor Cyan
winrm quickconfig -quiet

# 2) Initialize the Windows Event Collector service (idempotent)
Write-Host "Initializing the wecutil collector service..." -ForegroundColor Cyan
wecutil qc /q

Set-Service -Name Wecsvc -StartupType Automatic
Start-Service -Name Wecsvc -ErrorAction SilentlyContinue

# 3) Import the subscription
if (Test-Path $SubscriptionXml) {
    $resolved = (Resolve-Path $SubscriptionXml).Path
    Write-Host "Importing subscription: $resolved" -ForegroundColor Cyan
    # If it already exists, delete it and recreate it, to stay idempotent.
    # Note: under PS 5.1, 2>$null on a native command wraps every stderr line in a NativeCommandError;
    # with $ErrorActionPreference='Stop' that is a [terminating] error. On the first run (no subscription yet)
    # wecutil gs writes "does not exist" to stderr, which throws and stops the script [before] the subscription is imported.
    # So use a local Continue scope + $LASTEXITCODE to decide whether it exists, and never let the redirect bubble up as an exception.
    $subName = ([xml](Get-Content $resolved)).Subscription.SubscriptionId
    $exists = $false
    if ($subName) {
        $prevEAP = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        & wecutil gs $subName 1>$null 2>$null
        $exists = ($LASTEXITCODE -eq 0)
        $ErrorActionPreference = $prevEAP
    }
    if ($exists) { wecutil ds $subName }
    wecutil cs $resolved
    Write-Host "[ OK ] Subscription imported." -ForegroundColor Green
    wecutil es
} else {
    Write-Host "[WARN] Subscription XML not found: $SubscriptionXml" -ForegroundColor Yellow
}

Write-Host "`nCollector ready. Forwarded events land in the log: 'Forwarded Events' (ForwardedEvents)." -ForegroundColor Gray
Write-Host "Source-side configuration (pick one):" -ForegroundColor Gray
Write-Host "  * Recommended: run ..\domain\New-WefGpo.ps1 on the DC to push SubscriptionManager to every client through GPO." -ForegroundColor Gray
Write-Host "  * Or: run Configure-WEF-Source.ps1 -CollectorFqdn CSL-Server.cafesec.lab by hand on each client" -ForegroundColor Gray
Write-Host "Use 'wecutil gr CafeSec-Security' to check that each source is Active." -ForegroundColor Gray
