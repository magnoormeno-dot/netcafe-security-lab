#requires -Version 5.1
<#
.SYNOPSIS
  [Run inside a Windows client/server] Installs Sysmon and applies the SwiftOnSecurity baseline config.
.DESCRIPTION
  Defensive only: Sysmon is Microsoft Sysinternals' endpoint logger; it writes rich process/network/file
  /registry events to the event log for Sigma rules and Wazuh detection.
  The isolated network cannot download anything, so this script takes Sysmon and the config from [local paths].
  Inject these files into the VM first with Copy-VMFile (see the docs), or put them on a mounted ISO:
    - Sysmon64.exe extracted from Sysmon.zip
    - sysmonconfig-export.xml (the SwiftOnSecurity config)
.PARAMETER SysmonExe
  Full local path to Sysmon64.exe.
.PARAMETER ConfigXml
  Full local path to the Sysmon config XML.
.EXAMPLE
  .\Deploy-Sysmon.ps1 -SysmonExe C:\CafeSec\Sysmon64.exe -ConfigXml C:\CafeSec\sysmonconfig-export.xml
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$SysmonExe,
    [Parameter(Mandatory)][string]$ConfigXml
)
$ErrorActionPreference = 'Stop'
function Test-Admin { (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
if (-not (Test-Admin)) { throw "Administrator rights are required." }

foreach ($f in @($SysmonExe,$ConfigXml)) { if (-not (Test-Path $f)) { throw "File not found: $f" } }

$svc = Get-Service -Name Sysmon64 -ErrorAction SilentlyContinue
if ($svc) {
    Write-Host "Sysmon is already installed; updating the config..." -ForegroundColor Yellow
    & $SysmonExe -c $ConfigXml
} else {
    Write-Host "Installing Sysmon and applying the config..." -ForegroundColor Cyan
    & $SysmonExe -accepteula -i $ConfigXml
}

Start-Sleep -Seconds 2
$svc = Get-Service -Name Sysmon64 -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -eq 'Running') {
    Write-Host "[ OK ] Sysmon64 service is running." -ForegroundColor Green
} else {
    throw "Sysmon is not running after installation; check it."
}

# Check that events are being written
$log = 'Microsoft-Windows-Sysmon/Operational'
$cnt = (Get-WinEvent -LogName $log -MaxEvents 5 -ErrorAction SilentlyContinue | Measure-Object).Count
Write-Host "[ OK ] Recent events in log '$log' (sample): $cnt" -ForegroundColor Green
Write-Host "Active config version:" -ForegroundColor Gray
& $SysmonExe -c
