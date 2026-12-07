#requires -Version 5.1
<#
  Common.ps1 - helper functions and config loading shared by every CafeSec script.
  Load it at the top of a script with:  . "$PSScriptRoot\lib\Common.ps1"   (or a relative path).
#>

# Pure, unit-testable decision logic lives in LabLogic.psm1; import it here so every
# script that dot-sources Common.ps1 gains it. $PSScriptRoot here = ...\scripts\lib.
Import-Module (Join-Path $PSScriptRoot 'LabLogic.psm1') -Force

function Get-LabConfig {
    [CmdletBinding()]
    param(
        # Note: when dot-sourced, $PSScriptRoot is bound to the directory of Common.ps1 itself (...\scripts\lib),
        # not the caller's directory. Project root = two levels up: <root>\scripts\lib -> <root>; config lives in <root>\config.
        [string]$ConfigPath = (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'config\lab.psd1')
    )
    if (-not (Test-Path $ConfigPath)) {
        throw "Config file lab.psd1 not found ($ConfigPath). Pass its absolute path with -ConfigPath."
    }
    $cfg = Import-PowerShellDataFile -Path $ConfigPath
    # Reproducibility/portability: honor env overrides (CAFESEC_VMROOT/CAFESEC_ISOROOT) and
    # auto-relocate the VM/ISO roots when the configured drive is absent (a host with no E:).
    # No-op on the author's host (E: present). Never fatal: on any failure we keep the psd1 values.
    try {
        $vols = Get-Volume -ErrorAction SilentlyContinue | Where-Object { $_.DriveLetter -and $_.DriveType -eq 'Fixed' }
        $cfg.Paths.VmRoot  = Resolve-LabPathRoot -ConfiguredPath $cfg.Paths.VmRoot  -OverridePath $env:CAFESEC_VMROOT  -Volume $vols -LeafName 'CafeSec-Lab\VMs'
        $cfg.Paths.IsoRoot = Resolve-LabPathRoot -ConfiguredPath $cfg.Paths.IsoRoot -OverridePath $env:CAFESEC_ISOROOT -Volume $vols -LeafName 'CafeSec-Lab\ISO'
    } catch {
        Write-Verbose "Lab path resolution skipped: $($_.Exception.Message)"
    }
    return $cfg
}

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-Admin {
    if (-not (Test-IsAdmin)) {
        throw "This script needs administrator rights. Right-click PowerShell -> 'Run as administrator' and try again."
    }
}

function Write-Step  { param([string]$m) Write-Host "`n=== $m ===" -ForegroundColor Cyan }
function Write-Ok    { param([string]$m) Write-Host "[ OK ]  $m" -ForegroundColor Green }
function Write-Warn2 { param([string]$m) Write-Host "[WARN]  $m" -ForegroundColor Yellow }
function Write-Fail  { param([string]$m) Write-Host "[FAIL]  $m" -ForegroundColor Red }
