#requires -Version 5.1
<#
.SYNOPSIS
  [Run inside a Windows client/server] Installs the Wazuh agent and connects it to the Wazuh manager on the isolated network.
.DESCRIPTION
  Defensive only: the Wazuh agent reports the endpoint's security events (including Sysmon and the Windows Security log) to
  the Wazuh manager (10.10.10.10) for central detection and alerting (an open-source SIEM/XDR).
  The isolated network has no internet, so inject the wazuh-agent MSI with Copy-VMFile or put it on an ISO first.
  Download links are in docs\downloads.md (download during the [temporarily online phase], then deploy offline).
.PARAMETER MsiPath
  Full local path to wazuh-agent-<ver>.msi.
.PARAMETER ManagerIP
  IP of the Wazuh manager, default 10.10.10.10.
.PARAMETER AgentName
  Registration name of this agent, defaults to the computer name.
.EXAMPLE
  .\Install-WazuhAgent.ps1 -MsiPath C:\CafeSec\wazuh-agent-4.9.2-1.msi
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$MsiPath,
    [string]$ManagerIP = '10.10.10.10',
    [string]$AgentName = $env:COMPUTERNAME,
    [System.Security.SecureString]$RegistrationPassword   # Needed only if authd on the manager has a registration password (SecureString)
)
$ErrorActionPreference = 'Stop'
if (-not (Test-Path $MsiPath)) { throw "MSI not found: $MsiPath" }

# Turn the SecureString into plain text (kept only in memory and discarded after use): the MSI property and agent-auth -P accept only plain text.
$regPwPlain = $null
if ($RegistrationPassword) {
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($RegistrationPassword)
    try   { $regPwPlain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}

Write-Host "Installing Wazuh agent -> manager $ManagerIP, name $AgentName ..." -ForegroundColor Cyan
# MSI parameters: write the manager and registration server addresses and the agent name; Wazuh 4.x registers automatically from these on the service's first start.
# Note: do [not] name the variable $args; it is a PowerShell automatic variable and reusing it causes trouble.
$msiArgs = "/i `"$MsiPath`" /q WAZUH_MANAGER=`"$ManagerIP`" WAZUH_REGISTRATION_SERVER=`"$ManagerIP`" WAZUH_AGENT_NAME=`"$AgentName`""
if ($regPwPlain) { $msiArgs += " WAZUH_REGISTRATION_PASSWORD=`"$regPwPlain`"" }
$p = Start-Process msiexec.exe -ArgumentList $msiArgs -Wait -PassThru
# 0=success; 3010/1641=success but a reboot is needed / was started. Both count as success and must not be treated as failure.
if (@(0,3010,1641) -notcontains $p.ExitCode) { throw "msiexec exit code $($p.ExitCode)" }
if (@(3010,1641) -contains $p.ExitCode) { Write-Host "[WARN] The MSI installed, but a reboot is needed (exit code $($p.ExitCode)) to finish." -ForegroundColor Yellow }
Write-Host "[ OK ] MSI installation complete." -ForegroundColor Green

# Registration: preferably automatic on the service's first start, via the MSI's WAZUH_MANAGER/WAZUH_REGISTRATION_SERVER above.
# Only if no client.keys was generated do we fall back to the legacy agent-auth.
# Key point: the Wazuh agent is 32-bit and installs under "Program Files (x86)"; using $env:ProgramFiles would miss it and silently skip registration.
$pf86      = ${env:ProgramFiles(x86)}
$ossecBase = if ($pf86 -and (Test-Path (Join-Path $pf86 'ossec-agent\agent-auth.exe'))) { Join-Path $pf86 'ossec-agent' } else { Join-Path $env:ProgramFiles 'ossec-agent' }
$authd     = Join-Path $ossecBase 'agent-auth.exe'
$keyFile   = Join-Path $ossecBase 'client.keys'
$hasKey    = (Test-Path $keyFile) -and ((Get-Item $keyFile -ErrorAction SilentlyContinue).Length -gt 0)
if (-not $hasKey -and (Test-Path $authd)) {
    Write-Host "Fallback: no client.keys found; registering with the manager through agent-auth (needs authd enabled on the manager)..." -ForegroundColor Cyan
    $authArgs = @('-m', $ManagerIP, '-A', $AgentName)
    if ($regPwPlain) { $authArgs += @('-P', $regPwPlain) }
    & $authd @authArgs
} elseif (-not (Test-Path $authd)) {
    Write-Host "[WARN] agent-auth.exe not found ($authd). Relying on the MSI's automatic registration; if authd is not enabled on the manager, pre-generate a key with manage_agents and register by hand." -ForegroundColor Yellow
}

# Start the service
Start-Service -Name WazuhSvc -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2
$svc = Get-Service -Name WazuhSvc -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -eq 'Running') { Write-Host "[ OK ] WazuhSvc is running and reporting to $ManagerIP." -ForegroundColor Green }
else { Write-Host "[WARN] WazuhSvc is not running. Check that <server><address> in ossec.conf is $ManagerIP, and that the agent is registered." -ForegroundColor Yellow }

Write-Host "`nOn the manager, run  /var/ossec/bin/agent_control -l  to confirm this agent is connected (Active)." -ForegroundColor Gray
