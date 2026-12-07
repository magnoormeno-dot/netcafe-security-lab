#requires -Version 5.1
<#
.SYNOPSIS
  [Run on the DC CSL-Server, after promotion and reboot] Locks AD DNS down to "resolve the internal domain only, never recurse outward",
  keeping the domain environment fully air-gapped (defence in depth).
.DESCRIPTION
  A DC's DNS ships with root hints by default and could in theory try to recurse to the public root servers. This lab's network layer
  has no exit anyway (private switch + no gateway), so those queries would just fail; but to keep things clean and avoid any outbound attempt, this script:
    * Deletes all DNS forwarders (so no query is ever forwarded upstream).
    * Clears the root hints (so DNS stops trying external recursion).
    * Turns off recursion (optional; the isolated network only needs this domain's records).
    * Checks: resolving a public domain name should fail, and resolving this domain's FQDN should succeed.
  Defensive only; it does not change the isolation topology, it only tightens DNS behaviour.
.NOTES
  Needs administrator, and this machine must already be a DC (DNS role ready). Idempotent; safe to rerun.
#>
[CmdletBinding()]
param([string]$DomainName = 'cafesec.lab')
. "$PSScriptRoot\..\lib\Common.ps1"
Assert-Admin

Write-Step "Locking AD DNS into air-gap mode (no forwarders, no root hints)"

if (-not (Get-Command Get-DnsServerForwarder -ErrorAction SilentlyContinue)) {
    Write-Fail "DNS Server module not found. Make sure this machine is a DC with the DNS role installed."; return
}

# 1) Delete all forwarders
$fwd = (Get-DnsServerForwarder -ErrorAction SilentlyContinue).IPAddress
if ($fwd) {
    foreach ($ip in $fwd) { Remove-DnsServerForwarder -IPAddress $ip -Force -ErrorAction SilentlyContinue }
    Write-Ok "Deleted DNS forwarders: $($fwd -join ', ')"
} else { Write-Ok "No DNS forwarders (as expected)." }

# 2) Clear the root hints so DNS never recurses to the public root servers.
#    Note: Remove-DnsServerRootHint's two parameter sets require -InputObject (pipeline) or -NameServer;
#    a bare `-Force` call binds no parameter set -> fails silently / does nothing (and SilentlyContinue swallows it).
#    The objects from Get must be [piped] in (the documented "delete all" form), and the result checked again so success is never falsely reported.
$hints = Get-DnsServerRootHint -ErrorAction SilentlyContinue
if ($hints) {
    try { $hints | Remove-DnsServerRootHint -Force -ErrorAction Stop }
    catch { Write-Warn2 "Clearing the root hints failed (non-fatal): $($_.Exception.Message)" }
    $remaining = Get-DnsServerRootHint -ErrorAction SilentlyContinue
    if (-not $remaining) { Write-Ok "Cleared the DNS root hints." }
    else { Write-Fail "Root hints still present ($(@($remaining).Count)); clearing did not take effect." }
} else { Write-Ok "No root hints (already cleared)." }

# 3) Turn off recursion (the isolated network resolves only this domain; turning it off further reduces outbound attempts)
try {
    Set-DnsServerRecursion -Enable $false -ErrorAction Stop
    Write-Ok "DNS recursion turned off."
} catch { Write-Warn2 "Turning off recursion failed (non-fatal): $($_.Exception.Message)" }

# 4) Check
Write-Step "Checking"
# 4a This domain should resolve
try {
    Resolve-DnsName -Name $DomainName -Server 127.0.0.1 -ErrorAction Stop | Out-Null
    Write-Ok "Domain $DomainName resolves (internal DNS is working)."
} catch { Write-Warn2 "Domain $DomainName failed to resolve; check the AD DNS zone." }

# 4b A public domain name should fail to resolve (air gap)
$ext = $false
try { Resolve-DnsName -Name 'www.microsoft.com' -Server 127.0.0.1 -DnsOnly -QuickTimeout -ErrorAction Stop | Out-Null; $ext = $true } catch { $ext = $false }
if ($ext) { Write-Fail "A public domain name resolved! Check for remaining forwarders/root hints." }
else { Write-Ok "Public domain name failed to resolve (air gap intact)." }

Write-Step "Done. Next: ..\guest\Configure-WEC-Collector.ps1 (configure the WEF collector)"
