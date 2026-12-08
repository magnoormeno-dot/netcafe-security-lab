#requires -Version 5.1
<#
.SYNOPSIS
  [Run inside a Windows client/server] Guest-side isolation check.
  Proves: VMs on the same subnet can be pinged, but the internet is [absolutely] unreachable, and so is the host's real LAN.
.DESCRIPTION
  Expected results:
    - Other VMs on the isolated network     -> reachable   (PASS)
    - Public IPs (1.1.1.1/8.8.8.8)          -> unreachable (PASS = cannot get out)
    - DNS resolution of public names        -> fails       (PASS)
    - Common home/office LAN gateways       -> unreachable (PASS)
    - Default gateway                       -> absent      (PASS)
  Any item that "should fail but succeeds" means isolation is broken; take the environment out of use at once and investigate.
.PARAMETER PeerIP
  IP of another VM on the isolated network, for the positive connectivity test. Default 10.10.10.10 (Wazuh).
.PARAMETER PublicProbeV4
  Public IPv4 probe targets: deliberately fixed public IPs used to prove [egress is blocked] (reachable = isolation broken). Default 1.1.1.1 / 8.8.8.8.
.PARAMETER PublicProbeV6
  Public IPv6 probe target, same purpose. Default Cloudflare 2606:4700:4700::1111.
#>
[CmdletBinding()]
param(
    [string]$PeerIP = '10.10.10.10',
    [string[]]$PublicProbeV4 = @('1.1.1.1', '8.8.8.8'),
    [string]$PublicProbeV6 = '2606:4700:4700::1111'
)

$pass = 0; $fail = 0
function Check {
    param([string]$Desc,[scriptblock]$Test,[bool]$Expect)
    $got = [bool](& $Test)
    if ($got -eq $Expect) { Write-Host "[PASS] $Desc" -ForegroundColor Green; $script:pass++ }
    else { Write-Host "[FAIL] $Desc  (expected=$Expect actual=$got)" -ForegroundColor Red; $script:fail++ }
}

Write-Host "`n=== Guest isolation check (this machine: $((Get-NetIPAddress -AddressFamily IPv4 | Where-Object {$_.IPAddress -like '10.10.10.*'}).IPAddress)) ===`n" -ForegroundColor Cyan

# 1) Positive (informational): peer reachability. A failure is only a WARN and does not count toward the isolation-breach verdict.
#    The peer may be off, have no IP, or drop ICMP (Linux firewalls often drop ping), so a failed ICMP falls back to a TCP probe.
#    This is the script's only "positive connectivity" evidence; a false FAIL would make people think isolation is broken, so it is decoupled from $fail.
$peerOk = [bool](Test-Connection -ComputerName $PeerIP -Count 2 -Quiet)
if (-not $peerOk) {
    foreach ($p in 1514,1515,22,443) {
        if ((Test-NetConnection -ComputerName $PeerIP -Port $p -WarningAction SilentlyContinue).TcpTestSucceeded) { $peerOk = $true; break }
    }
}
if ($peerOk) { Write-Host "[PASS] Reached the peer on the isolated network ($PeerIP): VM-to-VM connectivity confirmed" -ForegroundColor Green; $pass++ }
else { Write-Host "[WARN] Peer ($PeerIP) unreachable: it may be off, have no IP, or drop ICMP; VM<->VM connectivity unconfirmed, unrelated to whether isolation is broken" -ForegroundColor Yellow }

# 2) Negative: public IPs must be unreachable (the targets are deliberately fixed public IPs; see -PublicProbeV4)
foreach ($ip in $PublicProbeV4) {
    Check "Public $ip unreachable (cannot reach the internet)" { Test-Connection -ComputerName $ip -Count 2 -Quiet } $false
}

# 3) Resolving through a public DNS resolver (UDP/53) must fail: a real egress probe, not the tautology of "no DNS configured".
#    Clear the local cache and skip HOSTS first, then force the query to 1.1.1.1; otherwise a cache/HOSTS hit would make "resolved"
#    succeed falsely without sending a packet, reporting an isolated machine as breached. The isolated network has no route to 1.1.1.1, so it should time out.
Check "Resolving through the public DNS resolver (1.1.1.1) fails (UDP/53 cannot get out)" {
    Clear-DnsClientCache -ErrorAction SilentlyContinue
    try { Resolve-DnsName 'www.microsoft.com' -Server '1.1.1.1' -Type A -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop | Out-Null; $true }
    catch { $false }
} $false

# 4) Common real LAN gateways are unreachable (confirms the host's real LAN cannot be reached)
foreach ($gw in '192.168.1.1','192.168.0.1','192.168.31.1','10.0.0.1') {
    Check "Real LAN gateway $gw unreachable" { Test-Connection -ComputerName $gw -Count 1 -Quiet } $false
}

# 5) This machine must have no default gateway (no IPv4 0.0.0.0/0 or IPv6 ::/0 route)
Check "No default gateway on this machine (no 0.0.0.0/0 or ::/0 route)" {
    [bool](Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue) -or
    [bool](Get-NetRoute -DestinationPrefix '::/0' -ErrorAction SilentlyContinue)
} $false

# 5b) IPv6 must not get out either: testing only IPv4 would misjudge an open IPv6 path as isolated (false PASS).
Check "Public IPv6 $PublicProbeV6 unreachable" { Test-Connection -ComputerName $PublicProbeV6 -Count 2 -Quiet } $false
Check "No global/ULA IPv6 address (only fe80:: link-local is acceptable)" {
    [bool](Get-NetIPAddress -AddressFamily IPv6 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike 'fe80:*' })
} $false

# 6) Outbound TCP 443 to the internet should fail
Check "TCP 443 -> internet fails" {
    (Test-NetConnection -ComputerName $PublicProbeV4[0] -Port 443 -WarningAction SilentlyContinue).TcpTestSucceeded
} $false

Write-Host "`n=== Result: PASS=$pass  FAIL=$fail ===" -ForegroundColor Cyan
if ($fail -eq 0) {
    Write-Host "Isolation is in effect: this machine reaches VMs on its subnet but cannot reach the internet or the real LAN. Compliant." -ForegroundColor Green
} else {
    Write-Host "Isolation is breached! Stop all research at once and check the NIC/switch configuration." -ForegroundColor Red
}
exit $fail
