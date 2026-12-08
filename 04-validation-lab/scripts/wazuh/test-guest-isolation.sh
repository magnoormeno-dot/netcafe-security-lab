#!/usr/bin/env bash
#
# test-guest-isolation.sh
# [Run inside CSL-Wazuh (Ubuntu, 10.10.10.10)] The Linux counterpart of Test-GuestIsolation.ps1.
# Proves: the peer on the same subnet can be pinged, but the internet is [absolutely] unreachable, the host's real LAN is unreachable, there is no DNS and no default gateway.
#
# Expected results (any item that "should fail but succeeds" = isolation broken; the script exits non-zero):
#   - Another VM on the isolated network  -> reachable    (PASS)
#   - Public IPs 1.1.1.1 / 8.8.8.8        -> unreachable  (PASS = cannot get out)
#   - DNS resolution of public names      -> fails        (PASS)
#   - Common home/office LAN gateways     -> unreachable  (PASS = real LAN not reachable)
#   - Default gateway (default route)     -> absent       (PASS)
#   - curl/TCP443 to the internet         -> fails        (PASS = no way out at the application layer either)
#
# Usage:
#   chmod +x test-guest-isolation.sh
#   ./test-guest-isolation.sh                 # peer defaults to 10.10.10.20 (CSL-Server)
#   ./test-guest-isolation.sh 10.10.10.31     # name another peer on the same subnet
#
# Design: defensive only, read-only probes, changes no configuration. LF line endings, set -u, portable tools only (ping -c / timeout / ip).
# Note: 'set -e' is deliberately not used: probe commands are expected to fail and must be judged one by one, not abort the run.

set -u

# ---- peer: another VM on the isolated network (this machine is 10.10.10.10, so the default points at .20) ----
PEER_IP="${1:-10.10.10.20}"

PASS=0
FAIL=0
GREEN=''; RED=''; CYAN=''; RESET=''
if [ -t 1 ]; then
    GREEN=$'\033[32m'; RED=$'\033[31m'; CYAN=$'\033[36m'; RESET=$'\033[0m'
fi

# run_quiet <command...>  -> returns the command's exit code, discards all output
run_quiet() { "$@" >/dev/null 2>&1; }

# check <desc> <expect: ok|fail> <command...>
#   expect=ok   the command should succeed (exit 0)
#   expect=fail the command should fail (non-zero); in an isolation check, "failing is correct"
check() {
    desc="$1"; expect="$2"; shift 2
    if run_quiet "$@"; then rc=0; else rc=$?; fi
    if { [ "$expect" = "ok" ] && [ "$rc" -eq 0 ]; } || \
       { [ "$expect" = "fail" ] && [ "$rc" -ne 0 ]; }; then
        printf '%s[PASS]%s %s\n' "$GREEN" "$RESET" "$desc"
        PASS=$((PASS + 1))
    else
        printf '%s[FAIL]%s %s  (expect=%s rc=%s)\n' "$RED" "$RESET" "$desc" "$expect" "$rc"
        FAIL=$((FAIL + 1))
    fi
}

# Portable ping with a timeout: -c count, -W per-packet timeout (seconds), wrapped in timeout as a backstop
ping_host() {
    timeout 6 ping -c 2 -W 2 "$1"
}

# DNS resolution probe: prefer getent (no extra package), fall back to host/nslookup
resolve_host() {
    name="$1"
    if command -v getent >/dev/null 2>&1; then
        timeout 5 getent ahosts "$name"
    elif command -v host >/dev/null 2>&1; then
        timeout 5 host "$name"
    elif command -v nslookup >/dev/null 2>&1; then
        timeout 5 nslookup "$name"
    else
        # No resolver tool at all = resolution must fail = matches the isolation expectation
        return 1
    fi
}

# This machine's isolated-network IP (for display only)
SELF_IP="$(ip -o -4 addr show 2>/dev/null | awk '/10\.10\.10\./ {print $4}' | cut -d/ -f1 | head -n1)"
[ -z "$SELF_IP" ] && SELF_IP='(no 10.10.10.x address found)'

printf '\n%s=== Guest isolation check (this machine: %s, peer: %s) ===%s\n\n' "$CYAN" "$SELF_IP" "$PEER_IP" "$RESET"

# 1) Positive: the peer on the same subnet can be pinged (otherwise agent->manager log collection breaks)
check "Peer on the isolated network ($PEER_IP) can be pinged" ok ping_host "$PEER_IP"

# 2) Negative: public IPs must be unreachable (IPv6 included, so testing only IPv4 does not miss an IPv6 path)
check "Public 1.1.1.1 unreachable (cannot reach the internet)" fail ping_host '1.1.1.1'
check "Public 8.8.8.8 unreachable (cannot reach the internet)" fail ping_host '8.8.8.8'
check "Public IPv6 2606:4700:4700::1111 unreachable" fail ping_host '2606:4700:4700::1111'

# 3) DNS resolution of public names must fail (the isolated network has no DNS and no exit)
check "DNS resolution of a public name fails (www.microsoft.com)" fail resolve_host 'www.microsoft.com'

# 4) Common real home/office LAN gateways are unreachable (confirms the host's real network cannot be reached)
for gw in 192.168.1.1 192.168.0.1 192.168.31.1 10.0.0.1; do
    check "Real LAN gateway $gw unreachable" fail ping_host "$gw"
done

# 5) This machine must have no default gateway (default route).
#    Note: `ip route show default` is a query that returns 0 whether or not a default route exists,
#    so feeding it straight to check (expect=fail) would report FAIL when isolation is [correct].
#    Instead judge by existence: the helper returns 0 only if a default route really exists.
has_default_route()  { ip    route show default 2>/dev/null | grep -q .; }
has_default_route6() { ip -6 route show default 2>/dev/null | grep -q .; }
check "No default gateway on this machine (no IPv4 default route)" fail has_default_route
check "No default gateway on this machine (no IPv6 default route)" fail has_default_route6

# 6) Application layer: curl to the internet must fail (short timeout, no retries)
if command -v curl >/dev/null 2>&1; then
    check "curl to the internet fails (http://1.1.1.1)" fail \
        timeout 8 curl -sS --max-time 5 --connect-timeout 4 -o /dev/null 'http://1.1.1.1'
else
    printf '%s[PASS]%s curl to the internet fails (curl not installed; treated as no way out)\n' "$GREEN" "$RESET"
    PASS=$((PASS + 1))
fi

# 7) Application layer: TCP 443 to the internet must fail (uses bash /dev/tcp; no extra tools)
check "TCP 443 -> internet fails (1.1.1.1:443)" fail \
    timeout 6 bash -c 'exec 3<>/dev/tcp/1.1.1.1/443'

printf '\n%s=== Result: PASS=%s  FAIL=%s ===%s\n' "$CYAN" "$PASS" "$FAIL" "$RESET"
if [ "$FAIL" -eq 0 ]; then
    printf '%sIsolation is in effect: this machine reaches VMs on its subnet but cannot reach the internet or the real LAN, and has no DNS and no default gateway. Compliant.%s\n' "$GREEN" "$RESET"
else
    printf '%sIsolation is breached! Stop all research at once and check the NIC/switch configuration (most likely a VM is still attached to an External/NAT switch).%s\n' "$RED" "$RESET"
fi

exit "$FAIL"
