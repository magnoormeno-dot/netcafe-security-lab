# Network Isolation (the Most Important Part): Design, Rationale, and Verification

Isolation is the **foundation** of the whole environment's compliance. This document explains why it is designed this way and how to confirm that isolation really works.

## 1. Why a Hyper-V Private Switch

The original plan used VirtualBox's "Internal Network" (VMs reach each other but not even the host). The **equivalent, and stricter,** option in Hyper-V is the **Private virtual switch**:

| Hyper-V switch type | VM↔VM | VM↔host | VM↔internet | Used in this lab |
|---|:--:|:--:|:--:|:--:|
| **Private** | ✅ | ❌ | ❌ | ✅ **Use this one** |
| Internal | ✅ | ✅ (the host gets an extra vNIC) | ❌ | ❌ Weaker than needed |
| External | ✅ | ✅ | ✅ | ❌ **Forbidden** |

**Key mechanism**: when a Private switch is created, Hyper-V does **not** create a `vEthernet` adapter on the host. In other words, the host's network stack **has no interface at all** into `10.10.10.0/24`. It is not "an interface blocked by the firewall" but "no interface in the first place". That is stronger isolation than host-only networking or firewall rules.

## 2. Address Plan (static, no gateway, no DNS)

| Host | Role | IP | Notes |
|---|---|---|---|
| CSL-Wazuh | Wazuh SIEM / log aggregation | 10.10.10.10 | Ubuntu |
| CSL-Server | Management/billing node + WEF collector | 10.10.10.20 | Windows Server |
| CSL-Client01 | Internet café client | 10.10.10.31 | Windows 11 |
| CSL-Client02 | Internet café client | 10.10.10.32 | Windows 11 |

- Subnet `10.10.10.0/24`, mask `255.255.255.0`.
- **No default gateway and no DNS, on purpose**: even if an uplink were attached by mistake later, without a gateway nothing gets out. One more safeguard.
- No DHCP: every machine gets a static IP by hand (Windows with `guest\Set-StaticIP.ps1`, Ubuntu with netplan; see the top of the wazuh script).
  - (Optional) If you want DHCP, install `dnsmasq` on Ubuntu for DHCP only, with no forwarding; but static addressing is simpler and easier to control.
- **DNS exception in domain mode**: with the domain enabled, the domain members (CSL-Client01/02) and the DC itself must point DNS at the DC's
  internal AD DNS at 10.10.10.20. That DNS has **no forwarders and no root hints**; it resolves only `cafesec.lab` and never recurses outward.
  The network layer has no exit anyway, so the lab stays **fully air-gapped**. Configure it with `Set-StaticIP.ps1 -DnsServer 10.10.10.20`;
  the DC itself is locked down by `domain\Set-DcDnsAirgap.ps1`. CSL-Wazuh (Linux) is not joined to the domain and keeps no DNS. Details in `03-domain-and-wef.md`.

## 3. Two-Phase Build (make sure you understand this)

The tension: **the isolated network has no internet**, yet installing OS updates, Wazuh, agents, and tools **needs** it. The answer is two phases:

```
Phase one  PROVISIONING (temporarily online)
  ├─ Temporarily attach the VMs to an External/NAT switch
  ├─ Install the OS, patch, install Sysmon/Wazuh/agent/Python/YARA, download rules
  └─ Download everything listed in docs\downloads.md

        ↓ switch the NICs ↓

Phase two  LOCKED-DOWN (fully isolated)  ← research happens only in this phase
  ├─ [Reattach] every VM's NIC to CafeSec-Isolated (Private)
  │     Connect-VMNetworkAdapter -VMName CSL-Client01 -SwitchName CafeSec-Isolated
  ├─ Run 04-Verify-Isolation.ps1 (host side)
  ├─ Run guest\Test-GuestIsolation.ps1 inside each Windows VM (guest side)
  └─ Both sides PASS → compliant; research can begin
```

> All attack simulation afterwards is done by hand by you in **phase two**; it is outside the scope of this setup.
> Need to install something after going offline? Inject it with `Copy-VMFile` or a data ISO (see docs\downloads.md).

## 4. How to Confirm Isolation Really Works

### Host side (run `scripts\04-Verify-Isolation.ps1`)
Checks each item and reports PASS/FAIL:
1. Switch type = `Private`
2. The switch is not bound to any physical NIC (no external uplink)
3. The host has **no** `vEthernet` adapter for this switch
4. The host routing table has **no** route to `10.10.10.0/24`
5. Every CSL VM's NIC is attached to the isolated switch (none "leaked" elsewhere)

Manual corroboration:
```powershell
Get-VMSwitch CafeSec-Isolated | fl Name,SwitchType,NetAdapterInterfaceDescription
Get-NetAdapter | Where-Object Name -like '*CafeSec*'   # expected: no output
Get-NetRoute -DestinationPrefix 10.10.10.0/24          # expected: no output
```

### Guest side (run `scripts\guest\Test-GuestIsolation.ps1` inside a VM)
Expected results:
| Test | Expected | Meaning |
|---|---|---|
| ping 10.10.10.10 (peer) | ✅ reachable | VMs can talk to each other (needed for log collection) |
| ping 1.1.1.1 / 8.8.8.8 | ❌ unreachable | No internet access |
| resolve www.microsoft.com | ❌ fails | No DNS, no exit |
| ping 192.168.x.1 / 10.0.0.1 | ❌ unreachable | The real home/office LAN cannot be reached |
| Default gateway | ❌ absent | No way out at layer 3 either |
| TCP 443 → internet | ❌ fails | No way out at the application layer either |

**Any item that "should fail but succeeds" = isolation is broken.** Take the environment out of use at once and investigate (most likely a VM is still attached to an External/NAT switch that was never switched back).

## 5. Troubleshooting Common Isolation Breaches
- A VM is still attached to the phase-one External/NAT switch → `Get-VMNetworkAdapter * | ft VMName,SwitchName`, then `Connect-VMNetworkAdapter` every non-isolated one back.
- A VM has a second NIC → remove the extra NIC with `Remove-VMNetworkAdapter`.
- The switch was created as Internal/External by mistake → `Remove-VMSwitch`, then recreate it as Private with `02-New-IsolatedSwitch.ps1`.
- A client has a default gateway configured → rerun `Set-StaticIP.ps1` (it clears the gateway).
