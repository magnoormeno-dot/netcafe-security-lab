# Domain + WEF + GPO (the Native Foundation for Detection Engineering)

## Why a Domain
**Source-initiated WEF over Kerberos does not work** between workgroup (non-domain) machines (Kerberos needs a KDC, that is, a domain controller).
With the internal domain `cafesec.lab` in place:
- **WEF** source → collector uses Kerberos (HTTP/5985), with no certificates at all.
- **GPO** pushes Sysmon, audit policy, and WEF subscriptions centrally (the GPO requirement in step five).
- It is closer to how a real "internet café / shared PC management node" is run.

> **The air gap is unchanged**: the DC runs AD-integrated DNS, but with **no forwarders and no root hints**, resolving only the internal domain;
> the network layer has no exit anyway. `Test-GuestIsolation.ps1` still probes `1.1.1.1` directly to prove egress is blocked.

## Roles and Addresses (on the isolated network)
| Host | Role | Address | DNS points at |
|---|---|---|---|
| CSL-Server | **Domain controller (DC) + AD DNS + WEF collector** | 10.10.10.20 | Itself (127.0.0.1) |
| CSL-Client01/02 | Domain members (WEF sources) | 10.10.10.31/32 | 10.10.10.20 (the DC) |
| CSL-Wazuh | **Not joined** (Linux, Wazuh SIEM) | 10.10.10.10 | None (static; Wazuh needs no DNS) |

## Build Order (join the domain after the OS is installed in phase one, before isolation is locked down in phase two)

> The two-phase model still applies; building and joining the domain happens inside the VMs and needs no internet. If tools such as Sysmon/Wazuh/rules
> must be downloaded, do that in phase one; joining the domain itself only needs traffic on the isolated network.

### 1. Domain controller (CSL-Server, 10.10.10.20)
```powershell
# (First make sure the machine is named CSL-Server and the static IP is set)
cd <project>\scripts\domain
$dsrm = Read-Host -AsSecureString "Set the DSRM password"
.\Install-DomainController.ps1 -SafeModePassword $dsrm     # install AD DS+DNS, promote to cafesec.lab, reboots automatically
# --- After the reboot, sign in as the local/domain administrator ---
.\Set-DcDnsAirgap.ps1                                       # clear root hints / confirm no forwarders; locks DNS into air-gap mode
..\guest\Configure-WEC-Collector.ps1                        # configure the WEF collector + import the subscription
.\New-WefGpo.ps1                                            # push the WEF source config to clients by GPO
```

### 2. Clients (CSL-Client01 / 02)
```powershell
cd <project>\scripts\domain
$cred = Get-Credential CAFESEC\Administrator
.\Join-LabDomain.ps1 -DomainCredential $cred               # point DNS at the DC and join the domain; reboots automatically
# After the reboot, sign in with a domain account, then:
gpupdate /force                                            # pull the WEF GPO
```

## WEF Data Flow (domain mode)
```
CSL-Client01/02 (sources, domain members)            CSL-Server (collector = DC)
  Security/Sysmon/PowerShell events                  ForwardedEvents log
        │  WinRM 5985 + Kerberos (source-initiated; SubscriptionManager pushed by GPO)
        └───────────────────────────────────────────────►
  Authorization: the AllowedSourceDomainComputers SDDL in the subscription XML (Domain Computers + Network Service)
```

## GPO Configuration Points (`New-WefGpo.ps1` scripts some; the rest are added by hand)

`New-WefGpo.ps1` does these automatically (high confidence, scriptable):
1. **Configure target Subscription Manager**
   `Computer Configuration → Administrative Templates → Windows Components → Event Forwarding`
   Value: `Server=http://CSL-Server.cafesec.lab:5985/wsman/SubscriptionManager/WEC,Refresh=60`
2. **Allow remote server management through WinRM** + set the **WinRM service start type to automatic** (registry policies; take effect on clients from the next reboot)
   > Note: neither of these **starts** the WinRM service in the current session right away; see item 5 below.

To add **by hand / with GPP** (not fully expressible with `Set-GPRegistryValue` alone):
3. **Add `NT AUTHORITY\NETWORK SERVICE` to the local `Event Log Readers` group on each source** (needed to forward the Security log)
   - Option A: GPO → `Computer Configuration → Preferences → Control Panel Settings → Local Users and Groups` → update the group `Event Log Readers` → add the member `NETWORK SERVICE`.
   - Option B: run `..\guest\Configure-WEF-Source.ps1` on each client (it does this step).
4. **Advanced audit policy** (makes the Security log rich enough for Sigma/detection)
   `Computer Configuration → Policies → Windows Settings → Security Settings → Advanced Audit Policy Configuration → Audit Policies`:
   - Logon/Logoff: **Audit Logon** (success + failure) → 4624/4625
   - Detailed Tracking: **Audit Process Creation** (success) → 4688
   - Enable account management, privilege use, etc. as needed
   Also enable `Administrative Templates → System → Audit Process Creation → Include command line in process creation events` → 4688 carries the command line.
   > Sysmon's process/network/registry events come from `..\guest\Deploy-Sysmon.ps1`; the audit policy fills in the native Security dimension.
5. **Make sure the WinRM (WS-Management) service on the sources [is running] with start type = automatic**: the `AllowAutoConfig` policy does not start the service by itself
   (Win11 desktop editions default to manual / trigger start). `New-WefGpo.ps1` already sets the start type policy to automatic (effective on clients from the next reboot), but it still has to actually run:
   - Option A (native GPO): `Computer Configuration → Policies → Windows Settings → Security Settings → System Services` → set `Windows Remote Management (WS-Management)` to **Automatic**.
   - Option B (GPP): `Computer Configuration → Preferences → Control Panel Settings → Services` → WinRM → start type **Automatic** + service action **Start**.
   - Option C: run `..\guest\Configure-WEF-Source.ps1` on each client (includes `winrm quickconfig` + restarting the service; takes effect immediately).
   > Clients reboot once when they join the domain, so the "automatic" start type is usually already in effect after the join; option C makes sure it works in the current session right away.

## Verification Checklist
```powershell
# On the DC:
Get-ADDomain | ft DNSRoot, NetBIOSName, DistinguishedName
nltest /dsgetdc:cafesec.lab
wecutil gr CafeSec-Security          # each source should show Active (requires gpupdate on the clients [and the WinRM service running]; appears within about 1-2 minutes)

# On the clients:
(Get-CimInstance Win32_ComputerSystem).Domain     # should be cafesec.lab
gpresult /r /scope computer | findstr CafeSec-WEF  # the GPO is applied
# Forwarding plugin health: Event Viewer → Applications and Services Logs\Microsoft\Windows\Eventlog-ForwardingPlugin\Operational

# On the collector: confirm events are arriving
Get-WinEvent -LogName ForwardedEvents -MaxEvents 20
```

## Relationship to Isolation and Wazuh
- **Wazuh** is still the main SIEM (agent→manager, 10.10.10.10), covering Windows and other platforms, independent of WEF.
- **WEF** is a native parallel aggregation channel with no third-party agent; it archives key security / Sysmon events centrally in `ForwardedEvents`.
- The two complement each other. Adding the domain changes only "how authentication and config delivery work"; it **does not change the isolation topology** (private switch + no gateway + no DNS forwarding).
