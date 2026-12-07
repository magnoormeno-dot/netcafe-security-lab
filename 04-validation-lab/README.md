# CafeSec Lab — Network-Isolated Defensive Security Research Lab

A virtualized lab isolated on this machine, for researching **Windows host hardening, Sysmon logging, detection rules (Sigma/YARA), and SIEM alerting**.
Platform: **Hyper-V** (a hypervisor is already running on this machine, and it is Win11 Pro, so native Hyper-V is the best fit).
Network: a **Private virtual switch**, fully isolated: VMs cannot reach the internet or the host's real LAN.
Domain: **CSL-Server = internal domain controller for `cafesec.lab`** (so source-initiated WEF can use Kerberos and be pushed by GPO); AD DNS has no forwarders, so the lab stays air-gapped.

> **Scope**: this is a **defensive engineering setup** (the repo's validation-lab module). The module contains only deployment scripts and docs for
> virtualization, the isolated network, and defensive tools. It contains **no attack, exploitation, penetration, or exploit-simulation code**, and configures nothing that points at real devices or networks.

---

## Where It Fits in the CafeSec Lab Repo

This module, `04-validation-lab/`, is the project's **reproducible validation lab**: it turns the claims of the repo's other modules into **lab evidence** produced on real telemetry.

```
01-hardening-checklist  ──(Sigma/YARA rules + hardening baseline NI-xx)──┐
                                                                         ▼
       04-validation-lab (this module) ── isolated Hyper-V/domain + Sysmon/Wazuh/WEF telemetry
                                                                         │ deploy & validate
       02-integrity-monitor (Python) ── runs inside lab VMs ──► real detections / false-positive tuning
                                                                         │ produce lab evidence
       docs/pilot + docs/cvp (evidence packs) ── feed back into ──► 03-blog (research posts)
```

**Five seams** (details in [`COVERAGE.md`](COVERAGE.md)):
1. **Rule consumption**: `scripts\analysis\Invoke-RuleValidation.ps1` validates the **real** Sigma/YARA rules in [`../01-hardening-checklist/detection`](../01-hardening-checklist/detection) directly (convert/compile + optional scan), without copying them.
2. **Monitor deployment**: `scripts\guest\Deploy-IntegrityMonitor.ps1` installs [`../02-integrity-monitor`](../02-integrity-monitor) into a lab Windows VM, using real Sysmon/WEF data in place of synthetic fixtures.
3. **Isolation implementation**: this module's [`docs/02-network-isolation.md`](docs/02-network-isolation.md) is the reference implementation and validation of the [`../01-hardening-checklist/checklist/03-network-isolation.md`](../01-hardening-checklist/checklist/03-network-isolation.md) baseline.
4. **Coverage matrix**: [`COVERAGE.md`](COVERAGE.md) maps NI-xx items and detection rules to the lab scripts and telemetry that implement and validate them.
5. **Evidence output**: `Invoke-RuleValidation.ps1` writes structured reports that can feed [`../docs/pilot`](../docs/pilot) and [`../docs/cvp`](../docs/cvp).

> **Honest boundary**: this lab produces **reproducible synthetic lab evidence**, not conclusions from field deployments. Anything cited in commercial/CVP documents must be reviewed by a person, as required by
> "What This Project Will Not Publish" in the repo README. Lab output must not be presented as field-validated evidence.

---

## Confirmed Environment (preflight results on this machine)
| Item | Value |
|---|---|
| Host OS | Windows 11 Pro (Build 26200) — supports Hyper-V ✅ |
| Memory | 63.7 GB ✅ |
| CPU | i9-14900K, 32 logical cores ✅ |
| Virtualization (VT-x) | Enabled (HypervisorPresent=True proves it is on in BIOS) ✅ |
| Disk | C: 1569GB free / E: 1688GB free ✅ (VMs stored on E:) |
| Installed virtualization software | No third-party; native Hyper-V is used instead |

---

## Directory Layout
```
CafeSec-Lab/
├─ README.md                     ← this file (the main runbook)
├─ config/
│  ├─ lab.psd1                   ← central config: IPs/sizes/paths/domain (edit this one file to change everything)
│  ├─ wef/cafesec-subscription.xml  ← WEF subscription definition (domain mode)
│  └─ ubuntu/                    ← netplan / optional dnsmasq for CSL-Wazuh
├─ scripts/
│  ├─ Invoke-LabSetup.ps1        ← ★ one-step host-side orchestration (runs 00->04 in order, handles the Hyper-V reboot gate)
│  ├─ 00-Preflight-Check.ps1     ← preflight (read-only)
│  ├─ 01-Enable-HyperV.ps1       ← enable Hyper-V (administrator, may reboot)
│  ├─ 02-New-IsolatedSwitch.ps1  ← create the Private isolated switch (critical)
│  ├─ 03-New-LabVMs.ps1          ← create the 4 VMs (Gen2 + vTPM)
│  ├─ 04-Verify-Isolation.ps1    ← host-side isolation check
│  ├─ Switch-LabNetwork.ps1      ← switch VM NICs between the Provisioning/Isolated phases
│  ├─ Reset-Lab.ps1              ← tear the environment down (destructive; -WhatIf/-Force/interactive confirmation)
│  ├─ New-PayloadIso.ps1         ← pack tools into an ISO for air-gapped VMs (offline, no ADK needed)
│  ├─ lib/Common.ps1             ← shared functions
│  ├─ domain/                    ← [run on the DC / clients] domain + WEF GPO
│  │  ├─ Install-DomainController.ps1  (promote CSL-Server to DC)
│  │  ├─ Set-DcDnsAirgap.ps1           (lock AD DNS into air-gap mode)
│  │  ├─ Join-LabDomain.ps1            (join clients to the domain)
│  │  └─ New-WefGpo.ps1                (push the WEF source config by GPO)
│  ├─ guest/                     ← scripts that [run inside the VMs]
│  │  ├─ Set-StaticIP.ps1              (-DnsServer lets domain members point at the DC)
│  │  ├─ Test-GuestIsolation.ps1 ← guest-side isolation check
│  │  ├─ Deploy-Sysmon.ps1
│  │  ├─ Install-WazuhAgent.ps1
│  │  ├─ Configure-WEC-Collector.ps1   (server / DC)
│  │  └─ Configure-WEF-Source.ps1      (clients; the manual alternative to the GPO)
│  ├─ wazuh/                     ← [run inside Ubuntu]
│  │  ├─ install-wazuh-manager.sh
│  │  └─ test-guest-isolation.sh ← Ubuntu-side isolation check
│  └─ analysis/                  ← Sigma/YARA engines and scanning
│     ├─ Setup-RuleEngines.ps1
│     └─ Invoke-YaraScan.ps1
├─ rules/{sigma,yara}/           ← where you put your own rules later
├─ docs/                         ← overview, isolation design, domain + WEF, download list, defensive validation runbook (04)
└─ downloads/                    ← staging for downloaded installers/tools
```

---

## Order of Execution (the deliverables are scripts; review them, then run them yourself)

> Work in an **administrator PowerShell** throughout, with `scripts\` as the working directory. All scripts are idempotent and can be rerun.
> Read `docs\02-network-isolation.md` first to understand the [two-phase build] before you start.
> Once built, use `docs\04-defensive-validation-runbook.md` to drive testing and evidence (benign stimuli only, with a reviewer gate).

### A. Host preparation (+ creating the VMs)
> **Recommended**: run host-side steps A+C with the one-step orchestration (preflight -> enable Hyper-V -> create the isolated switch -> create the VMs -> verify).
> It stops when Hyper-V needs a reboot; rerun it after the reboot and it resumes where it left off:
> ```powershell
> cd 04-validation-lab\scripts            # enter this module from the root of the cloned repo
> .\Invoke-LabSetup.ps1 -DryRun     # preview first (no administrator needed)
> .\Invoke-LabSetup.ps1             # orchestrate for real as administrator; if asked to reboot, reboot and run it again
> ```
> The equivalent manual steps:
```powershell
cd 04-validation-lab\scripts            # enter this module from the root of the cloned repo
.\00-Preflight-Check.ps1        # check the requirements (read-only)
.\01-Enable-HyperV.ps1          # enable Hyper-V (skipped if already enabled; may ask for a reboot)
.\02-New-IsolatedSwitch.ps1     # create the Private isolated switch + self-check
```

### B. Download images and tools (temporarily online phase)
- Following `docs\downloads.md`, download **3 ISOs** (Win11 Enterprise, Server 2022, Ubuntu 24.04; the two clients CSL-Client01/02 share the same Win11 image) to `E:\CafeSec-Lab\ISO\` (file names matching the config).
- Download Sysmon, the SwiftOnSecurity config, the Wazuh agent MSI, YARA, Python, etc. to `downloads\`.

### C. Create the VMs and install the OS
```powershell
.\03-New-LabVMs.ps1             # create the 4 VMs (Gen2 + vTPM; preview with -WhatIf first if you like)
```
- Start each VM in Hyper-V Manager and complete the OS installation.
- **Phase one**: at this point you can temporarily attach the VMs to an External/NAT switch to go online for updates and tools:
  `.\Switch-LabNetwork.ps1 -Phase Provisioning -ProvisioningSwitch <your NAT switch>` (see the isolation doc).

### D. Build the domain (CSL-Server as DC + clients joined) — see `docs\03-domain-and-wef.md`
> Source-initiated WEF cannot use Kerberos in a workgroup, so the domain comes first. This can be done in phase one (online) or on the isolated network (it only needs VM-to-VM connectivity).
```powershell
# On CSL-Server (with the static IP 10.10.10.20 already set):
$dsrm = Read-Host -AsSecureString "Set the DSRM password"
.\domain\Install-DomainController.ps1 -SafeModePassword $dsrm   # promote to DC for cafesec.lab; reboots automatically
.\domain\Set-DcDnsAirgap.ps1                                    # lock AD DNS into air-gap mode (no forwarders / no root hints)
# On each client (DNS is pointed at the DC automatically):
$cred = Get-Credential CAFESEC\Administrator
.\domain\Join-LabDomain.ps1 -DomainCredential $cred            # join the domain; reboots automatically
```

### E. Deploy the defensive stack (still phase one, inside the VMs)
- **Ubuntu (CSL-Wazuh)**: `bash scripts/wazuh/install-wazuh-manager.sh` (installs Wazuh all-in-one).
- **Each Windows VM**:
  - `guest\Deploy-Sysmon.ps1 -SysmonExe ... -ConfigXml ...`
  - `guest\Install-WazuhAgent.ps1 -MsiPath ...` (pointing at the manager 10.10.10.10)
- **CSL-Server (DC)**: `guest\Configure-WEC-Collector.ps1` (WEF collector) → `domain\New-WefGpo.ps1` (pushes the source config by GPO)
  - `gpupdate /force` on the clients; complete the `Event Log Readers` membership and audit policy per `docs\03`.
  - (Manual alternative to the GPO: run `guest\Configure-WEF-Source.ps1 -CollectorFqdn CSL-Server.cafesec.lab` on each client)
- **Analysis side**: `analysis\Setup-RuleEngines.ps1` (Sigma CLI + opensearch backend + YARA directories)

### F. Lock down isolation and verify (entering phase two)
```powershell
# Switch every VM's NIC back to the isolated switch (equivalent to Connect-VMNetworkAdapter)
.\Switch-LabNetwork.ps1 -Phase Isolated
# Set the static IP inside each VM; domain members add -DnsServer pointing at the DC
#   .\guest\Set-StaticIP.ps1 -IPAddress 10.10.10.31 -DnsServer 10.10.10.20   (clients)
#   .\guest\Set-StaticIP.ps1 -IPAddress 10.10.10.20 -DnsServer 127.0.0.1     (DC)
# Host-side check
.\04-Verify-Isolation.ps1
# Guest-side check: run guest\Test-GuestIsolation.ps1 on Windows and wazuh/test-guest-isolation.sh on Ubuntu
```
**Host side + guest side both PASS = isolation compliant**, and the environment is ready.

### G. Add your detection rules
- Sigma rules → `rules\sigma\`; convert with `sigma convert -t opensearch_lucene -p ecs_windows --disable-pipeline-check <rule>.yml` (Wazuh is built on OpenSearch; the backend target is `opensearch_lucene`).
- YARA rules → `rules\yara\`; scan with `analysis\Invoke-YaraScan.ps1 -TargetPath ...`.

---

## Safety Notes
- Any research or attack simulation happens only in **phase two (fully isolated)** and is done by hand by you; it is outside the scope of this setup.
- After every structural change (adding a VM, changing a NIC), **rerun the isolation checks** before continuing.
- Get tools and images **only from official sources** (see `docs\downloads.md`).
