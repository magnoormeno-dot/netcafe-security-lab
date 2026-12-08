# CafeSec Lab — Architecture Overview

A defensive security research lab focused on **host hardening and detection engineering** for internet cafés, shared PCs, and Windows environments.
Fully network-isolated, running inside this machine's virtualization layer. This repo is a **defensive engineering setup** only (platform, isolated network,
defensive tool stack, scripts, and docs); it contains no attack or exploitation code.

## Topology

```
   Host: Windows 11 Pro (i9-14900K / 64GB)  ── real network / internet (unreachable from the VMs)
        │
        │  Hyper-V
        ▼
  ┌──────────────────────────────────────────────────────────────────────┐
  │  CafeSec-Isolated  (Private virtual switch, 10.10.10.0/24)           │
  │  Note: the host has no vEthernet adapter on this switch; the VMs     │
  │  cannot reach the internet or the real LAN                           │
  │                                                                      │
  │   CSL-Wazuh        CSL-Server         CSL-Client01   CSL-Client02    │
  │   10.10.10.10      10.10.10.20        10.10.10.31    10.10.10.32     │
  │   Ubuntu 24.04     Win Server 2022    Win 11 Ent     Win 11 Ent      │
  │   Wazuh SIEM       WEF collector +    Client         Client          │
  │                    management node                                   │
  │   8GB/4vCPU/100G   8GB/4vCPU/80G      4GB/2vCPU/60G  4GB/2vCPU/60G   │
  └──────────────────────────────────────────────────────────────────────┘

  Defensive data flow:
    Sysmon (each Windows host)  ─┐
    Windows Security log         ├─► Wazuh agent ──► Wazuh manager (10.10.10.10) ──► alerts / Dashboard
    PowerShell script block log ─┘
    Key security events ──WEF──► WEC collector (10.10.10.20, ForwardedEvents)
    Sigma rules ──convert──► Wazuh detections;  YARA ──► file / forensic scans
```

> **Domain**: CSL-Server is both the `cafesec.lab` domain controller and the internal AD DNS (no forwarders/root hints, still air-gapped);
> CSL-Client01/02 are joined to the domain, and WEF uses Kerberos and is pushed by GPO. CSL-Wazuh (Linux) is not joined. Details in `03-domain-and-wef.md`.

## Resource Budget (64 GB host)
- Total VM memory: 8+8+4+4 = **24 GB** (~40 GB left for the host; safe)
- Total vCPU: 4+4+2+2 = **12 / 32 logical cores** (plenty)
- Disk (sum of dynamic VHDX maximums): 100+80+60+60 = **300 GB**, stored on E: (1688 GB free)

## Defensive Stack Roles
| Component | Deployed on | Purpose |
|---|---|---|
| Sysmon + SwiftOnSecurity config | All Windows VMs | Deep endpoint telemetry (process/network/file/registry) |
| Wazuh agent → manager | Windows → CSL-Wazuh | Central detection, correlation, and alerting (open-source SIEM/XDR) |
| Windows Event Forwarding (WEF) | Domain-member clients → CSL-Server (DC + collector) | Native central event forwarding over Kerberos; pushed by GPO (see docs\03) |
| Sigma CLI | Analysis side | Generic detection rules → Wazuh query conversion |
| YARA | Analysis side | File/memory signature matching, forensic triage |

## Boundaries
- ✅ This repo: virtualization platform, isolated network, defensive tool deployment scripts, configs, docs.
- ❌ Not included: attack/exploitation/penetration code, exploit simulation, any config that points at real devices or networks.
- Attack simulation (if any) is done by the user by hand during the **isolated phase**, outside the scope of this setup.

## Document Index
- Prerequisites and step order — see the module `README.md` (host preflight table + execution order A–G)
- `02-network-isolation.md` — **network isolation (the most important; read first)**
- `03-domain-and-wef.md` — domain (cafesec.lab) + WEF + GPO + audit policy
- `downloads.md` — all official download links + how to inject files
- `04-defensive-validation-runbook.md` — **defensive validation runbook (test cases + evidence + CVP wording + reviewer gate; read this once the lab is built)**
- `05-unattended-provisioning.md` — unattended installation (Windows autounattend / Ubuntu cloud-init templates + the tested ISO builder)
- `06-build-walkthrough.md` — **copy-paste build walkthrough from zero to live-fire evidence (M0→M4, resumable)**
