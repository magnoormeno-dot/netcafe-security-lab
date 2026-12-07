# 06 — Build Walkthrough: From Zero to Live-Fire Evidence

A **linear, reboot-resumable**, copy-paste path that takes the lab from "not built" to "producing real live-fire evidence".
Each milestone notes rough time, whether it needs administrator / a reboot, and **where to paste output back to the collaborating agent**.

> Safety: privileged steps (administrator / Hyper-V / creating VMs / rebooting / switching networks) are run by **you** in an administrator PowerShell.
> The whole build touches only the Hyper-V platform, the isolated switch, and the 4 CSL VMs; never your real network. Every stimulus is benign / lab-owned.

| Milestone | Time | Administrator | Reboot | Needs ISOs |
|---|---|---|---|---|
| M0 prerequisites | 10 min + downloads | No | No | Downloading |
| M1 host scaffold | 15–30 min | ✅ | ✅ once | No |
| M2 install OS ×4 | 1–3 h | ✅ (host-side mount) | — | ✅ |
| M3 domain + defensive stack | 1–2 h | ✅ (in-VM) | Several | No |
| M4 lock isolation + live-fire evidence | 30–60 min | ✅ | — | No |

Set `$LAB` once in every new window:
```powershell
$LAB = "C:\Users\Eshine\Documents\New project 2\netcafe-security-lab\04-validation-lab"
```

---

## M0 — Prerequisites (no privilege)

- [ ] The host meets the requirements: `& "$LAB\scripts\00-Preflight-Check.ps1"` (read-only).
- [ ] Download the 3 evaluation ISOs to `E:\CafeSec-Lab\ISO\`, with file names matching [`config\lab.psd1`](../config/lab.psd1):
  `windows-11-enterprise-eval.iso` · `windows-server-2022-eval.iso` · `ubuntu-24.04-live-server-amd64.iso` (sources in [`downloads.md`](downloads.md)).
- [ ] (Optional) Lock reproducibility: record the downloaded ISO hashes in [`config\versions.psd1`](../config/versions.psd1).

---

## M1 — Host Scaffold (administrator + one reboot; **no ISOs needed**)

In an **administrator PowerShell**:
```powershell
$LAB = "C:\Users\Eshine\Documents\New project 2\netcafe-security-lab\04-validation-lab"
cd "$LAB\scripts"
Set-ExecutionPolicy -Scope Process Bypass -Force
.\Invoke-LabSetup.ps1            # preflight -> enable Hyper-V -> usually stops at the "reboot gate"
```
It **stops at the reboot gate** (Hyper-V was just enabled and `vmms` is not ready yet). → **Reboot the computer**, then:
```powershell
# After the reboot, open a new administrator PowerShell:
$LAB = "C:\Users\Eshine\Documents\New project 2\netcafe-security-lab\04-validation-lab"
cd "$LAB\scripts"
Set-ExecutionPolicy -Scope Process Bypass -Force
.\Invoke-LabSetup.ps1            # idempotent resume: create the isolated switch -> create 4 Gen2+vTPM VMs -> host-side isolation check
```
**🔖 Paste back**: the orchestration summary table + the PASS/FAIL of `04-Verify-Isolation`. `Steps 0–4 all OK` = M1 done.

---

## M2 — Install the OS ×4 (administrator; needs ISOs)

**First build the unattended seed ISOs (no privilege)**; for Ubuntu, change the password hash first (see [`05-unattended-provisioning.md`](05-unattended-provisioning.md)):
```powershell
cd "$LAB\scripts"
.\New-UnattendIso.ps1 -Os Ubuntu  -Hostname csl-wazuh
.\New-UnattendIso.ps1 -Os Windows -Hostname CSL-Server   -ImageName 'Windows Server 2022 SERVERSTANDARD'
.\New-UnattendIso.ps1 -Os Windows -Hostname CSL-Client01 -ImageName 'Windows 11 Enterprise Evaluation'
.\New-UnattendIso.ps1 -Os Windows -Hostname CSL-Client02 -ImageName 'Windows 11 Enterprise Evaluation'
```
**Attach the main install disc + the seed disc and boot** (once per VM; CSL-Server as the example):
```powershell
Set-VMDvdDrive -VMName CSL-Server -Path 'E:\CafeSec-Lab\ISO\windows-server-2022-eval.iso'
Add-VMDvdDrive -VMName CSL-Server -Path 'E:\CafeSec-Lab\ISO\unattend-windows-CSL-Server.iso'
Start-VM       -Name  CSL-Server
```
> Need the internet for updates during installation? `.\Switch-LabNetwork.ps1 -Phase Provisioning -ProvisioningSwitch <your NAT switch>` (see [`02-network-isolation.md`](02-network-isolation.md)).
**🔖 Paste back**: if the first real build hits an image-index/partition error, paste it to me; I will correct the template against the checklist in [`05`](05-unattended-provisioning.md).

---

## M3 — Domain + Defensive Stack (in-VM; see [`03-domain-and-wef.md`](03-domain-and-wef.md))

```powershell
# Static IPs (inside each VM): domain members point DNS at the DC
.\guest\Set-StaticIP.ps1 -IPAddress 10.10.10.20 -DnsServer 127.0.0.1     # CSL-Server (DC)
.\guest\Set-StaticIP.ps1 -IPAddress 10.10.10.31 -DnsServer 10.10.10.20   # CSL-Client01

# Domain: promote CSL-Server to DC, then lock DNS into air-gap mode; join the clients
.\domain\Install-DomainController.ps1 -SafeModePassword (Read-Host -AsSecureString "DSRM password")
.\domain\Set-DcDnsAirgap.ps1
.\domain\Join-LabDomain.ps1 -DomainCredential (Get-Credential CAFESEC\Administrator)

# Defensive stack
bash scripts/wazuh/install-wazuh-manager.sh                    # Ubuntu(CSL-Wazuh)
.\guest\Deploy-Sysmon.ps1 -SysmonExe ... -ConfigXml ...        # each Windows VM
.\guest\Install-WazuhAgent.ps1 -MsiPath ...                    # points at the manager 10.10.10.10
.\guest\Configure-WEC-Collector.ps1 ; .\domain\New-WefGpo.ps1  # DC: WEF collector + GPO
.\analysis\Setup-RuleEngines.ps1                               # analysis side: sigma-cli + yara
```
**🔖 Paste back**: the four TC-08 self-checks (Sysmon running / 4688 with command line / WEF `ForwardedEvents` has client events / Wazuh agent `Active`). Move on to M4 only when the whole path works.

---

## M4 — Lock Isolation + Live-Fire Evidence (the last step to 10/10)

```powershell
.\Switch-LabNetwork.ps1 -Phase Isolated     # switch every NIC back to the isolated switch
.\04-Verify-Isolation.ps1                   # host side; inside each VM run guest\Test-GuestIsolation.ps1 / wazuh\test-guest-isolation.sh
```
> **Isolation is compliant only when both sides PASS**; only then may stimuli begin.

1. **Offline evidence (already runnable)**: `cd "$LAB\scripts\analysis"; .\Invoke-RuleValidation.ps1; .\Export-CvpEvidence.ps1`, which should give 6/6 and refresh [`lab-validation-evidence.md`](../../docs/cvp/lab-validation-evidence.md).
2. **Live-fire (per TC-01~09 of [`04-defensive-validation-runbook.md`](04-defensive-validation-runbook.md))**: within a maintenance window, apply a benign stimulus to a **lab-owned dummy**, confirm the hit in Wazuh/`ForwardedEvents`, record the detection latency, and revert. **Each rule lit once = live-fire evidence**.
3. After passing [the `04` reviewer gate](04-defensive-validation-runbook.md), archive the live-fire results and update the related items in `COVERAGE.md` to ✅.

**🔖 Paste back**: the 6/6 from `Invoke-RuleValidation` + the hit screenshots/records for each TC. At that point the runnability and evidence dimensions are complete and the lab reaches 10/10.

---

## M2 Installation Gotchas (found in real runs)

- **A Win11 VM fails to boot with `0xC000A002` "The computed authentication tag did not match the input authentication tag"**:
  the vTPM key protector is invalid (common after the host's Guardian key changes), so the VM cannot initialize or start. Fix (administrator, with the VM off):
  ```powershell
  Stop-VM CSL-Client01 -TurnOff -Force -ErrorAction SilentlyContinue
  Set-VMKeyProtector -VMName CSL-Client01 -NewLocalKeyProtector   # rebuild the local key protector
  Enable-VMTPM       -VMName CSL-Client01                          # reattach the vTPM
  Start-VM           -Name  CSL-Client01
  ```
  > Win11/Server must keep `SecureBoot=On` + `SecureBootTemplate=MicrosoftWindows` + vTPM; do not turn them off to get around the error (that makes Win11's TPM check fail).

- **CSL-Wazuh (Ubuntu) shows a black screen / "Boot failed" / a Secure Boot error**: the default Gen2 Secure Boot template is `MicrosoftWindows`, which blocks Ubuntu. Fix:
  ```powershell
  Stop-VM CSL-Wazuh -TurnOff -Force
  Set-VMFirmware CSL-Wazuh -SecureBootTemplate MicrosoftUEFICertificateAuthority
  Start-VM CSL-Wazuh
  ```

- **Running commands / verifying the install inside a VM while air-gapped**: use **PowerShell Direct** (it goes over VMBus, needs no network, and never breaks isolation):
  ```powershell
  $cred = [pscredential]::new('labadmin', (ConvertTo-SecureString 'CafeSecLab!2026' -AsPlainText -Force))
  Invoke-Command -VMName CSL-Server -Credential $cred -ScriptBlock { hostname; (Get-CimInstance Win32_OperatingSystem).Caption }
  ```
  If it starts and you can `Invoke-Command` into it, that VM is installed (more reliable than looking at the Uptime in `Get-VM`). Inject tools the same way with `Copy-VMFile` (see [`downloads.md`](downloads.md)), with no need to switch to an online switch.

## Resuming / Stuck?
- All host scripts are **idempotent**: if any step fails, investigate and rerun it (`Invoke-LabSetup.ps1` skips completed steps).
- Tear down and start over: `.\Reset-Lab.ps1 -WhatIf` to see the list, then after confirming, `.\Reset-Lab.ps1` (deletes only the 4 CSL VMs + the isolated switch; never touches your other VMs/switches).
- Paste any step's error exactly as it appears, and I will take it from there with the next step.
