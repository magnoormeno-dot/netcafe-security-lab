# Download List (all official sources)

> Download these during the **temporarily online phase** of the [two-phase build]; then go offline and verify isolation.
> Put the ISOs in `E:\CafeSec-Lab\ISO\`; the file names must match `IsoFile` in `config\lab.psd1`.

## Operating System Images (Microsoft evaluation editions / official Ubuntu)

| Purpose | OS | Official download page | Expected file name (configurable) |
|---|---|---|---|
| Clients ×2 | Windows 11 Enterprise evaluation | Microsoft Evaluation Center: https://www.microsoft.com/en-us/evalcenter/evaluate-windows-11-enterprise | `windows-11-enterprise-eval.iso` |
| Server ×1 | Windows Server 2022 evaluation | Microsoft Evaluation Center: https://www.microsoft.com/en-us/evalcenter/evaluate-windows-server-2022 | `windows-server-2022-eval.iso` |
| Wazuh ×1 | Ubuntu Server 24.04 LTS | https://ubuntu.com/download/server | `ubuntu-24.04-live-server-amd64.iso` |

> Windows evaluation editions are valid for about 180 days, which is enough for the lab; when they expire, rearm or rebuild the VMs.
> Microsoft's "Windows 11 + Office Dev / Evaluation VMs" would also work, but this project is planned around clean evaluation ISOs.

## Defensive Tools (defensive only, all official)

| Tool | Purpose | Official source |
|---|---|---|
| Sysmon (Sysinternals) | Deep endpoint event logging | https://learn.microsoft.com/sysinternals/downloads/sysmon |
| SwiftOnSecurity Sysmon config | Field-tested Sysmon baseline config (open source, MIT, no extra terms) | https://github.com/SwiftOnSecurity/sysmon-config — take `sysmonconfig-export.xml` |
| Wazuh (manager + agent) | Open-source SIEM/XDR for central detection and alerting | https://wazuh.com ; Windows agent: https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-windows.html |
| Sigma CLI | Converts generic detection rules → SIEM queries | https://github.com/SigmaHQ/sigma-cli (install the pinned stack with `pip install --require-hashes -r config/sigma-requirements.txt`; `Setup-RuleEngines.ps1` does this) |
| Sigma rule repository (optional reference) | Community open-source detection rules | https://github.com/SigmaHQ/sigma |
| YARA | File/memory signature matching | https://github.com/VirusTotal/yara/releases (take the Windows `yara-x.y.z-win64.zip` for the version pinned in `config/versions.psd1`) |
| Python 3 | Runs sigma-cli | https://www.python.org/downloads/windows/ |

> WEF (Windows Event Forwarding) is built into Windows; nothing to download.

## Two Ways to Get Files into the Isolated VMs (after going offline)

1. **Copy-VMFile (recommended, no network needed)**: the VMs already have Guest Service Interface enabled by `03-New-LabVMs.ps1`:
   ```powershell
   Copy-VMFile -Name CSL-Client01 -SourcePath <repo>\04-validation-lab\downloads\tools\Sysmon64.exe `
       -DestinationPath C:\CafeSec\Sysmon64.exe -CreateFullPath -FileSource Host
   ```
   > Keep host-side tools in the project's `downloads\tools\` (see step B in the README); `-DestinationPath` is where the file lands inside the VM.
   (Windows guests only; for Linux use option 2)
2. **Mount a data ISO**: pack the tools into an ISO, attach it to the VM with `Add-VMDvdDrive`, and copy from the disc inside the VM.
   On Windows the ISO can be built with `oscdimg` (Windows ADK) or third-party tools.
