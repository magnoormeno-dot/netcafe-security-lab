# 05 — Unattended OS Provisioning

Turns the "create an empty VM → install the OS" stage from **manual clicking** into **reproducible template-driven installation**, narrowing the assessment's gap that "everything after the empty VM is manual".

> **Status: ◐ templates + a tested ISO builder; the installation itself still needs its first real-machine verification.**
> The ISO builder `New-UnattendIso.ps1` (which reuses the IMAPI2 core of `New-PayloadIso.ps1`) is tested by Pester to produce a non-empty ISO;
> but whether the answer files really drive a complete installation depends on checking the list below during your **first real build** (the Windows image index, the Ubuntu password hash, etc. depend on the image/site and cannot be proven without building a VM).

---

## Components

| Path | Purpose |
|---|---|
| `config/unattend/windows/autounattend-template.xml` | Windows (UEFI/GPT, Gen2) answer file template, with `{{HOSTNAME}}`/`{{IMAGE_NAME}}`/`{{ADMIN_USER}}`/`{{ADMIN_PASSWORD}}`/`{{TIMEZONE}}` placeholders |
| `config/unattend/ubuntu/user-data` `meta-data` | Ubuntu 24.04 cloud-init NoCloud (subiquity autoinstall) seed |
| [`../scripts/New-UnattendIso.ps1`](../scripts/New-UnattendIso.ps1) | Renders the templates → calls `New-PayloadIso.ps1` to build the seed ISO (no administrator needed) |

## Usage (Phase 1, temporarily online)

```powershell
cd 04-validation-lab\scripts
# Ubuntu (CSL-Wazuh): first replace the password hash in config/unattend/ubuntu/user-data with the output of
#   openssl passwd -6 '<your password>'  , then:
.\New-UnattendIso.ps1 -Os Ubuntu -Hostname csl-wazuh

# Windows (CSL-Server as the example): -ImageName must match the edition name in your eval ISO
#   (check with: Get-WindowsImage -ImagePath <mounted drive>\sources\install.wim)
.\New-UnattendIso.ps1 -Os Windows -Hostname CSL-Server -ImageName 'Windows Server 2022 SERVERSTANDARD'
.\New-UnattendIso.ps1 -Os Windows -Hostname CSL-Client01 -ImageName 'Windows 11 Enterprise Evaluation'
```

Then attach the OS install ISO together with the seed ISO to the VM and boot it:
```powershell
# OS install disc (primary) + answer seed disc (secondary, picked up automatically by Setup/subiquity)
Set-VMDvdDrive  -VMName CSL-Server -Path E:\CafeSec-Lab\ISO\windows-server-2022-eval.iso
Add-VMDvdDrive  -VMName CSL-Server -Path E:\CafeSec-Lab\ISO\unattend-windows-CSL-Server.iso
Start-VM        -Name  CSL-Server
```

> **Safety boundary**: the seed ISO contains only answer files (plain text/XML), with no tools and no network activity; installation happens on the Phase 1 temporarily online network, and afterwards the main flow switches back to isolated (`Switch-LabNetwork.ps1 -Phase Isolated`). The lab admin password is a throwaway credential for the isolated lab; in production or any real environment, replace it and pass it as a SecureString (`-AdminPassword`).

## First Real-Machine Verification Checklist (moves the status from ◐ to ✅)

- [ ] **Windows image index**: `-ImageName` exactly matches the edition name in the eval ISO's `install.wim` (`Get-WindowsImage`).
- [ ] **Windows disk layout**: the template assumes a single GPT disk (EFI 260MB + MSR 128MB + primary partition); adjust it if your VHDX/firmware differs.
- [ ] **Ubuntu password hash**: the placeholder hash in `user-data` has been replaced with a real `openssl passwd -6` value (the placeholder is deliberately invalid and makes the install fail).
- [ ] **Ubuntu network during install**: uses DHCP (Phase 1 NAT); the isolated static IP (10.10.10.10/24, no gateway) is applied by netplan in Phase 2.
- [ ] After one full install, record that run's `-ImageName` / hash / time zone in the notes of `config\versions.psd1` so it can be reproduced.

Once the above is done and one real run has succeeded, this flow can be marked ✅, and the manual installation steps of the related "single-host demo" items in `COVERAGE.md` can be replaced with this automation.

## Related
- [`downloads.md`](downloads.md) — ISO/tool sources; [`00-overview.md`](00-overview.md) — topology; [`../README.md`](../README.md) — the main A–G flow.
- [`../scripts/New-PayloadIso.ps1`](../scripts/New-PayloadIso.ps1) — the reused IMAPI2 ISO builder (also used to inject tools into air-gapped VMs).
