#requires -Version 5.1
<#
.SYNOPSIS
  Create the 4 Gen2 virtual machines from config\lab.psd1, all attached to the isolated private switch.
.DESCRIPTION
  Creates: dynamic VHDX, the specified memory/vCPU, a connection to the CafeSec-Isolated switch, and the mounted install ISO.
  Linux (Ubuntu) uses the MicrosoftUEFICertificateAuthority Secure Boot template;
  Windows uses the default MicrosoftWindows template.
  Idempotent: an existing VM with the same name is skipped (your installed system is never overwritten).
.PARAMETER WhatIf
  Only print the actions that would run; create nothing.
#>
[CmdletBinding(SupportsShouldProcess)]
param()
. "$PSScriptRoot\lib\Common.ps1"
Assert-Admin
$cfg = Get-LabConfig

# Make sure the storage directories exist
foreach ($p in @($cfg.Paths.VmRoot, $cfg.Paths.IsoRoot)) {
    if (-not (Test-Path $p)) { New-Item -ItemType Directory -Path $p -Force | Out-Null; Write-Ok "Created directory $p" }
}

$switch = Get-VMSwitch -Name $cfg.Network.SwitchName -ErrorAction SilentlyContinue
if (-not $switch) { Write-Fail "Isolated switch '$($cfg.Network.SwitchName)' does not exist. Run 02-New-IsolatedSwitch.ps1 first"; return }

foreach ($vm in $cfg.VMs) {
    Write-Step "VM: $($vm.Name)  [$($vm.Role)]  $($vm.OS)"

    if (Get-VM -Name $vm.Name -ErrorAction SilentlyContinue) {
        Write-Warn2 "VM '$($vm.Name)' already exists; skipping."
        continue
    }

    $vmDir   = Join-Path $cfg.Paths.VmRoot $vm.Name
    $vhdPath = Join-Path $vmDir "$($vm.Name).vhdx"
    $isoPath = Join-Path $cfg.Paths.IsoRoot $vm.IsoFile

    if ($PSCmdlet.ShouldProcess($vm.Name, "Create Gen$($vm.Generation) VM, memory $($vm.MemoryGB)GB, $($vm.CPU) vCPU, disk $($vm.DiskGB)GB dynamic")) {

        New-VM -Name $vm.Name -Generation $vm.Generation `
               -MemoryStartupBytes ($vm.MemoryGB * 1GB) `
               -NewVHDPath $vhdPath -NewVHDSizeBytes ($vm.DiskGB * 1GB) `
               -SwitchName $cfg.Network.SwitchName -Path $cfg.Paths.VmRoot | Out-Null

        Set-VMProcessor   -VMName $vm.Name -Count $vm.CPU
        # Fixed memory (stable and predictable for a lab; adjust yourself if you need dynamic memory)
        Set-VMMemory      -VMName $vm.Name -DynamicMemoryEnabled $false -StartupBytes ($vm.MemoryGB * 1GB)

        # Secure Boot template
        if ($vm.SecureBoot -eq 'Linux') {
            Set-VMFirmware -VMName $vm.Name -EnableSecureBoot On -SecureBootTemplate MicrosoftUEFICertificateAuthority
        } else {
            Set-VMFirmware -VMName $vm.Name -EnableSecureBoot On
        }

        # vTPM: Windows 11 setup requires TPM 2.0, and a Gen2 VM has [no] TPM by default, so it must be enabled explicitly,
        # or both Win11 clients get stuck at "This PC can't run Windows 11" and cannot install.
        # Order matters: Set-VMKeyProtector (local key protector) first, then Enable-VMTPM; the reverse fails.
        # A standalone host (no HGS/domain) can use the local key protector; a Win11/Server 2022 host generates the needed certificates itself.
        if ($vm.Generation -eq 2 -and $vm.SecureBoot -eq 'Windows') {
            Set-VMKeyProtector -VMName $vm.Name -NewLocalKeyProtector
            Enable-VMTPM       -VMName $vm.Name
            Write-Ok "$($vm.Name): vTPM enabled (required to install Win11)"
        }

        # Always add a DVD drive and make it the first boot device; the image can be mounted now or later by hand.
        # (An empty VHDX cannot boot and Gen2 has no legacy BIOS fallback. If the boot entry were set only when an ISO exists,
        #  the "create the VM first, mount the image later" path would not boot for lack of a boot entry.)
        Add-VMDvdDrive -VMName $vm.Name
        $dvd = Get-VMDvdDrive -VMName $vm.Name
        Set-VMFirmware -VMName $vm.Name -FirstBootDevice $dvd
        if (Test-Path $isoPath) {
            Set-VMDvdDrive -VMName $vm.Name -Path $isoPath
            Write-Ok "Mounted the install image and made it the first boot device: $($vm.IsoFile)"
        } else {
            Write-Warn2 "ISO not found: $isoPath. The VM is created and the DVD drive is the first boot device; later just run Set-VMDvdDrive -VMName $($vm.Name) -Path <iso> and start it."
        }

        # Enable Guest Service Interface: lets Copy-VMFile inject files while isolated (no network needed)
        Enable-VMIntegrationService -VMName $vm.Name -Name 'Guest Service Interface' -ErrorAction SilentlyContinue

        Write-Ok "$($vm.Name) created -> planned static IP $($vm.IP)/$($cfg.Network.Prefix)"
    }
}

Write-Step "All VMs processed"
Get-VM | Where-Object Name -like 'CSL-*' |
    Format-Table Name, State, ProcessorCount, @{n='MemGB';e={[math]::Round($_.MemoryStartup/1GB,0)}}, @{n='Switch';e={(Get-VMNetworkAdapter $_.Name).SwitchName}} -AutoSize

Write-Host "Tip: the VM NICs are now attached to the isolated switch. After installing each OS, run guest\Set-StaticIP.ps1 inside every VM to set 10.10.10.x." -ForegroundColor Gray
Write-Host "Important: for installing the OS and defensive tools, see the [two-phase build] section in docs\02-network-isolation.md." -ForegroundColor Yellow
