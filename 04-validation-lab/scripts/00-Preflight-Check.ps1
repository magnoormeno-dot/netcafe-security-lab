#requires -Version 5.1
<#
.SYNOPSIS
  CafeSec Lab preflight: confirm the host meets the build requirements before you start. Read-only; changes nothing.
.NOTES
  Most checks run without administrator rights; querying the Hyper-V feature state needs administrator.
#>
[CmdletBinding()]
param()
. "$PSScriptRoot\lib\Common.ps1"

$cfg = Get-LabConfig
Write-Step "CafeSec Lab preflight check"

# 1. Operating system / edition
# Decide by EditionID (independent of the UI language), not Caption: on a Chinese system the Caption says "专业版", not "Pro",
# so Caption -match 'Pro' would misjudge a Chinese machine as Home. Home editions have an EditionID starting with Core.
$os = Get-CimInstance Win32_OperatingSystem
$edition = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name EditionID -ErrorAction SilentlyContinue).EditionID
Write-Host "OS          : $($os.Caption) [$edition] (Build $($os.BuildNumber), $($os.OSArchitecture))"
if ($edition -and -not (Test-IsHomeEdition -EditionId $edition)) { Write-Ok "Windows edition supports Hyper-V (EditionID=$edition)" }
elseif (Test-IsHomeEdition -EditionId $edition) { Write-Fail "Home edition ($edition) does not include Hyper-V. Pro/Enterprise/Education/Server is required." }
else { Write-Warn2 "Could not read EditionID; skipping the edition check (Caption: $($os.Caption))." }

# 2. Memory
$ramGB = [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory/1GB,1)
Write-Host "RAM         : $ramGB GB"
$needGB = ($cfg.VMs.MemoryGB | Measure-Object -Sum).Sum
if ($ramGB -ge ($needGB + 8)) { Write-Ok "Enough memory: VMs need ${needGB}GB, host headroom >= 8GB" }
else { Write-Warn2 "Memory is tight: VMs need ${needGB}GB, total memory ${ramGB}GB" }

# 3. CPU virtualization
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$hvPresent = (Get-CimInstance Win32_ComputerSystem).HypervisorPresent
Write-Host "CPU         : $($cpu.Name) ($($cpu.NumberOfLogicalProcessors) logical cores)"
Write-Host "HypervisorPresent      : $hvPresent"
Write-Host "VirtFirmwareEnabled    : $($cpu.VirtualizationFirmwareEnabled)"
if ($hvPresent) {
    Write-Ok "A hypervisor is already running -> VT-x must be enabled in BIOS (no need to enter BIOS)"
} elseif ($cpu.VirtualizationFirmwareEnabled) {
    Write-Ok "VT-x is enabled in firmware"
} else {
    Write-Fail "VT-x does not seem to be enabled. Enable Intel VT-x in BIOS/UEFI and try again."
}

# 4. Disk space (check the VM storage drive)
$vmDrive = (Split-Path -Qualifier $cfg.Paths.VmRoot)   # for example 'E:'
$disk = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$vmDrive'"
if ($disk) {
    $freeGB = [math]::Round($disk.FreeSpace/1GB,1)
    $needDisk = ($cfg.VMs.DiskGB | Measure-Object -Sum).Sum
    Write-Host "VM drive    : $vmDrive free $freeGB GB (dynamic disks can grow to ${needDisk}GB in total)"
    if ($freeGB -ge 200) { Write-Ok "Enough disk space (>=200GB)" }
    else { Write-Warn2 "Less than 200GB free; watch dynamic disk growth" }
} else {
    Write-Fail "Drive $vmDrive not found; check Paths.VmRoot in config\lab.psd1"
}

# 5. Is the Hyper-V feature enabled (needs administrator)
if (Test-IsAdmin) {
    $hv = Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All -ErrorAction SilentlyContinue
    if ($hv) {
        Write-Host "Hyper-V feature : $($hv.State)"
        if ($hv.State -eq 'Enabled') { Write-Ok "Hyper-V is enabled" }
        else { Write-Warn2 "Hyper-V is not enabled -> run 01-Enable-HyperV.ps1" }
    }
} else {
    Write-Warn2 "Not running as administrator; skipping the Hyper-V feature check (non-blocking)"
}

# 6. Are the ISOs in place
Write-Step "Installation image (ISO) check"
foreach ($vm in $cfg.VMs) {
    $isoPath = Join-Path $cfg.Paths.IsoRoot $vm.IsoFile
    if (Test-Path $isoPath) { Write-Ok "$($vm.Name): found $($vm.IsoFile)" }
    else { Write-Warn2 "$($vm.Name): missing $($vm.IsoFile)  (put it in $($cfg.Paths.IsoRoot); download links in docs\downloads.md)" }
}

Write-Step "Preflight complete"
Write-Host "Fix any FAIL first; a WARN is usually a reminder (such as an ISO not downloaded yet). Next: 01-Enable-HyperV.ps1" -ForegroundColor Gray
