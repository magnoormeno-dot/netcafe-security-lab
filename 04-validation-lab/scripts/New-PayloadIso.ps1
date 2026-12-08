#requires -Version 5.1
<#
.SYNOPSIS
  Packs a [folder of already-downloaded tools] into a .iso data-disc image,
  so that in Phase 2 (offline/isolated) it can be mounted into an air-gapped VM with Add-VMDvdDrive,
  getting defensive tools into the VM without any network. A defensive tool only; it makes no network activity.

.DESCRIPTION
  Design points (filling the gap left at lines 39-40 of docs\downloads.md, which only mentioned oscdimg):
    * No dependency on the Windows ADK / oscdimg; neither may be installed on this host.
    * Uses only the IMAPI2 COM components [built into] Windows:
        - IMAPI2FS.MsftFileSystemImage  builds the file-system image (used by this script)
        - (IMAPI2.MsftDiscFormat2Data is for [burning to a physical disc]; this script does not need it,
           because we only write the image to a .iso file and burn nothing)
    * IFileSystemImage->CreateResultImage() returns the result image,
      whose COM IStream (ImageStream) is then copied block by block into the .iso file on disk.
      Because PowerShell cannot work with System.Runtime.InteropServices.ComTypes.IStream directly,
      a tiny inline C# helper (ISOFile) compiled with Add-Type does the IStream -> file copy.
    * ISO9660 + Joliet + UDF file systems are all generated, to support long file names, deep directories, and single files >4GB.

  Fully offline and local: this script opens no network connection, and the output is a static .iso file.
  Typical use: during Phase 1, while temporarily online, download the tools into downloads\tools (or any folder),
  pack them into payload.iso with this script; in Phase 2, offline, mount it into CSL-Client01 with Add-VMDvdDrive
  and copy the tools off the disc inside the VM to install them. This is the general-purpose alternative to Copy-VMFile (Windows guests only),
  and it works for the Linux guest (CSL-Wazuh) too.

.PARAMETER SourceFolder
  Source folder to pack (its [contents] go to the image root). Required.
  For example downloads\tools: the Sysmon64.exe, yara64.exe, wazuh-agent.msi, etc. inside it all go into the ISO.

.PARAMETER IsoPath
  Full path of the output .iso. Optional; defaults to <IsoRoot>\payload.iso (IsoRoot comes from config\lab.psd1).
  A missing parent directory is created; an existing target is overwritten only with -Force.

.PARAMETER VolumeName
  Disc volume label (the drive name shown inside the VM). Optional; defaults to 'CAFESEC_PAYLOAD'.
  ISO9660 volume labels are limited to 32 characters and are normalized to uppercase letters, digits, and underscores.

.PARAMETER Force
  Allow overwriting when the target IsoPath already exists.

.EXAMPLE
  # 1) Pack every tool under downloads\tools into the default <IsoRoot>\payload.iso
  .\New-PayloadIso.ps1 -SourceFolder ..\downloads\tools

.EXAMPLE
  # 2) Set the output path and volume label, and overwrite an existing ISO of the same name
  .\New-PayloadIso.ps1 -SourceFolder E:\CafeSec-Lab\downloads\tools `
      -IsoPath E:\CafeSec-Lab\ISO\payload.iso -VolumeName CAFESEC_TOOLS -Force

.EXAMPLE
  # 3) Once built, on the [host], mount the ISO into the air-gapped client CSL-Client01 (no network needed):
  Add-VMDvdDrive -VMName CSL-Client01 -Path E:\CafeSec-Lab\ISO\payload.iso
  # Inside CSL-Client01 the disc then shows up as a read-only drive (such as D:); copy the tools to C:\CafeSec\.
  # Remove the DVD drive when done (frees it and keeps things clean):
  #   Get-VMDvdDrive -VMName CSL-Client01 | Where-Object Path -eq 'E:\CafeSec-Lab\ISO\payload.iso' | Remove-VMDvdDrive

.NOTES
  A defensive lab tool (CafeSec Lab). Only produces a local static .iso file; no network, no disc burning, never runs the packed content.
  Compatible with Windows PowerShell 5.1. No administrator needed (writing the ISO only needs write access to the output directory).
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [string]$SourceFolder,

    [string]$IsoPath,

    [ValidateNotNullOrEmpty()]
    [string]$VolumeName = 'CAFESEC_PAYLOAD',

    [switch]$Force
)

$ErrorActionPreference = 'Stop'

# Load the project's shared functions (Write-Step/Ok/Warn2/Fail, Get-LabConfig, etc.).
. "$PSScriptRoot\lib\Common.ps1"

# ---------------------------------------------------------------------------
# 0) Normalize parameters and check preconditions
# ---------------------------------------------------------------------------
Write-Step "Offline payload ISO builder (IMAPI2, no ADK/oscdimg needed)"

# The source must exist, be a directory, and be non-empty (an empty ISO is pointless and usually means a wrong path).
$src = (Resolve-Path -LiteralPath $SourceFolder -ErrorAction SilentlyContinue)
if (-not $src) { throw "Source folder does not exist: $SourceFolder" }
$SourceFolder = $src.ProviderPath
if (-not (Test-Path -LiteralPath $SourceFolder -PathType Container)) {
    throw "Source path is not a folder: $SourceFolder (point it at a directory; its contents go to the ISO root)"
}
$items = Get-ChildItem -LiteralPath $SourceFolder -Force -ErrorAction SilentlyContinue
if (-not $items) {
    throw "Source folder is empty: $SourceFolder. There is nothing to pack. Put the tools you want in the VM into that directory first."
}

# Default IsoPath: IsoRoot from config\lab.psd1; if the config cannot be read, fall back to next to the source folder.
if (-not $IsoPath) {
    try {
        $cfg     = Get-LabConfig
        $isoRoot = $cfg.Paths.IsoRoot
    } catch {
        Write-Warn2 "Could not read lab.psd1 ($($_.Exception.Message)); using the source folder's parent directory as the output location."
        $isoRoot = Split-Path -Parent $SourceFolder
    }
    $IsoPath = Join-Path $isoRoot 'payload.iso'
}
# Force the .iso extension so the file is never written without one.
if ([System.IO.Path]::GetExtension($IsoPath) -ne '.iso') { $IsoPath += '.iso' }

# Make sure the output directory exists.
$isoDir = Split-Path -Parent $IsoPath
if ($isoDir -and -not (Test-Path -LiteralPath $isoDir)) {
    New-Item -ItemType Directory -Path $isoDir -Force | Out-Null
    Write-Ok "Created output directory $isoDir"
}

# Overwrite protection.
if (Test-Path -LiteralPath $IsoPath) {
    if (-not $Force) {
        throw "Target already exists: $IsoPath  (add -Force to overwrite, or choose another -IsoPath)"
    }
    Write-Warn2 "Target already exists and will be overwritten (-Force): $IsoPath"
}

# Normalize the volume label: ISO9660 allows only uppercase A-Z/0-9/underscore, length <=32.
$cleanVol = ($VolumeName.ToUpperInvariant() -replace '[^A-Z0-9_]', '_')
if ($cleanVol.Length -gt 32) { $cleanVol = $cleanVol.Substring(0, 32) }
if ($cleanVol -ne $VolumeName) { Write-Warn2 "Volume label normalized to a valid form: '$VolumeName' -> '$cleanVol'" }
$VolumeName = $cleanVol

$sizeMB = [math]::Round((Get-ChildItem -LiteralPath $SourceFolder -Recurse -File -Force -ErrorAction SilentlyContinue |
            Measure-Object -Property Length -Sum).Sum / 1MB, 1)
Write-Host ("  Source : {0}" -f $SourceFolder)        -ForegroundColor Gray
Write-Host ("  Size   : about {0} MB"  -f $sizeMB)    -ForegroundColor Gray
Write-Host ("  Output : {0}" -f $IsoPath)              -ForegroundColor Gray
Write-Host ("  Label  : {0}" -f $VolumeName)           -ForegroundColor Gray

if (-not $PSCmdlet.ShouldProcess($IsoPath, "Pack '$SourceFolder' into an ISO with IMAPI2")) {
    return
}

# ---------------------------------------------------------------------------
# 1) Compile the C# IStream -> file helper (compiled only once)
#    Note: CreateResultImage().ImageStream is a COM IStream that PowerShell cannot iterate directly,
#    so a tiny piece of C# reads it BlockSize at a time and writes it to the target .iso file.
# ---------------------------------------------------------------------------
if (-not ('CafeSec.IsoStreamWriter' -as [type])) {
    Add-Type -CompilerParameters (
        New-Object System.CodeDom.Compiler.CompilerParameters -Property @{
            CompilerOptions = '/unsafe'
        }
    ) -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices.ComTypes;

namespace CafeSec {
    public static class IsoStreamWriter {
        // Copies the COM IStream of the IMAPI2FS result image block by block into the .iso file on disk.
        // stream      : result.ImageStream (unboxed as ComTypes.IStream)
        // blockSize   : result.BlockSize   (usually 2048 bytes / sector)
        // totalBlocks : result.TotalBlocks (total blocks in the image)
        public unsafe static void Create(string path, object stream, int blockSize, int totalBlocks) {
            if (stream == null) { throw new ArgumentNullException("stream"); }
            IStream comStream = stream as IStream;
            if (comStream == null) { throw new InvalidCastException("The object passed in is not a COM IStream."); }

            int bytesRead = 0;
            byte[] buffer  = new byte[blockSize];
            IntPtr pRead   = (IntPtr)(&bytesRead);

            using (FileStream output = File.Open(path, FileMode.Create, FileAccess.Write, FileShare.None)) {
                while (totalBlocks-- > 0) {
                    comStream.Read(buffer, blockSize, pRead);
                    // Short/zero-read guard: a truncated stream must abort rather than write a stale buffer out as data (avoids silently producing a corrupt ISO).
                    if (bytesRead == 0) { break; }
                    output.Write(buffer, 0, bytesRead);
                }
                output.Flush();
            }
        }
    }
}
'@
}

# ---------------------------------------------------------------------------
# 2) Build the file-system image with IMAPI2FS
# ---------------------------------------------------------------------------
$fsi    = $null
$result = $null
try {
    Write-Host "  Initializing IMAPI2FS.MsftFileSystemImage ..." -ForegroundColor Gray
    $fsi = New-Object -ComObject IMAPI2FS.MsftFileSystemImage

    # Choose media defaults: DISK (a file on disk), so no physical disc capacity limit applies.
    # The constant comes from IMAPI_MEDIA_PHYSICAL_TYPE: IMAPI_MEDIA_TYPE_DISK = 0xC = 12.
    $IMAPI_MEDIA_TYPE_DISK = 12
    $fsi.ChooseImageDefaultsForMediaType($IMAPI_MEDIA_TYPE_DISK)

    # FreeMediaBlocks = 0: Microsoft documents 0 as "unlimited blocks", which lifts the disc capacity limit
    # so a tool directory of any size (>CD/DVD) can be packed. Must be set after ChooseImageDefaultsForMediaType.
    # (Older scripts often used -1, but that is undocumented and some Windows versions misread it as a huge positive limit, so 0 is used.)
    try { $fsi.FreeMediaBlocks = 0 } catch { Write-Warn2 "Could not set FreeMediaBlocks=0; keeping the media's default capacity limit." }

    # Generate ISO9660 + Joliet + UDF together:
    #   ISO9660(1) for compatibility; Joliet(2) for long file names; UDF(4) for single files >4GB and deep directories.
    # FsiFileSystems bit flags: ISO9660=1, Joliet=2, UDF=4 -> 7 = all on.
    try {
        $fsi.FileSystemsToCreate = 7
    } catch {
        Write-Warn2 "Could not set FileSystemsToCreate=7; falling back to the system default (usually ISO9660+Joliet)."
    }

    # Volume label (applies to ISO9660).
    $fsi.VolumeName = $VolumeName

    # Put the [contents] of the source folder at the image root:
    # AddTree(sourcePath, bIncludeBaseDirectory=$false) -> adds only the items inside the directory, not the outer directory name.
    Write-Host "  Adding file tree (AddTree)..." -ForegroundColor Gray
    $fsi.Root.AddTree($SourceFolder, $false)

    # Produce the result image (with an ImageStream that can be read out as a stream).
    Write-Host "  Producing result image (CreateResultImage)..." -ForegroundColor Gray
    $result = $fsi.CreateResultImage()

    $blockSize   = [int]$result.BlockSize
    $totalBlocks = [int]$result.TotalBlocks
    if ($totalBlocks -le 0) { throw "The result image has 0 blocks; the source directory may have no usable files." }

    # ---------------------------------------------------------------------------
    # 3) Write the result IStream to the .iso file
    # ---------------------------------------------------------------------------
    Write-Host ("  Writing ISO ({0} blocks x {1} bytes)..." -f $totalBlocks, $blockSize) -ForegroundColor Gray
    [CafeSec.IsoStreamWriter]::Create($IsoPath, $result.ImageStream, $blockSize, $totalBlocks)
}
catch {
    Write-Fail "ISO build failed: $($_.Exception.Message)"
    # On failure, clean up any partial file so it is never mounted into a VM by mistake.
    if ($IsoPath -and (Test-Path -LiteralPath $IsoPath)) {
        Remove-Item -LiteralPath $IsoPath -Force -ErrorAction SilentlyContinue
        Write-Warn2 "Deleted the incomplete output file: $IsoPath"
    }
    throw
}
finally {
    # Release the COM objects to avoid leaking handles.
    foreach ($obj in @($result, $fsi)) {
        if ($obj) {
            try { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($obj) } catch { $null = $_ }
        }
    }
    [GC]::Collect(); [GC]::WaitForPendingFinalizers()
}

# ---------------------------------------------------------------------------
# 4) Verify and finish
# ---------------------------------------------------------------------------
if (-not (Test-Path -LiteralPath $IsoPath)) { throw "Build finished but the output file was not found: $IsoPath" }
$out = Get-Item -LiteralPath $IsoPath
if ($out.Length -le 0) {
    Remove-Item -LiteralPath $IsoPath -Force -ErrorAction SilentlyContinue
    throw "The output ISO is 0 bytes and was deleted. Check the contents of the source directory."
}

Write-Ok ("ISO built: {0}  ({1} MB)" -f $IsoPath, [math]::Round($out.Length / 1MB, 1))
Write-Host ""
Write-Host "Next (Phase 2, offline, in a PowerShell on the [host]): mount it into the air-gapped client:" -ForegroundColor Cyan
Write-Host ("  Add-VMDvdDrive -VMName CSL-Client01 -Path '{0}'" -f $IsoPath) -ForegroundColor Gray
Write-Host "  # A read-only disc drive appears inside the VM; copy the tools to C:\CafeSec\ and install them. Remove the DVD drive when done:" -ForegroundColor DarkGray
Write-Host ("  # Get-VMDvdDrive -VMName CSL-Client01 | Where-Object Path -eq '{0}' | Remove-VMDvdDrive" -f $IsoPath) -ForegroundColor DarkGray
Write-Host "Tip: the Linux guest (CSL-Wazuh) can mount this ISO too; Windows guests can also use Copy-VMFile instead (see docs\downloads.md)." -ForegroundColor Gray
