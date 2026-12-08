#
# CafeSec Lab - central configuration (single source of truth)
# ------------------------------------------------------------------
# Every script reads its settings from here. Edit this one file to adjust the whole environment.
# Usage: $cfg = Import-PowerShellDataFile .\config\lab.psd1
#
@{
    # ---- Project paths ----
    Paths = @{
        VmRoot   = 'E:\CafeSec-Lab\VMs'      # Drive for the virtual disks (VHDX) -> E: (independent of where the repo lives)
        IsoRoot  = 'E:\CafeSec-Lab\ISO'      # Put the installation images you downloaded here
        ProjectRoot = ''                     # Informational only: this module lives in <repo>\04-validation-lab\; scripts locate files relative to $PSScriptRoot
    }

    # ---- Seams with the main repo (paths relative to the module root 04-validation-lab\) ----
    # This lab is the repo's validation range: it consumes the detection rules from 01, deploys the integrity monitor from 02, and produces lab evidence.
    Repo = @{
        DetectionSigma  = '..\01-hardening-checklist\detection\sigma'   # Source of truth for the rules (not copied)
        DetectionYara   = '..\01-hardening-checklist\detection\yara'
        IntegrityMonitor= '..\02-integrity-monitor'                      # Source of the Python integrity-monitor tool
        HardeningChecklist = '..\01-hardening-checklist\checklist'       # Baseline items such as NI-xx
    }

    # ---- Isolated network ----
    Network = @{
        SwitchName = 'CafeSec-Isolated'      # Name of the Hyper-V private switch
        SwitchType = 'Private'               # Private = VMs reach each other; the host and the internet are unreachable
        Subnet     = '10.10.10.0/24'
        Prefix     = 24
        Mask       = '255.255.255.0'
        # No gateway and no DNS inside the isolated network (on purpose). If VMs need to reach each other by host name,
        # hard-code the names in each VM's hosts file, or run dnsmasq on Ubuntu (optional).
        Gateway    = ''                      # Empty = no default gateway = no way out
    }

    # ---- Domain (required for WEF over Kerberos; see docs\03-domain-and-wef.md) ----
    Domain = @{
        Enabled = $true                      # Domain mode: source-initiated WEF cannot use Kerberos in a workgroup, so we build a domain
        Fqdn    = 'cafesec.lab'              # Internal-only domain that does not collide with any real domain
        Netbios = 'CAFESEC'
        DcVm    = 'CSL-Server'               # VM acting as the domain controller (also the WEF collector)
        DcIp    = '10.10.10.20'              # DC = internal AD DNS (no forwarders, no root hints, still fully air-gapped)
        DcFqdn  = 'CSL-Server.cafesec.lab'   # Kerberos/WEF use this FQDN; a bare IP does not work
        Members = @('CSL-Client01', 'CSL-Client02')  # Clients joined to the domain; Ubuntu (CSL-Wazuh) is not joined
    }

    # ---- Virtual machine inventory ----
    # Role: WazuhSIEM | MgmtServer | Client
    # Gen 2 = UEFI/Secure Boot; Linux uses the MicrosoftUEFICertificateAuthority template
    VMs = @(
        @{
            Name        = 'CSL-Wazuh'
            Role        = 'WazuhSIEM'
            OS          = 'Ubuntu Server 24.04 LTS'
            MemoryGB    = 8
            CPU         = 4
            DiskGB      = 100
            IP          = '10.10.10.10'
            Generation  = 2
            SecureBoot  = 'Linux'             # Uses the MS UEFI CA template
            IsoFile     = 'ubuntu-24.04-live-server-amd64.iso'
        },
        @{
            Name        = 'CSL-Server'
            Role        = 'MgmtServer'         # Management/billing node + WEF collector
            OS          = 'Windows Server 2022 (Eval)'
            MemoryGB    = 8
            CPU         = 4
            DiskGB      = 80
            IP          = '10.10.10.20'
            Generation  = 2
            SecureBoot  = 'Windows'
            IsoFile     = 'windows-server-2022-eval.iso'
        },
        @{
            Name        = 'CSL-Client01'
            Role        = 'Client'
            OS          = 'Windows 11 Enterprise (Eval)'
            MemoryGB    = 4
            CPU         = 2
            DiskGB      = 60
            IP          = '10.10.10.31'
            Generation  = 2
            SecureBoot  = 'Windows'
            IsoFile     = 'windows-11-enterprise-eval.iso'
        },
        @{
            Name        = 'CSL-Client02'
            Role        = 'Client'
            OS          = 'Windows 11 Enterprise (Eval)'
            MemoryGB    = 4
            CPU         = 2
            DiskGB      = 60
            IP          = '10.10.10.32'
            Generation  = 2
            SecureBoot  = 'Windows'
            IsoFile     = 'windows-11-enterprise-eval.iso'
        }
    )

    # ---- Resource check (64 GB host) ----
    # Total VM memory: 8+8+4+4 = 24 GB -> leaves ~40 GB for the host, safe
    # Total vCPU:      4+4+2+2 = 12 / 32 logical cores -> plenty

    # ---- Defensive stack versions and sources (see docs\downloads.md) ----
    Defense = @{
        SysmonConfigUrl = 'https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml'
        WazuhVersion    = '4.x'
    }
}
