# Local YARA overlay (lab-only)

The **source of truth** for the rules is the repo's [`../../../01-hardening-checklist/detection/yara`](../../../01-hardening-checklist/detection/yara).
`scripts\analysis\Invoke-RuleValidation.ps1` (compile check) and `scripts\analysis\Invoke-YaraScan.ps1` (live scan)
can both point there; the rules are **not copied**.

This directory holds only **lab-specific** temporary or experimental YARA rules. Submit production rules to `01-hardening-checklist/detection/yara`.
