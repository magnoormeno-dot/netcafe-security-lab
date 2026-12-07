# Local Sigma overlay (lab-only)

The **source of truth** for the rules is the repo's [`../../../01-hardening-checklist/detection/sigma`](../../../01-hardening-checklist/detection/sigma).
`scripts\analysis\Invoke-RuleValidation.ps1` consumes the rules there directly and **does not copy** them.

This directory holds only **lab-specific** temporary or experimental Sigma rules (for example a draft written to reproduce a local behaviour).
Do not copy repo rules here; submit production rules to `01-hardening-checklist/detection/sigma`.
