# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- **Integrity monitor no longer passes when it cannot check.** `scan` reported `"changes": 0` and
  exited 0 when the baseline store had been deleted, and `verify` printed "All baseline versions
  verified" for a missing store or when run without a key. `scan` and `monitor --once` now exit
  non-zero and raise a critical alert when the baseline is missing, unreadable, fails verification,
  or is signed but no HMAC key was supplied; a long-running `monitor` raises the alert and keeps its
  other checks running. `verify` requires `--hmac-key-file` and fails on an empty store. An empty
  HMAC key file is rejected.
- **Configuration sections are now read.** Only `targets`, `algorithms`, and `excludes` were used;
  `alerting`, `process_monitor`, and `event_analyzer` were ignored without notice, so the configured
  alert file was never written and the process hash-drift check could not be enabled from the CLI.
  Unknown keys are logged as `config_key_ignored`. See `02-integrity-monitor/config/README.md`.
- **A failed alert delivery no longer loses alerts.** An alert was recorded for deduplication before
  it was sent, and a webhook error aborted the run. Delivery failures now raise
  `AlertDeliveryError`, the alert is echoed to stderr and retried, the remaining alerts are still
  sent, and the run exits non-zero. Webhook errors no longer include the webhook URL.
- **Windows event reading no longer skips or repeats events.** Each poll re-read the newest 200
  records per channel. The reader now keeps a per-channel bookmark (optionally persisted with
  `--event-state-file` / `event_analyzer.state_file`), returns only newer records, detects a cleared
  log, and logs `event_log_gap` when records were lost. Bookmarks are saved only after every alert
  of the run was delivered, so a run whose alerts failed reads the same events again next time.
  Failed-logon bursts are still detected when they straddle two polls, including separate
  `monitor --once` runs, because recent failed logons are kept in the same state file. Single
  failed logons and bursts are deduplicated per host (bursts per user and source), so a
  password-guessing run produces one alert per window instead of one per attempt. Channels the
  legacy API cannot read are skipped with a warning instead of silently reading the Application log.
- **A backend error of any kind no longer stops the run.** Unexpected exceptions from an alert
  backend are treated like delivery failures, and the webhook renders values that plain JSON
  cannot encode (paths, timestamps) as text, as the alert file does.
- **`anomalous_registry_modification.yml` now matches autorun and AppLocker changes.** The rule
  required a key path and a value name from one shared list, so `Run`/`RunOnce` and `SrpV2` entries,
  whose value names are arbitrary, never matched. Keys are now paired with their own value names,
  matched exactly so that `DelayedAutostart` or `DhcpNameServer` do not fire the rule.
  The approved-account filter matches exactly instead of by substring. `verify` names unsigned
  versions as such, so a baseline created without a key is not mistaken for tampering. The live-fire evidence in
  `docs/cvp/live-fire-evidence.md` predates this change; its `VenueBilling\UpdateUrl` stimulus still
  matches the rule, but the run has not been repeated.
- **Rule validation installs the pinned Sigma and YARA versions again.** CI and
  `Setup-RuleEngines.ps1` installed the newest sigma-cli and ran `sigma plugin install opensearch`,
  which has failed since pySigma 2.0: sigma-cli 4.x requires it, but `pySigma-backend-opensearch`
  2.0.3 still requires pySigma below 2.0. Both now install from the hash-pinned
  `04-validation-lab/config/sigma-requirements.txt` (sigma-cli 3.0.2, pySigma 1.3.3, both backends
  2.0.3), the stack behind the committed evidence. Every dependency in the lock is held at its
  2026-06-04 version, because pyparsing 3.3.3 makes pySigma 1.3.3 fail on every rule. A failed
  conversion now reports sigma-cli's last output line instead of its progress message, so the
  report shows the actual error. CI downloads YARA 4.5.5 instead of the latest
  release and checks the zip and `yara64.exe` against `config/versions.psd1`, which now records the
  zip hash. The weekly scheduled run still takes the newest compatible Sigma stack and the latest
  YARA, so upstream drift shows up there instead of on pull requests.

### Changed
- `--alert-file` and `--webhook-url` can be used together; previously the webhook silently won.
- `baseline list` prints a `signature=` column (`valid`, `invalid`, `unsigned`, `unverifiable`).
- The example configs no longer list `Microsoft-Windows-PowerShell/Operational`, which the event
  reader cannot read.
- `04-validation-lab` is now in English: the README, docs, configs, script comments, and script
  messages. Only comments and strings changed; no script logic did. The scripts still match the
  Chinese Windows "already a member" message when adding NETWORK SERVICE to Event Log Readers.
  `docs/06-build-walkthrough.md` is now the English walkthrough and keeps the M2 install gotchas
  section that the old English copy lacked; `docs/06-build-walkthrough.en.md` is removed.

## [0.2.0] - 2026-06-04

Maturity pass on the `04-validation-lab` testbed: from "well-engineered but never run /
never tested" to **tested, automated, and producing real evidence** — culminating in a first
end-to-end **live-fire** run in a fully built, air-gapped lab.

### Added
- **Live-fire detection evidence** (`docs/cvp/live-fire-evidence.md`): in a running,
  network-isolated `cafesec.lab` (domain controller + Sysmon on three Windows VMs + Windows Event
  Forwarding), all three Sigma rules were **lit 3/3** by *benign, reversible, lab-owned* stimuli
  that target non-existent dummy objects — each captured with a timestamp and the verbatim event
  field (Sysmon EID 1 / System 7045 / Security 4657), plus a cross-host WEF forwarding proof
  (events reaching the central collector). `COVERAGE.md` is annotated with the run. This is the
  live-fire counterpart to the offline 6/6 convert/compile evidence; synthetic / benign /
  lab-owned, not field-validated, with a human reviewer gate.
- **Resumable M0->M4 build walkthrough** (`docs/06-build-walkthrough.md` + `.en.md`): a linear,
  copy-paste path from "not built" to live-fire evidence, with real install gotchas captured
  (Win11 vTPM `0xC000A002` key-protector reset, Ubuntu Gen2 Secure Boot template, native-command
  stderr under PowerShell Direct).
- **Defensive validation runbook** (`04-validation-lab/docs/04-defensive-validation-runbook.md`):
  nine benign-only test cases (3 Sigma rules, 3 YARA rules, integrity-monitor baseline/scan/verify,
  Sysmon/WEF/Wazuh telemetry path, lab isolation) with stimulus / expected telemetry / expected alert /
  evidence / FP-handling / rollback / safety-boundary, plus CVP wording and a reviewer gate.
- **Pester v5 test suite** (`04-validation-lab/tests/`, 58 tests, 100% `LabLogic` coverage): pure
  decision logic, config loading, the CVP evidence pipeline, and Reset-Lab safety wiring.
- **`scripts/lib/LabLogic.psm1`**: extracted, unit-testable pure logic — isolation route-leak filter,
  Hyper-V reboot gate, two-phase switch resolver, locale-safe Home-edition check, drive-root resolver,
  reset allowlist + switch-removal guard, artifact checksum, and version-manifest loader.
- **Reproducibility**: `config/versions.psd1` pinned-version + checksum manifest (SHA256 now filled
  from official first-download for Sysmon 15.20, the SwiftOnSecurity config at a reviewed commit, the
  Wazuh agent 4.9.2, and the three evaluation ISOs), verified at deploy time via
  `Test-LabArtifactChecksum`; plus drive-root override / auto-relocation (`CAFESEC_VMROOT` /
  `CAFESEC_ISOROOT`) so the lab no longer hard-codes `E:`.
- **Unattended provisioning** (`config/unattend/`, `scripts/New-UnattendIso.ps1`,
  `docs/05-unattended-provisioning.md`): Windows autounattend + Ubuntu cloud-init templates and a
  Pester-tested seed-ISO builder (reuses the IMAPI2 `New-PayloadIso` core) to automate Phase-1 OS
  install instead of manual clicking.
- **CI expansion** (`Validation Lab CI`): Pester job, ShellCheck job, and an offline rule-validation
  job (Sigma convert + YARA compile) that gates on any rule failure and regenerates the CVP evidence;
  plus a weekly scheduled health sweep to catch toolchain drift.
- **CVP evidence safety boundary** and a STUB "do not cite" banner, emitted by the generator and kept
  byte-identical in the committed file.
- Governance: `VERSION`, this `CHANGELOG.md`, and `.github/CODEOWNERS`.

### Fixed
- **`Invoke-RuleValidation.ps1` Sigma conversion** (rules previously failed to convert): the current
  pySigma OpenSearch backend target is `opensearch_lucene` (the old `opensearch` name was removed) and
  the `ecs_windows` pipeline needs `--disable-pipeline-check`; success is now judged by exit code, since
  sigma-cli writes progress to stderr and made `$?` unreliable. All six detection rules now convert/
  compile cleanly — the first real, all-pass lab evidence.
- **`Reset-Lab.ps1`**: switch removal is guarded by the unit-tested `Test-LabSwitchRemovable` allowlist
  and wrapped in try/catch, matching the resilient per-item teardown used for VMs and VHDX.
- **`04-Verify-Isolation.ps1`**: the layer-3 reachability probe read the VM IP with
  `Select-Object -ExpandProperty` (which throws on the hashtable config and silently fell back to a
  hard-coded default); it now projects the value with member access so the check uses the real IP.
- **`Setup-RuleEngines.ps1`**: the Sigma backend install no longer gates on `$?` (which `sigma plugin
  install` flips via stderr), matching the `Invoke-RuleValidation.ps1` fix — a clean install is no
  longer mis-reported as failed.

### Changed
- Cross-linked the runbook from `README`, `COVERAGE.md`, and `docs/00-overview.md`; documented the
  corrected `sigma convert` invocation in the README and `Setup-RuleEngines.ps1`.
- CI `ShellCheck` job gates on `--severity=warning` so intentional/benign info-level notes in the
  bash helpers don't fail the build (real warnings/errors still do).

## [0.1.1] - 2026-05-30

### Added
- Validation-lab scaffolding, detection rules (Sigma/YARA), the integrity monitor, and supporting
  docs. See git history prior to CHANGELOG adoption for detail.

## [0.1.0] - 2026-05-20

### Added
- Initial public scaffold of the CafeSec Lab repository.

[0.2.0]: https://github.com/magnoormeno-dot/netcafe-security-lab/releases/tag/v0.2.0
[0.1.1]: https://github.com/magnoormeno-dot/netcafe-security-lab/releases/tag/v0.1.1
[0.1.0]: https://github.com/magnoormeno-dot/netcafe-security-lab/releases/tag/v0.1.0
