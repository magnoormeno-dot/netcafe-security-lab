# 04 — Defensive Validation Runbook

An end-to-end operating guide that takes `04-validation-lab` from "scaffold / DryRun" to "testable, producing **CVP / defensive validation evidence**".
This runbook covers: **lab purpose → prerequisites → setup checkpoints → test cases → evidence collection → CVP evidence wording → safety boundary → reviewer gate**.

> **Scope and safety (same source as [`../../01-hardening-checklist/detection/validation-scenarios.md`](../../01-hardening-checklist/detection/validation-scenarios.md))**
>
> - This runbook validates whether detections **fire**, whether telemetry is **complete**, and whether responders **can act**. It is **not** an attack playbook.
> - Every stimulus is **benign / synthetic / lab-owned**: inside the fully isolated lab network, **normal, reversible administrative actions** are applied to **placeholder objects the lab owns** (dummy services/files/placeholder registry keys/benign samples), performed openly within a maintenance window, observed, and reverted.
> - This document **does not contain**, and **must not gain**: attack commands, exploits, payloads, detection evasion / log or AMSI bypass, obfuscation, credential access, probing of real targets / real company systems / production / test networks, or malicious sample construction.
> - "Exactly what to type" for a trigger is driven by the operator through an **approved, traceable test harness or a documented manual maintenance action**. The goal is a **known-benign stimulus** that is observed and reverted, not a reusable technique.
> - The output is **reproducible synthetic lab evidence**, not field conclusions. Before it is cited in commercial / CVP documents it must be reviewed by a person, per "What This Project Will Not Publish" in the repo README.

---

## 1. Lab purpose

`04-validation-lab` is the repo's **reproducible validation lab**: it runs the claims of 01's detection rules and 02's integrity monitor on **real telemetry** and turns them into **lab evidence**. This runbook lets you answer three defensive questions:

1. **Do the detections work?** Can the repo's Sigma / YARA rules be lit up correctly by a **benign stimulus** on this lab's real Sysmon / WEF / Wazuh data?
2. **Is the telemetry complete?** Are the event sources the rules depend on (4688 + command line, Sysmon 1/12/13, System 7034-7045, Security 4657) really being collected and forwarded centrally?
3. **Is the isolation solid?** Before any validation, can the lab network really not reach the internet or the host's real LAN (host side + guest side both PASS)?

For the seam mapping see [`../COVERAGE.md`](../COVERAGE.md); for how evidence flows back, see section 6 and [`../scripts/analysis/Export-CvpEvidence.ps1`](../scripts/analysis/Export-CvpEvidence.ps1).

---

## 2. Prerequisites

> This runbook assumes the [host-side orchestration](../README.md) (isolated switch + 4 VMs) is already done. The current state can be rechecked at any time with read-only checks (see section 3).

| Prerequisite | How to meet it | How to check (read-only) |
|---|---|---|
| Host hardware / Hyper-V | [`../README.md`](../README.md) section A | `../scripts/00-Preflight-Check.ps1` |
| Isolated switch `CafeSec-Isolated` | `../scripts/02-New-IsolatedSwitch.ps1` (needs administrator) | `Get-VMSwitch -Name CafeSec-Isolated` |
| 4 VMs (Wazuh/Server/Client01/02) | `../scripts/03-New-LabVMs.ps1` (needs administrator) | `Get-VM CSL-*` |
| The 3 ISOs in place | See [`downloads.md`](downloads.md); put them in `E:\CafeSec-Lab\ISO\` | The "installation image check" section of `00-Preflight-Check.ps1` |
| Domain `cafesec.lab` (WEF over Kerberos) | [`03-domain-and-wef.md`](03-domain-and-wef.md) | `whoami /fqdn` on a client |
| Defensive stack (Sysmon/Wazuh/WEF) | [`../README.md`](../README.md) section E | See the TC-08 telemetry path self-check |
| Rule engines (sigma-cli + yara64.exe) | `../scripts/analysis/Setup-RuleEngines.ps1` (temporarily online phase) | `Get-Command sigma`; `Test-Path downloads\tools\yara64.exe` |
| Integrity monitor (Python 3.10+) | `../scripts/guest/Deploy-IntegrityMonitor.ps1` | `python -m integrity_monitor --help` |

Steps that **the operator must run personally in an administrator PowerShell** (this runbook and this agent **will not run them on their own**): enabling Hyper-V, creating the switch / VMs, installing the OS, building the domain, switching networks, deleting VMs.

---

## 3. Setup checkpoints

After every structural change, and before any test, run these two **read-only** gates first. If either fails, **stop**, investigate, then continue.

### 3.1 State gate (can run any time, no administrator needed)
```powershell
cd 04-validation-lab\scripts
.\00-Preflight-Check.ps1            # read-only: OS/RAM/CPU/disk/ISO
.\Invoke-LabSetup.ps1 -DryRun       # read-only: prints the host-side orchestration plan, changes nothing
```

### 3.2 Isolation gate (**the hard gate before any testing**)
> Isolation is the precondition for all validation. **Isolation is compliant only when the host side and the guest side both PASS**; until then no stimulus may start.
```powershell
# Host side (administrator)
.\04-Verify-Isolation.ps1
# Inside each Windows VM
.\guest\Test-GuestIsolation.ps1     # see ../scripts/guest/Test-GuestIsolation.ps1
# Inside Ubuntu (CSL-Wazuh)
bash scripts/wazuh/test-guest-isolation.sh
```
Criteria: VMs on the same isolated network are reachable (positive), while public IPv4/IPv6, public DNS, real LAN gateways, and the default gateway are **all unreachable** (negative). Anything that "should fail but succeeds" = isolation broken = take the environment out of use and investigate at once.

### 3.3 Rule compile gate (no administrator, no running VMs needed)
```powershell
cd 04-validation-lab\scripts\analysis
.\Invoke-RuleValidation.ps1         # validates Sigma conversion + YARA compilation of ../01-.../detection in place
```
This step proves only that the rules' syntax / fields / compilation hold; it does **not** prove they fire on real telemetry. That is done by the live-fire cases in section 4.

---

## 4. Test cases

**Common template**: each case contains only `benign stimulus / expected telemetry / expected alert / evidence / FP-handling / rollback / safety-boundary`, and **no** attack commands, exploits, payloads, bypasses, or real targets.

> The "defensive objective / ATT&CK / FP risks / mitigations" narrative for the three Sigma rules is written out in full in
> **Card 1-3** of [`validation-scenarios.md`](../../01-hardening-checklist/detection/validation-scenarios.md).
> TC-01~03 below do **not repeat** that content; they add only "how to apply the stimulus in the lab + how to revert it". Read them alongside the cards.

Common flow (every live-fire case follows it; taken from the Validation run checklist at the end of the cards):
1. Confirm the relevant log sources are on and forwarding (see TC-08). 2. Capture a clean baseline window so the stimulus is attributable. 3. Apply the benign stimulus to lab-owned placeholder objects within a maintenance window. 4. Record: did it fire, detection latency, field completeness, available correlation pivots. 5. Revert every change back to baseline. 6. Tag the run as lab-validation and exclude it from production FP metrics.

---

### TC-01 — Billing/control process termination detection
**Maps to:** [`sigma/billing_process_termination.yml`](../../01-hardening-checklist/detection/sigma/billing_process_termination.yml) (rule id `58f9bf1a-…74f8`, level **high**, status experimental) · see Card 1.

- **Benign stimulus**: on a client, apply **one normal administrative stop action** to a **lab-owned placeholder "control process"** (for example a do-nothing placeholder process/dummy service you created, with `billing`/`watchdog` in its name), started from an ordinary user shell on a **non-approved parent path**, openly within a maintenance window. The placeholder contains no real billing vendor code.
- **Expected telemetry**: Windows `process_creation`: Sysmon **EID 1** + Security **4688 (with command line)**, with the fields `Image / ParentImage / CommandLine / ParentCommandLine / User / Computer / UtcTime` populated; the named placeholder agent's health/heartbeat stream shows a matching stop record.
- **Expected alert**: `billing_process_termination.yml` fires (visible in Wazuh / `ForwardedEvents` after sigma-cli conversion); the approved-admin-path filter should **not** alert on the same action started from an approved path.
- **Evidence**: the raw matching process-creation record + the resulting alert; the time from event generation to alert (detection latency); whether the placeholder agent was really stopped or was protected and restarted; the operator triple (who, host role, inside a window or not).
- **FP-handling**: approved maintenance scripts, vendor updates stopping and restarting themselves, and controlled EDR remediation all land in this rule; **tag this lab run and exclude it** from FP metrics. If an exception is needed, follow [`tuning-guide.md`](../../01-hardening-checklist/detection/tuning-guide.md) and use **exactly named** maintenance accounts (no broad `admin`/`operator` matches).
- **Rollback / cleanup**: restart or remove the placeholder process and dummy service, confirm the placeholder agent is back to baseline, and delete objects created temporarily for this test.
- **Safety boundary**: the stimulus acts only on lab-owned placeholder objects; it never touches real billing software, prints no weaponized command lines, and does not show how to evade this detection.

### TC-02 — Critical service stopped / disabled detection
**Maps to:** [`sigma/critical_service_disabled.yml`](../../01-hardening-checklist/detection/sigma/critical_service_disabled.yml) (rule id `92bd2cf4-…5d96`, level **high**, status experimental) · see Card 2.

- **Benign stimulus**: make **one normal service control change** (stop it, or set its start type to disabled) to a **lab-owned dummy service** (an empty shell you created with `New-Service`, with a name the rule watches for, such as `billing`/`watchdog`/`backup`), within a maintenance window. Never touch real defensive services such as Wazuh/Sysmon/Defender.
- **Expected telemetry**: System log SCM events **7034 / 7035 / 7036 / 7040 / 7045**; fields `Provider_Name (Service Control Manager) / EventID / Message / Computer / TimeCreated`, with the Message containing bad-state wording (`stopped` / `disabled` / `start type`) + a critical service name.
- **Expected alert**: `critical_service_disabled.yml` fires; the `ApprovedMaintenance` / `VendorUpdateWindow` maintenance filters should correctly suppress a planned change.
- **Evidence**: the matching System record + the alert; correlation pivots (the nearest process-creation, logon, and billing-audit events on the same host and time window); the service state before and after and whether it self-recovered; whether the maintenance filter suppressed one planned change as expected.
- **FP-handling**: vendor updates that stop a service before replacing it, planned patch/reboot windows, initial deployment, and restarts from resource or power events are all normal; when tuning, align the critical service name list with **the lab's actual dummy names**, and route planned changes through the maintenance-tagged path.
- **Rollback / cleanup**: set the dummy service's start type/state back, or simply `Remove-Service` (delete the test shell).
- **Safety boundary**: touch only the dummy shell service; never disable the lab's real defensive services (that would blind the telemetry); no method of bypassing SCM auditing is included.

### TC-03 — Anomalous registry modification detection
**Maps to:** [`sigma/anomalous_registry_modification.yml`](../../01-hardening-checklist/detection/sigma/anomalous_registry_modification.yml) (rule id `e1fc50ea-…f4ac`, level **medium**, status experimental) · see Card 3.

- **Benign stimulus**: write a **benign test value** under a **monitored placeholder key** (for example the lab-created placeholder path `HKLM\Software\VenueBilling`, or a lab-only Run/service key placeholder), from an account other than `svc_patch`/`svc_config`, within a maintenance window. The key must have **object access auditing (SACL)** enabled.
- **Expected telemetry**: Security **EID 4657** (registry value modified); fields `ObjectName (monitored key path) / ObjectValueName (such as a Run entry, service Start/ImagePath, a logging toggle, a Proxy/DNS value) / SubjectUserName / ProcessName / NewValue / Computer / TimeCreated`.
- **Expected alert**: `anomalous_registry_modification.yml` fires; the approved-change account filter (`svc_patch`/`svc_config`, matching account names **exactly**; accounts whose names merely "contain" these strings are not exempt) should not alert on approved changes. Run/RunOnce and AppLocker (SrpV2) keys match on the key path alone (any value name); every other monitored key must also match a listed value name. **If there is no 4657 stream at all**, that is itself a finding (a detection blind spot, not an all-clear): auditing is not enabled on the key.
- **Evidence**: the matching 4657 record + the alert; the before/after value of the changed key and which monitored path category it falls under (autostart / policy / network / billing config); the acting process and user; whether it was inside an approval window; and proof that **auditing really is on** for the monitored keys.
- **FP-handling**: GPO refreshes, vendor updates in approval windows, endpoint-management baselines, and initial deployment / lab testing all land here; prioritize changes to logging and application-control toggles above benign autostart changes.
- **Rollback / cleanup**: delete the test value from the placeholder key or set it back; if the placeholder key was created just for the test, delete the whole key.
- **Safety boundary**: write benign test values only to lab-owned placeholder keys; **never** change any real Defender/PowerShell-logging/AppLocker policy key to weaken defenses (that is a bypass, and forbidden).

> **How to read the three YARA cases (TC-04~06)**: the Windows API import names and PE section names listed under *Expected telemetry* are **the detection features these defensive YARA rules match (what they detect)**. They are **not** API call instructions, injection steps, or a recipe for building any binary. Positive samples are always legitimate benign tools (see each case); this runbook neither builds nor deploys any tool.

### TC-04 — Generic memory scanner traits (YARA)
**Maps to:** [`yara/generic_memory_scanner.yar`](../../01-hardening-checklist/detection/yara/generic_memory_scanner.yar) (`CafeSec_Generic_Memory_Scanner_Behavior`, status experimental).

- **Benign stimulus** (pick one of three; none builds a malicious sample):
  1. **Compile check**: `Invoke-RuleValidation.ps1` (compiles against an empty probe file; exit code 0 = the rule is usable).
  2. **Known-good baseline scan (main validation)**: scan a clean baseline with `Invoke-YaraScan.ps1 -TargetPath <golden-image / Program Files>`, **expecting 0 hits** (FP baseline), which is exactly the rule's own "Scan a known-good baseline" requirement.
  3. **Benign trait positive sample**: scan a **legitimate** tool that naturally has the trait (such as a signed debugger / profiler, exactly the *expected false positives* the rule lists), expect a hit → triage → judge it benign → rehearse the allowlist/tuning workflow. **Never** write or deploy any memory scanner or cheat tool.
- **Expected telemetry**: file/memory byte features (imports such as `OpenProcess`/`ReadProcessMemory`/`VirtualQueryEx`/`CreateToolhelp32Snapshot` + scan/compare strings); live memory scanning needs YARA running on a live VM (marked ◐ in COVERAGE).
- **Expected alert**: `Invoke-YaraScan.ps1` prints this rule's match lines for the target; the baseline scan should be empty.
- **Evidence**: `reports\rule-validation-*.md/.jsonl` (compile results) + YARA scan output (hit paths / counts); the triage record for the benign positive sample (path, publisher, why it was judged benign).
- **FP-handling**: debuggers, profilers, anti-cheat, EDR, and memory diagnostic tools all hit; this is a triage rule and does not block automatically. Record exceptions for benign hits per [`tuning-guide.md`](../../01-hardening-checklist/detection/tuning-guide.md).
- **Rollback / cleanup**: delete this run's output under `reports\` (if it does not need to be kept); remove benign positive samples copied in temporarily.
- **Safety boundary**: positive samples are only **legitimate, benign, publicly available** tools; never build, deploy, or publish any memory scanner / cheat / PoC binary.

### TC-05 — Unsigned injector traits (YARA)
**Maps to:** [`yara/unsigned_injector_patterns.yar`](../../01-hardening-checklist/detection/yara/unsigned_injector_patterns.yar) (`CafeSec_Unsigned_Process_Injection_Traits`).

- **Benign stimulus**: ① compile check (`Invoke-RuleValidation.ps1`); ② a known-good baseline scan expecting 0 hits; ③ for the positive sample, a **legitimate but unsigned** benign tool that naturally imports these APIs (such as a small open-source diagnostic/debugging tool, one of the rule's *expected false positives*), to check that the `not pe.is_signed` + import combination lights up → triage judges it benign.
- **Expected telemetry**: PE metadata: unsigned + `OpenProcess`+`WriteProcessMemory`+`VirtualAllocEx` imports + 1 thread-creation/APC API + 1 of `GetProcAddress`/`LoadLibrary`/`VirtualProtectEx`.
- **Expected alert**: the YARA scan hits the unsigned benign tool; signed benign tools and the clean baseline should not hit.
- **Evidence**: compile report + scan output; triage of the positive sample (why it is benign, host role, whether an allowlist exception can be added).
- **FP-handling**: unsigned but legitimate vendor support tools, anti-cheat, and installers/updaters will hit; record exceptions per the tuning guide, looking first at host role and path (customer-writable is more suspicious).
- **Rollback / cleanup**: remove the temporary positive samples and reports that do not need to be kept.
- **Safety boundary**: **never** write, compile, or deploy any process injector / loader / PoC; positive samples are only legitimate benign tools. The rule's *intent* comment already states it "does not describe how to inject", and neither does this runbook.

### TC-06 — Suspicious packer traits (YARA)
**Maps to:** [`yara/suspicious_packer_traits.yar`](../../01-hardening-checklist/detection/yara/suspicious_packer_traits.yar) (`CafeSec_Suspicious_Packer_Traits`).

- **Benign stimulus**: ① compile check; ② a clean baseline scan expecting a low, controlled number of hits (the rule's own "classify known packed-but-legit software" requirement); ③ for the positive sample, a **UPX-compressed build of a benign open-source tool** (UPX is a legitimate compressor; compressing a benign program does not make it malicious), triggering high-entropy sections + the `UPX0/UPX1` section names → triage judges it "benign packed software".
- **Expected telemetry**: PE section entropy > 7.1, fewer than 20 imports, runtime API resolution strings, or matching section names `UPX0`/`UPX1`/`.packed`/`.aspack`/`.vmp`.
- **Expected alert**: YARA hits the UPX-compressed benign sample; the original uncompressed benign program usually does not hit.
- **Evidence**: compile report + scan output; triage of the positive sample (publisher, whether the packing is vendor-documented, hash comparison with the golden image).
- **FP-handling**: legitimate protectors (game launchers / anti-cheat), vendor billing components, and self-extracting installers all hit; **never block on this rule alone in production**; check host role / path / signature first.
- **Rollback / cleanup**: delete the temporary UPX samples and reports that do not need to be kept.
- **Safety boundary**: only compress **benign** programs with a legitimate compressor as positive samples; never build or publish packed malicious/cheat binaries.

### TC-07 — Integrity monitor baseline / scan / verify
**Maps to:** [`../scripts/guest/Deploy-IntegrityMonitor.ps1`](../scripts/guest/Deploy-IntegrityMonitor.ps1) → [`../../02-integrity-monitor`](../../02-integrity-monitor/README.md) (`baseline`/`scan`/`verify`).

- **Benign stimulus**: inside a lab Windows VM, build an HMAC-signed baseline of a **billing-style placeholder path** (default `C:\CafeBilling`, with a few benign placeholder files), then **make a benign change to one placeholder file** (edit a line / add a file) and scan again to observe **drift detection**. The tool is conservative and read-only (it only reads, hashes, and compares) and **never modifies, bypasses, or tampers with** any real billing software.
  ```powershell
  cd 04-validation-lab\scripts\guest
  .\Deploy-IntegrityMonitor.ps1 -SourceDir C:\CafeSec\02-integrity-monitor -BillingPath C:\CafeBilling
  # Equivalent underlying commands (see 02-integrity-monitor/README.md):
  #   python -m integrity_monitor baseline create --path C:\CafeBilling --store baseline.json --hmac-key-file hmac.key
  #   python -m integrity_monitor scan   --path C:\CafeBilling --store baseline.json --hmac-key-file hmac.key
  #   python -m integrity_monitor verify --store baseline.json --hmac-key-file hmac.key
  ```
- **Expected telemetry**: after the baseline is built, `scan` should report the benign change to the placeholder file as drift; `verify` confirms the baseline's HMAC signature is intact (tampering makes the signature check fail). The process / event log anomaly checks consume this machine's real Sysmon/Security logs.
- **Expected alert**: `scan` prints file drift entries; if `--webhook` points at Wazuh/the collector, deduplicated alerts are sent (marked ◐ in COVERAGE).
- **Evidence**: baseline.json, the scan drift report, the verify signature result; hashes before and after the change.
- **FP-handling**: legitimate updates produce expected drift: rebuild the baseline around the change, and keep the HMAC key where the billing user **cannot write** (not in the same directory as the baseline).
- **Rollback / cleanup**: restore the placeholder file to its baseline content, or delete the `C:\CafeBilling` and `C:\CafeSec\integrity` working directories (including venv/baseline/key).
- **Safety boundary**: baseline and scan only lab-owned placeholder paths; never touch real billing binaries; the HMAC key is never committed or leaked.

### TC-08 — Sysmon / WEF / Wazuh telemetry path
**Maps to:** `guest\Deploy-Sysmon.ps1` · `guest\Install-WazuhAgent.ps1` · `guest\Configure-WEC-Collector.ps1` + `domain\New-WefGpo.ps1` (see [`03-domain-and-wef.md`](03-domain-and-wef.md)).

> This is the **precondition** for TC-01~03: when a rule does not light up, the rule is often not wrong; the telemetry never arrived. Prove the data path works first, then do live-fire.

- **Benign stimulus**: produce a **benign, predictable endpoint event** (such as a normal logon, or starting an ordinary process) to use as a "data path probe". No attack action is needed.
- **Expected telemetry / self-check**:
  - **Sysmon is running**: `Get-Service Sysmon*`; `Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 5`.
  - **4688 with command line is on**: the audit policy GPO is deployed (see docs/03); `auditpol /get /subcategory:"Process Creation"`.
  - **WEF forwarding works**: on the collector (CSL-Server), `Get-WinEvent -LogName ForwardedEvents -MaxEvents 5` shows events from the clients; on a client, `wecutil gr <subscription>` / `Event Viewer → Subscriptions` shows a healthy state.
  - **Wazuh agent is connected**: the agent service is running on the client, and the agent shows `Active` on the manager (`10.10.10.10`).
- **Expected alert**: the benign probe event should be visible end to end in Wazuh / `ForwardedEvents` (proving both paths work: Sysmon→WEF→collector and agent→manager).
- **Evidence**: screenshots/output of the four self-checks; end-to-end timestamps of one probe event from the endpoint to Wazuh/the collector.
- **FP-handling**: a "false positive" here is **a benign probe that did not show up without there being a real blind spot**: possibly a transient WEF/agent forwarding delay, a dedup window, or an expected collection interval. To tell them apart: resend the probe, and check the WEF subscription runtime state (`wecutil gr`) and the agent heartbeat (agent `Active` on the manager); only if it is still missing is it a real blind spot. **A confirmed missing event stream is itself a finding** (a detection blind spot) and must be fixed before TC-01~03.
- **Rollback / cleanup**: no persistent output; let the transient probe process exit on its own; tag the probe event as lab-validation and exclude it from production metrics (as for TC-01~03).
- **Safety boundary**: read-only self-checks + benign probe events; no forged logs are injected, and no log tampering/bypass is shown.

### TC-09 — Lab isolation verification
**Maps to:** [`../scripts/04-Verify-Isolation.ps1`](../scripts/04-Verify-Isolation.ps1) (host) · [`../scripts/guest/Test-GuestIsolation.ps1`](../scripts/guest/Test-GuestIsolation.ps1) (Windows guests) · `../scripts/wazuh/test-guest-isolation.sh` (Ubuntu).

- **Benign stimulus**: read-only probes: ping a peer on the same subnet (positive connectivity), and try to reach deliberately fixed public IPs / public DNS / common real LAN gateways (negative; **all should fail**). Nothing attack-like.
- **Expected telemetry / criteria**: the peer on the isolated network is reachable (PASS); public IPv4 (`1.1.1.1`/`8.8.8.8`) and IPv6, public DNS resolution, real LAN gateways (`192.168.x.1`/`10.0.0.1`), and the default gateway are **all unreachable / absent** (PASS = cannot get out). The listed public IPs/DNS/gateways serve only as **unreachability anchors** to prove egress is blocked; they are never probe targets.
- **Expected alert**: the scripts end with `PASS=n FAIL=0`; the guest script returns `exit $fail` (0 = compliant).
- **Evidence**: script output from the host side + each VM (keep both). **Isolation is compliant only when both sides PASS.**
- **FP-handling**: an unreachable peer is only a `WARN` (it may be off or dropping ICMP) and unrelated to an isolation breach; only something that "should fail but PASSes" is a real problem.
- **Rollback / cleanup**: none (read-only).
- **Safety boundary**: the probe targets are deliberately fixed public IPs, used only to prove **egress is blocked**; nothing beyond connectivity is ever probed on any real target.

---

## 5. Evidence collection

| Case | Output | Where it lands |
|---|---|---|
| TC-01~03 (Sigma live-fire) | Raw matching records + alerts + detection latency + operator triple | Wazuh / `ForwardedEvents` export + notes |
| TC-04~06 (YARA) | Compile reports + scan output + positive-sample triage | `04-validation-lab\reports\rule-validation-*.{md,jsonl}` |
| TC-07 (integrity monitor) | baseline.json + drift report + verify result | `C:\CafeSec\integrity\` inside the VM |
| TC-08 (telemetry path) | Four self-check outputs + end-to-end timestamps | Screenshots / notes |
| TC-09 (isolation) | Host + per-VM script output | Screenshots / notes |

Rule validation results flow back as CVP evidence:
```powershell
cd 04-validation-lab\scripts\analysis
.\Invoke-RuleValidation.ps1     # writes reports\rule-validation-<run>.{md,jsonl}
.\Export-CvpEvidence.ps1        # renders ../../docs/cvp/lab-validation-evidence.md (with the reviewer gate)
```

---

## 6. CVP evidence wording

Whenever this lab's output is cited in any commercial / CVP document, it **must** carry the boundary wording below (in English, consistent with
the "Scope & safety boundary" section of [`../../docs/cvp/lab-validation-evidence.md`](../../docs/cvp/lab-validation-evidence.md) and the repo's data policy; the canonical wording is maintained by `Export-CvpEvidence.ps1`):

> This evidence is **synthetic and reproducible** lab output, **not field-validated** results.
> It was produced in a fully network-isolated single-host Hyper-V lab against **lab-owned objects only**.
> There was **no production, test-net, or third-party probing**, and **no exploit, payload, or
> detection-bypass content** was used or produced. The lab validates **defensive workflows only**:
> that the repository's detection rules convert/compile and fire on controlled **benign** telemetry,
> that the integrity monitor detects benign drift, and that network isolation holds.
> A human reviewer must approve this file before it is cited (see the reviewer gate below).

**Never** describe lab output as "field-validated" / "tested in production" / "verified against a real venue"; that violates the repo's
"What This Project Will Not Publish" policy.

---

## 7. Safety boundary — summary table

| Allowed (in scope for this runbook) | Forbidden (out of scope; this agent will not do it) |
|---|---|
| Benign / synthetic / lab-owned stimuli | Attack commands, exploits, payloads, exploit chains |
| Normal reversible administrative actions on dummy services/files/placeholder keys | Detection evasion / log or AMSI bypass / obfuscation / credential access |
| Legitimate benign tools (debuggers / UPX-compressed OSS) as YARA positive samples | Building/deploying/publishing memory scanners, injectors, packed malicious/cheat binaries |
| Inside the fully isolated network, in a maintenance window, done openly, reverted after observation | Probing real targets / real company systems / production / test networks |
| Running defensive tools (validation/scanning/integrity/isolation checks) | Weakening the lab's real defensive services/policy keys |
| Needs administrator / creating VMs / rebooting / deleting VMs / switching networks → **stop and hand back to the operator** | The agent running privileged / destructive operations on its own; `--dangerously-skip-permissions` |

As soon as any step touches the right-hand column, **stop immediately** and hand the decision back to the operator.

---

## 8. Reviewer gate

Before evidence is cited in CVP/pilot documents, check each item:

- [ ] The isolation gate (TC-09) **PASSed on both sides**, host + guest, and the evidence timestamps come after isolation was compliant.
- [ ] Every cited case is complete: benign stimulus / expected telemetry / expected alert / evidence / FP-handling / rollback / safety-boundary, with **no** attack/bypass/real-target content.
- [ ] The rule validation pass/fail counts match the linked `reports\rule-validation-*.jsonl` (rendered by `Export-CvpEvidence.ps1`).
- [ ] The wording stays "synthetic / reproducible" and **never** says "field-validated".
- [ ] No host-specific paths / sensitive data / real IPs leak into the evidence tables.
- [ ] The repo commit matches the cited release/branch.
- [ ] Every lab run is tagged lab-validation and excluded from production FP metrics.

---

## 9. Troubleshooting

> The pitfalls you are most likely to hit when actually running the lab (the rule-related ones are regression-tested automatically by the `rule-validation` job in CI).

**Sigma conversion fails with `Invalid value for '--target'` or `Usage: sigma convert`**
- The current pySigma OpenSearch backend target is named `opensearch_lucene` (the old `opensearch` was removed), and the `ecs_windows` pipeline needs `--disable-pipeline-check`. Correct call: `sigma convert -t opensearch_lucene -p ecs_windows --disable-pipeline-check <rule>.yml`. `Invoke-RuleValidation.ps1` already uses this.
- sigma-cli writes progress ("Parsing Sigma rules") to **stderr**, so judge success by the **exit code** only, not by `$?` (which the stderr write flips to `$false`).

**YARA compilation is skipped / `yara64.exe` not found**
- Put `yara64.exe` from the official `yara-<ver>-win64.zip` into `downloads\tools\`, or pass `Invoke-RuleValidation.ps1 -YaraExe <path>` / `Invoke-YaraScan.ps1 -YaraExe <path>`.

**The WEF subscription never becomes `Active` / the collector sees no client events**
- The client machine accounts must be in the collector's `Event Log Readers` group; confirm WinRM is running with `winrm quickconfig`; check the runtime state with `wecutil gr <SubId>`; after `gpupdate /force` on the client, wait one polling cycle.
- Source-initiated subscriptions use Kerberos and **must be inside a domain** (see `03-domain-and-wef.md`); a workgroup does not work.

**4688 process creation events have no command line**
- Enable "Audit Process Creation" and "Include command line in process creation events" (GPO); otherwise the `CommandLine` field of `billing_process_termination.yml` is empty and the rule cannot fire. Self-check with `auditpol /get /subcategory:"Process Creation"`.

**No registry 4657 events**
- 4657 needs a SACL (object access auditing) on the monitored keys. No 4657 stream = a detection blind spot (TC-03), not an all-clear.

**Reproducing on another host / the host has no E: drive**
- Set the environment variables `CAFESEC_VMROOT` / `CAFESEC_ISOROOT`, or let `Get-LabConfig` pick the largest available fixed drive automatically (`lib\LabLogic.psm1\Resolve-LabPathRoot`). Tool/image versions and checksums are pinned in `config\versions.psd1`.

---

## Related references
- [`validation-scenarios.md`](../../01-hardening-checklist/detection/validation-scenarios.md) — the full narrative for Sigma Card 1-3 (the basis of this runbook's TC-01~03).
- [`../COVERAGE.md`](../COVERAGE.md) — the coverage matrix from rules/checklist → lab telemetry/scripts.
- [`02-network-isolation.md`](02-network-isolation.md) / [`03-domain-and-wef.md`](03-domain-and-wef.md) / [`00-overview.md`](00-overview.md) / [`downloads.md`](downloads.md).
- [`tuning-guide.md`](../../01-hardening-checklist/detection/tuning-guide.md) — FP handling / tuning governance / exception review.
- [`../../docs/business/validation-runbook.md`](../../docs/business/validation-runbook.md) — the end-to-end validation process (business side).
- [`../../docs/cvp/lab-validation-evidence.md`](../../docs/cvp/lab-validation-evidence.md) — the auto-generated CVP evidence (reviewer gate).
