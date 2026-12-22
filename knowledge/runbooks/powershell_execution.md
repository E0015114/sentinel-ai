---
id: rb-powershell-exec-002
title: SOC Runbook — Suspicious Encoded PowerShell & Download Cradle
version: "1.1.0"
category: malware
severity: high
platforms:
  - windows
  - linux
mitre_techniques:
  - T1059.001
  - T1027
  - T1105
  - T1204.002
tags:
  - powershell
  - encoded_command
  - script_block_logging
---

## Triage and Evidence Collection
Retrieve PowerShell Script Block Logging (Windows Event ID 4104) and Process Creation telemetry (Event ID 4688 / Sysmon Event ID 1) to inspect the decoded Base64 script payload safely offline (never execute decoded scripts). Check parent process lineage (`winword.exe`, `excel.exe`, `bash`, `w3wp.exe`) and any downloaded stage-2 binary hash.

## Containment (Human Approval Required)
1. **Isolate Affected Endpoint**: Place the endpoint in EDR network containment to stop stage-2 payload retrieval or follow-on C2 callbacks. Rollback: release EDR containment once host is verified clean.
2. **Quarantine Dropped Payloads**: Quarantine identified malicious script files and stage-2 binaries across fleet via EDR hash ban pending SOC Lead review.
3. **Credential Hygiene**: Reset passwords and revoke tokens for any user or service account (`svc_*`) executing the suspicious script.

## Eradication and Hardening
Enforce PowerShell Constrained Language Mode (M1045), require code signing for administrative scripts, enable Attack Surface Reduction (ASR) rules blocking Office child processes, and hunt fleet-wide for matching command-line flags (`-enc`, `-w hidden`, `Invoke-WebRequest`).
