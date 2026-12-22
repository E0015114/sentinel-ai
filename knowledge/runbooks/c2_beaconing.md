---
id: rb-c2-beaconing-001
title: SOC Runbook — Command and Control (C2) Beaconing Response
version: "1.2.0"
category: c2_beaconing
severity: high
platforms:
  - windows
  - linux
  - network
mitre_techniques:
  - T1071.001
  - T1059.001
  - T1105
  - T1041
tags:
  - c2
  - beaconing
  - edr_isolation
---

## Triage and Validation
Verify outbound beacon periodicity, destination TLS SNI/JA3 fingerprint, and initiating process lineage in EDR and proxy logs. Confirm whether the initiating process is a non-browser interpreter (`powershell.exe`, `pwsh`, `rundll32.exe`) spawned by Office or a suspicious parent.

## Containment (Human Approval Required)
1. **Endpoint Network Isolation**: Isolate the affected workstation or server via EDR network containment while preserving volatile memory and forensic collection channels. Rollback: lift EDR isolation after eradication sign-off.
2. **Egress Block**: Stage firewall/proxy/DNS sinkhole block rules for confirmed malicious external C2 IPs and domains after Tier 2 / SOC Lead approval. Rollback: remove custom block-list entry if later reclassified as false positive.
3. **Session & Token Revocation**: Revoke active Kerberos TGTs and cloud identity refresh tokens for the affected user account.

## Eradication and Recovery
Inspect scheduled tasks (`T1053.005`), Registry Run keys (`T1547.001`), WMI subscriptions, and recently dropped binaries in `%APPDATA%` / `%TEMP%`. Re-image hosts where kernel or SYSTEM-level compromise cannot be ruled out.
