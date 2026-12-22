---
id: rb-ransomware-006
title: SOC Runbook — Ransomware & System Recovery Inhibition Containment
version: "1.1.0"
category: malware
severity: critical
platforms:
  - windows
  - linux
mitre_techniques:
  - T1486
  - T1490
  - T1053.005
tags:
  - ransomware
  - shadow_copies
  - impact
---

## Triage and Blast-Radius Identification
Validate indicators of rapid file encryption (`T1486`) or shadow copy deletion (`vssadmin delete shadows`, `wbadmin`, `bcdedit`, `T1490`). Identify patient-zero host, compromised privileged credentials, and active SMB/RDP lateral movement paths.

## Containment (Human Approval Required)
1. **Aggressive EDR Containment**: Isolate all impacted endpoints and suspend compromised Domain Admin / deployment service accounts immediately upon SOC Lead approval.
2. **Protect Immutable Backups**: Verify offline/immutable backup vaults are air-gapped and restrict backup administration interfaces.
3. **Segment Critical Subnets**: Temporarily restrict east-west SMB (TCP/445) and WinRM traffic between workstation VLANs and server subnets. Rollback: restore firewall policies progressively after eradication.

## Eradication and Recovery
Engage Incident Response lead, rebuild encrypted systems strictly from verified clean OS images and clean pre-compromise backups, rotate KRBTGT twice if Active Directory was impacted, and conduct post-incident detection engineering.
