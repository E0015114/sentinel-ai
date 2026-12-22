---
id: rb-lsass-cred-dump-004
title: SOC Runbook — LSASS Memory Credential Dumping Response
version: "1.1.0"
category: credential_access
severity: critical
platforms:
  - windows
mitre_techniques:
  - T1003.001
  - T1078
tags:
  - lsass
  - credential_dumping
  - mimikatz
---

## Triage and Forensic Preservation
Review Sysmon Event ID 10 (`ProcessAccess` targeting `lsass.exe`), process creation (`procdump.exe`, `comsvcs.dll MiniDump`, `mimikatz`), and recent interactive logons on the host to enumerate every credential potentially resident in LSASS memory at the time of access.

## Containment (Human Approval Required)
1. **Immediate Host Isolation**: Isolate the affected Windows endpoint via EDR containment pending analyst approval. Rollback: release containment only after full rebuild or forensic clearance.
2. **Force Credential Reset for Logged-On Users**: Reset passwords and revoke active sessions for all accounts with active logon sessions on the compromised host—prioritizing Tier 0 / Domain Admin accounts.
3. **Block Lateral Movement**: Monitor SMB (`T1021.002`) and RDP (`T1021.001`) authentications originating from the exposed accounts across the fleet.

## Eradication and Hardening
Enable Windows Defender Credential Guard and configure LSASS Protected Process Light (`RunAsPPL`, MITRE M1043). Re-image endpoints where confirmed credential dumping succeeded.
