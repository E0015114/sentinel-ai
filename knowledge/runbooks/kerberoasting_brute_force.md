---
id: rb-kerberoasting-bruteforce-003
title: SOC Runbook — Kerberoasting & Domain Controller Brute Force
version: "1.3.0"
category: credential_access
severity: critical
platforms:
  - windows
mitre_techniques:
  - T1558.003
  - T1110
  - T1078
tags:
  - kerberoasting
  - active_directory
  - domain_controller
  - rubeus
---

## Triage and Scope Assessment
Correlate Windows Security Event ID 4769 (Kerberos TGS requests using RC4 encryption `0x17`), Event ID 4625 (failed logons), and endpoint process telemetry (`rubeus.exe`, `Invoke-Kerberoast`) targeting Domain Controllers (`dc*`) or privileged backup accounts. Check whether any associated KEV vulnerability (such as `CVE-2023-23397` or `CVE-2020-1472`) was also leveraged for initial credential capture.

## Containment (Human Approval Required)
1. **Isolate Source Endpoint (Never Blindly Isolate Domain Controller)**: Isolate the compromised workstation or jump host running Kerberoasting tooling; for Domain Controllers, restrict untrusted network ingress and escalate immediately to Identity Engineering / SOC Lead.
2. **Disable or Restrict Targeted Account**: Temporarily disable or reset credentials for compromised initiating accounts and revoke active Kerberos tickets. Rollback: re-enable account after password rotation and owner confirmation.
3. **Rotate Exposed Service Account Passwords**: Rotate passwords twice (if KRBTGT impacted) or immediately rotate passwords of all SPN service accounts requested during the Kerberoasting burst.

## Eradication and Hardening
Migrate legacy SPN service accounts to Group Managed Service Accounts (gMSA), disable RC4 Kerberos ticket encryption in favor of AES256, block outbound SMB TCP/445 from workstations, and review Domain Controller patch compliance.
