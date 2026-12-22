---
id: DEMO-INC-2025-002
title: "[SYNTHETIC DEMO] Domain Controller Kerberoasting and Brute Force Escalation"
version: "1.0.0"
is_synthetic: true
data_origin: synthetic_demo
category: credential_access
severity: critical
verdict: true_positive
platforms:
  - windows
mitre_techniques:
  - T1558.003
  - T1110
cves:
  - CVE-2023-23397
tags:
  - synthetic_demo
  - kerberoasting
  - domain_controller
---

## Synthetic Demo Case Summary
**Notice:** This record is a **synthetic demonstration case** created for SentinelAI POC evaluation and does **not** represent a real historical incident in any organization.

In this simulated scenario, failed authentication spikes against a crown-jewel Domain Controller coincided with `rubeus.exe kerberoast` execution and alert references to `CVE-2023-23397` (CISA KEV Outlook NTLM leak).

## Reference Investigation Takeaways
- Crown-jewel Domain Controller criticality + active CISA KEV reference (`CVE-2023-23397`) elevated priority to Critical.
- Containment avoided blindly isolating the Domain Controller (which would cause an outage) and instead targeted the compromised initiating host, disabled the abused backup admin account, rotated targeted SPN service account credentials, and blocked outbound TCP/445 SMB.
