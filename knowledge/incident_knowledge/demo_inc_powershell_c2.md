---
id: DEMO-INC-2025-001
title: "[SYNTHETIC DEMO] Encoded PowerShell C2 Beaconing from Workstation"
version: "1.0.0"
is_synthetic: true
data_origin: synthetic_demo
category: c2_beaconing
severity: high
verdict: true_positive
platforms:
  - windows
mitre_techniques:
  - T1059.001
  - T1027
  - T1071.001
  - T1204.002
cves: []
tags:
  - synthetic_demo
  - powershell
  - c2
---

## Synthetic Demo Case Summary
**Notice:** This record is a **synthetic demonstration case** created for SentinelAI POC evaluation and does **not** represent a real historical incident in any organization.

In this simulated scenario, a standard Windows workstation spawned `powershell.exe -nop -w hidden -enc` from `winword.exe` followed by periodic outbound HTTPS beacons to an external malicious IP.

## Reference Investigation Takeaways
- Parent-child lineage (`winword.exe -> powershell.exe`) combined with `-enc` and `-w hidden` flags strongly corroborated malicious execution (`T1059.001`, `T1027`, `T1204.002`).
- Exact C2 IP/domain reputation was confirmed exclusively via Threat Intelligence MCP enrichment (never via vector search).
- Effective human-approved containment paired EDR host isolation with user token revocation and scheduled-task persistence hunting.
