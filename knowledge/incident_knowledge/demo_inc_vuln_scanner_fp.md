---
id: DEMO-INC-2025-003
title: "[SYNTHETIC DEMO] Authorized Vulnerability Scanner Sweep False Positive"
version: "1.0.0"
is_synthetic: true
data_origin: synthetic_demo
category: benign_activity
severity: low
verdict: false_positive
platforms:
  - network
  - windows
  - linux
mitre_techniques: []
cves: []
tags:
  - synthetic_demo
  - allowlist
  - vulnerability_scanner
---

## Synthetic Demo Case Summary
**Notice:** This record is a **synthetic demonstration case** created for SentinelAI POC evaluation and does **not** represent a real historical incident in any organization.

In this simulated false-positive pattern, a scheduled vulnerability scanner on an allowlisted internal IP triggered low-severity reconnaissance alerts with zero privileged-account abuse, zero encoded PowerShell execution, and zero unallowlisted public C2 IOCs.

## Reference Investigation Takeaways
- Safe fast-path closure is only valid when **zero** deterministic high-risk conflict indicators exist (no encoded PowerShell, no Office-to-shell lineage, no privileged account anomaly, no unallowlisted public IOC).
- Whenever a conflict indicator co-occurs with an allowlisted alert title, auto-closure must be blocked for full investigation.
