"""Essential Streamlit AppTest smoke tests for Phase 6 SOC Analyst Interface."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import pytest
from streamlit.testing.v1 import AppTest

from sentinel_ai.ui.api_client import SentinelAPIClient

APP_PATH = Path(__file__).resolve().parents[2] / "src" / "sentinel_ai" / "ui" / "app.py"


def _auth_payload(role: str, principal_id: str) -> dict[str, Any]:
    can_view = role in {"soc_analyst", "soc_lead", "admin"}
    is_lead_or_admin = role in {"soc_lead", "admin"}
    return {
        "principal_id": principal_id,
        "role": role,
        "capabilities": {
            "can_submit_alerts": True,
            "can_view_investigations": can_view,
            "can_approve_standard": can_view,
            "can_approve_critical": is_lead_or_admin,
            "can_verify_audit": is_lead_or_admin,
            "can_view_admin_status": role == "admin",
        },
    }


def _sample_investigation_dict(
    inv_id: str,
    *,
    severity: str = "critical",
    status: str = "awaiting_approval",
    gate_type: str = "verdict",
    approval_id: str | None = None,
    title: str = "Suspicious PowerShell <script>alert(1)</script> Beacon",
) -> dict[str, Any]:
    now = datetime.now(UTC).isoformat()
    alert_id = str(uuid4())
    ap_id = approval_id or str(uuid4())
    return {
        "investigation_id": inv_id,
        "alert_id": alert_id,
        "status": status,
        "verdict": "true_positive",
        "severity": severity,
        "confidence": 0.91,
        "hitl_required": True,
        "active_approval_id": ap_id if status == "awaiting_approval" else None,
        "remediation_approval_status": "pending" if gate_type == "remediation" else "not_required",
        "last_completed_stage": "threat_analysis",
        "interrupt_payload": (
            {
                "investigation_id": inv_id,
                "gate_type": gate_type,
                "approval_id": ap_id,
                "proposed_verdict": "true_positive",
                "proposed_severity": severity,
                "confidence": 0.91,
                "mitre_ids": ["T1059.001"],
                "key_evidence_summary": "Encoded PowerShell targeting C2 host.",
                "supporting_evidence": [],
                "proposed_remediation": (
                    {
                        "containment_steps": [
                            {
                                "priority": 1,
                                "action": "Isolate workstation via EDR (draft)",
                                "target": "[INTERNAL_HOST_1]",
                                "requires_human_approval": True,
                                "rollback_notes": "Lift isolation in EDR console",
                            }
                        ],
                        "eradication_recovery_steps": [],
                        "sigma_rules": [],
                        "escalation_notes": "Escalate to Tier 2.",
                    }
                    if gate_type == "remediation"
                    else None
                ),
                "reason_for_pause": f"Proposed severity is '{severity}'.",
            }
            if status == "awaiting_approval"
            else None
        ),
        "canonical_alert": {
            "alert_id": alert_id,
            "source_system": "canonical",
            "external_alert_id": "CAN-2026-0001",
            "title": title,
            "description": "Outbound C2 beacon detected.",
            "source_severity": severity,
            "alert_timestamp": now,
            "extracted_iocs": [],
            "extracted_cves": [],
            "raw_payload_hash": "a" * 64,
        },
        "ioc_enrichments": [
            {
                "ioc_id": "ioc_ipv4_1",
                "ioc_type": "ipv4",
                "defanged_value": "185[.]220[.]101[.]45",
                "verdict": "malicious",
                "risk_score": 92,
                "provider_hits": [],
                "is_mock": True,
                "cached": False,
                "fetched_at": now,
            }
        ],
        "evidence_items": [
            {
                "evidence_id": "ev_alert_process",
                "category": "alert",
                "source": "canonical",
                "summary": "Encoded powershell.exe spawned by winword.exe",
                "observed_at": now,
                "is_mock": False,
            }
        ],
        "provenance": [
            {
                "server": "sentinel-threat-intel",
                "tool": "lookup_ip",
                "source": "mock_ti",
                "mode": "mock",
                "ok": True,
                "is_mock": True,
                "cached": False,
                "latency_ms": 12,
                "timestamp": now,
            }
        ],
        "retrieved_knowledge": [
            {
                "chunk_id": "mitre_attack:T1059.001:0",
                "collection": "mitre_attack",
                "external_id": "T1059.001",
                "title": "PowerShell",
                "content": "Adversaries may abuse PowerShell commands and scripts.",
                "score": 0.94,
                "source": "mitre_stix_seed",
                "document_version": "v1",
            }
        ],
        "threat_analysis": {
            "verdict": "true_positive",
            "severity": severity,
            "confidence": 0.91,
            "executive_summary": "Confirmed C2 beacon with <script>alert(1)</script> marker.",
            "mitre_mappings": [
                {
                    "technique_id": "T1059.001",
                    "technique_name": "PowerShell",
                    "tactic": "execution",
                    "confidence": 0.91,
                    "evidence_refs": ["ev_alert_process"],
                    "rag_chunk_id": "mitre_attack:T1059.001:0",
                }
            ],
        },
        "budget_usage": {
            "prompt_tokens": 500,
            "completion_tokens": 200,
            "elapsed_ms": 1200,
            "llm_calls": 2,
        },
        "warnings": [],
        "updated_at": now,
    }


def _build_mock_client(
    *,
    role: str = "soc_analyst",
    principal_id: str = "analyst-1",
    inv_id: str | None = None,
    severity: str = "critical",
    gate_type: str = "verdict",
    reject_submit_422: bool = False,
) -> tuple[SentinelAPIClient, str]:
    target_inv = inv_id or str(uuid4())
    ap_id = str(uuid4())
    now = datetime.now(UTC).isoformat()
    inv_dict = _sample_investigation_dict(
        target_inv,
        severity=severity,
        gate_type=gate_type,
        approval_id=ap_id,
    )
    approval_record = {
        "approval_id": ap_id,
        "investigation_id": target_inv,
        "gate_type": gate_type,
        "checkpoint_interrupt_id": "int-1",
        "status": "pending",
        "proposed_payload": inv_dict["interrupt_payload"],
        "previous_state": {},
        "created_at": now,
        "updated_at": now,
    }
    audit_events = [
        {
            "event_id": str(uuid4()),
            "investigation_id": target_inv,
            "seq_id": 1,
            "event_type": "investigation_queued",
            "stage_name": "ingestion",
            "actor_id": principal_id,
            "payload": {"source_system": "canonical", "external_alert_id": "CAN-2026-0001"},
            "prev_hash": "GENESIS",
            "event_hash": "a" * 64,
            "created_at": now,
        },
        {
            "event_id": str(uuid4()),
            "investigation_id": target_inv,
            "seq_id": 2,
            "event_type": "stage_completed",
            "stage_name": "threat_analysis",
            "actor_id": "system",
            "payload": {"verdict": "true_positive", "severity": severity, "rag_chunk_count": 1},
            "prev_hash": "a" * 64,
            "event_hash": "b" * 64,
            "created_at": now,
        },
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/api/v1/health/ready":
            return httpx.Response(200, json={"status": "ready", "database": "ok"})
        if path == "/api/v1/version":
            return httpx.Response(
                200,
                json={
                    "service": "sentinel-ai",
                    "app_version": "0.1.0",
                    "api_version": "v1",
                    "environment": "test",
                    "deployment_mode": "local_lite",
                },
            )
        if path == "/api/v1/auth/me":
            return httpx.Response(200, json=_auth_payload(role, principal_id))
        if path == "/api/v1/investigations":
            return httpx.Response(200, json={"items": [inv_dict], "count": 1})
        if path == f"/api/v1/investigations/{target_inv}":
            return httpx.Response(200, json=inv_dict)
        if path == f"/api/v1/investigations/{target_inv}/audit":
            return httpx.Response(
                200,
                json={"investigation_id": target_inv, "items": audit_events, "count": 2},
            )
        if path == f"/api/v1/investigations/{target_inv}/approvals":
            return httpx.Response(200, json={"items": [approval_record], "count": 1})
        if path == "/api/v1/approvals/pending":
            return httpx.Response(200, json={"items": [approval_record], "count": 1})
        if path == f"/api/v1/admin/audit/verify/{target_inv}":
            return httpx.Response(
                200,
                json={
                    "investigation_id": target_inv,
                    "valid": True,
                    "event_count": 2,
                    "broken_at_seq": None,
                    "reason": None,
                },
            )
        if path == "/api/v1/alerts/samples":
            return httpx.Response(200, json={"items": [], "count": 0})
        if path == "/api/v1/alerts" and request.method == "POST" and reject_submit_422:
            return httpx.Response(
                422,
                headers={"Content-Type": "application/problem+json"},
                json={
                    "type": "about:blank",
                    "title": "Unprocessable Content",
                    "status": 422,
                    "detail": "Request validation failed",
                    "error_code": "ERR_VALIDATION",
                    "request_id": "req-ui-422",
                    "errors": [
                        {
                            "loc": ["body", "source_system"],
                            "msg": "Unsupported source",
                            "type": "literal_error",
                        }
                    ],
                },
            )
        return httpx.Response(404, json={"detail": f"Unhandled mock path {path}"})

    client = SentinelAPIClient(
        base_url="http://test",
        api_key="sai_mock_key",
        transport=httpx.MockTransport(handler),
    )
    return client, target_inv


def test_ui_no_unsafe_allow_html_in_source() -> None:
    """Static security guardrail: UI code must never pass unsafe_allow_html=True."""
    ui_dir = Path("src/sentinel_ai/ui")
    for py_file in ui_dir.rglob("*.py"):
        text = py_file.read_text(encoding="utf-8")
        assert "unsafe_allow_html=True" not in text, f"Unsafe HTML rendering in {py_file}"


def test_dashboard_approvals_and_ingestor_rbac() -> None:
    """Dashboard renders KPI/queue for soc_analyst; siem_ingestor is routed to Submit only."""
    client, _inv_id = _build_mock_client(role="soc_analyst", principal_id="analyst-1")
    at = AppTest.from_file(APP_PATH)
    at.session_state["_test_api_client"] = client
    at.session_state["api_key"] = "sai_mock_key"
    at.run(timeout=10)
    assert not at.exception, at.exception
    assert any("SOC Dashboard" in h.value for h in at.header)
    assert len(at.metric) >= 5

    # siem_ingestor sees Submit Alert only (never Dashboard)
    ingestor_client, _ = _build_mock_client(role="siem_ingestor", principal_id="siem-bot")
    at_ing = AppTest.from_file(APP_PATH)
    at_ing.session_state["_test_api_client"] = ingestor_client
    at_ing.session_state["api_key"] = "sai_mock_key"
    at_ing.run(timeout=10)
    assert not at_ing.exception, at_ing.exception
    assert any("Submit Alert" in h.value for h in at_ing.header)


def test_workspace_critical_rbac_tabs_and_audit_verify_for_soc_lead() -> None:
    """Workspace renders detail tabs, blocks analyst critical override, lets soc_lead verify."""
    # 1. soc_analyst on CRITICAL Gate 1 sees RBAC warning and no audit verify button
    analyst_client, inv_id = _build_mock_client(
        role="soc_analyst",
        principal_id="analyst-1",
        severity="critical",
        gate_type="verdict",
    )
    at = AppTest.from_file(APP_PATH)
    at.session_state["_test_api_client"] = analyst_client
    at.session_state["api_key"] = "sai_mock_key"
    at.session_state["active_view"] = "investigation"
    at.session_state["selected_investigation_id"] = inv_id
    at.run(timeout=10)
    assert not at.exception, at.exception
    assert any("Critical severity policy" in w.value for w in at.warning)
    assert not any("Verify SHA-256 Audit Chain Integrity" in b.label for b in at.button)

    # 2. soc_lead on same investigation sees Verify SHA-256 button and can run it
    lead_client, _ = _build_mock_client(
        role="soc_lead",
        principal_id="lead-1",
        inv_id=inv_id,
        severity="critical",
        gate_type="remediation",
    )
    at_lead = AppTest.from_file(APP_PATH)
    at_lead.session_state["_test_api_client"] = lead_client
    at_lead.session_state["api_key"] = "sai_mock_key"
    at_lead.session_state["active_view"] = "investigation"
    at_lead.session_state["selected_investigation_id"] = inv_id
    at_lead.run(timeout=10)
    assert not at_lead.exception, at_lead.exception
    # Gate 2 draft-only notice is rendered
    assert any("NEVER auto-executed" in w.value for w in at_lead.warning)

    verify_btn = [
        b for b in at_lead.button if b.label == "Verify SHA-256 Audit Chain Integrity"
    ]
    assert len(verify_btn) == 1
    verify_btn[0].click().run(timeout=10)
    assert not at_lead.exception, at_lead.exception
    assert any("Audit chain VALID" in s.value for s in at_lead.success)


def test_submit_alert_displays_rfc7807_validation_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    """Validation errors from POST /api/v1/alerts render cleanly with optional demo key notice."""
    monkeypatch.setenv("SENTINEL_UI_API_KEY", "sai_local_demo_key")
    client, _ = _build_mock_client(
        role="soc_analyst",
        principal_id="analyst-1",
        reject_submit_422=True,
    )
    at = AppTest.from_file(APP_PATH)
    at.session_state["_test_api_client"] = client
    at.session_state["active_view"] = "submit"
    at.run(timeout=10)
    assert not at.exception, at.exception
    assert any("Not suitable for multi-user deployments" in c.value for c in at.sidebar.caption)

    at.text_area[0].set_value(
        json.dumps({"source_system": "bad", "external_alert_id": "X-1", "payload": {}})
    )
    queue_btn = next(b for b in at.button if b.label == "Submit JSON (Queue Only)")
    queue_btn.click().run(timeout=10)
    assert not at.exception, at.exception
    assert any("ERR_VALIDATION" in e.value for e in at.error)
