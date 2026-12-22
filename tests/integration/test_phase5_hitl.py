"""Phase 5 integration smoke tests: two-gate HITL, restarts, crash recovery, RBAC, audit."""

from __future__ import annotations

import asyncio
import json
import warnings
from collections.abc import Callable
from pathlib import Path
from typing import Any, TypeVar
from uuid import UUID

import httpx
from langgraph.types import Command
from pydantic import BaseModel, SecretStr
from sqlalchemy import delete, event, update

from sentinel_ai.api import create_app
from sentinel_ai.config.logging import configure_logging
from sentinel_ai.config.settings import Settings
from sentinel_ai.domain.schemas.alert import RawAlertEnvelope
from sentinel_ai.domain.schemas.approval import AnalystDecision
from sentinel_ai.domain.schemas.investigation import (
    ActionStep,
    BudgetUsage,
    DetectionRuleDraft,
    EvidenceClaim,
    InferredConclusion,
    MitreMapping,
    RemediationPlanOutput,
    ThreatAnalysisOutput,
    TriageOutput,
)
from sentinel_ai.domain.schemas.remediation import compute_remediation_digest
from sentinel_ai.llm.budget import BudgetTracker
from sentinel_ai.llm.router import ModelTier, StructuredCallResult
from sentinel_ai.orchestration.normalizers import default_normalizer_registry
from sentinel_ai.orchestration.state import InvestigationRuntime, InvestigationState
from sentinel_ai.persistence.checkpointer import CheckpointerManager
from sentinel_ai.persistence.models import ApprovalORM, AuditEventORM, InvestigationORM
from sentinel_ai.security.redactor import Redactor

TModel = TypeVar("TModel", bound=BaseModel)

INGESTOR_KEY = "sai_p5_ingestor_key_0001"
ANALYST_KEY = "sai_p5_analyst_key_0001"
LEAD_KEY = "sai_p5_lead_key_0001"
ADMIN_KEY = "sai_p5_admin_key_0001"
SAMPLE_C2_PATH = Path("knowledge/sample_alerts/canonical_c2.json")

VALID_SIGMA_YAML = """\
title: Suspicious Encoded PowerShell C2 Beacon
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\powershell.exe'
    CommandLine|contains: '-enc'
  condition: selection
level: high
tags:
  - attack.execution
  - attack.t1059.001
"""

EDITED_SIGMA_YAML = """\
title: Analyst Tuned PowerShell C2 Beacon
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\powershell.exe'
    CommandLine|contains:
      - '-enc'
      - 'Invoke-WebRequest'
  condition: selection
level: high
tags:
  - attack.execution
  - attack.t1059.001
"""

INVALID_SIGMA_YAML = """\
title: Broken Rule Missing Detection
logsource:
  product: windows
level: invalid_level
"""


class _FakeLLM:
    def __init__(
        self,
        handler: Callable[[str, ModelTier, type[BaseModel], int], BaseModel],
    ) -> None:
        self._handler = handler
        self._counts: dict[str, int] = {}

    async def invoke_structured(
        self,
        *,
        tier: ModelTier,
        schema: type[TModel],
        system_prompt: str,
        user_prompt: str,
        stage: str,
        budget_tracker: BudgetTracker | None = None,
    ) -> StructuredCallResult[TModel]:
        del system_prompt, user_prompt
        if budget_tracker is not None:
            budget_tracker.check_available(stage=stage)
        idx = self._counts.get(stage, 0) + 1
        self._counts[stage] = idx
        parsed = self._handler(stage, tier, schema, idx)
        delta = BudgetUsage(prompt_tokens=90, completion_tokens=30, elapsed_ms=3, llm_calls=1)
        if budget_tracker is not None:
            budget_tracker.record_delta(delta)
        return StructuredCallResult(
            parsed=schema.model_validate(parsed),
            usage_delta=delta,
            provider="fake",
            model=f"fake-{tier}",
            used_fallback=False,
        )


def _make_handler(*, severity: str = "high") -> Callable[
    [str, ModelTier, type[BaseModel], int], BaseModel
]:
    def handler(
        stage: str,
        _tier: ModelTier,
        _schema: type[BaseModel],
        _idx: int,
    ) -> BaseModel:
        if stage == "triage":
            return TriageOutput(
                alert_category="c2_beaconing",
                initial_severity=severity,  # type: ignore[arg-type]
                false_positive_likelihood=0.05,
                fast_path_close=False,
                investigation_scope="deep",
                target_ioc_ids=[],
                enrichment_steps=["Enrich public C2 IOCs"],
                investigation_hypotheses=["Encoded PowerShell C2 beacon"],
                rationale="High-risk C2 telemetry requires full analysis.",
            )
        if stage == "threat_analysis":
            return ThreatAnalysisOutput(
                verdict="true_positive",
                severity=severity,  # type: ignore[arg-type]
                confidence=0.88,
                executive_summary="Observed encoded PowerShell C2 beacon to external IP.",
                observed_evidence=[
                    EvidenceClaim(
                        statement="winword.exe spawned powershell.exe with -enc payload.",
                        evidence_refs=["ev_alert_process"],
                    )
                ],
                inferred_conclusions=[
                    InferredConclusion(
                        conclusion="Macro-delivered PowerShell stager.",
                        supporting_evidence_refs=["ev_alert_process"],
                        confidence=0.86,
                        reasoning="Office parent spawning encoded PowerShell.",
                    )
                ],
                mitre_mappings=[
                    MitreMapping(
                        technique_id="T1059.001",
                        technique_name="PowerShell",
                        tactic="execution",
                        confidence=0.92,
                        evidence_refs=["ev_alert_process"],
                    )
                ],
                cve_correlations=[],
                cited_ioc_ids=[],
                limitations=[],
                unresolved_questions=["Check disk artifacts."],
            )
        return RemediationPlanOutput(
            containment_steps=[
                ActionStep(
                    priority=1,
                    action="Isolate [INTERNAL_HOST_1] via EDR pending approval.",
                    target="[INTERNAL_HOST_1]",
                    requires_human_approval=True,
                    rollback_notes="Remove EDR isolation once cleared.",
                )
            ],
            eradication_recovery_steps=[
                ActionStep(
                    priority=2,
                    action="Reset credentials for affected workstation account.",
                    target="[INTERNAL_USER_1]",
                    requires_human_approval=True,
                    rollback_notes="Re-enable service tokens if required.",
                )
            ],
            sigma_rules=[
                DetectionRuleDraft(
                    title="Suspicious Encoded PowerShell C2 Beacon",
                    format="sigma",
                    rule_body=VALID_SIGMA_YAML,
                    mitre_technique_ids=["T1059.001"],
                    tuning_notes="Exclude authorized admin tooling.",
                )
            ],
            escalation_notes="Escalate to Tier 2 SOC Lead.",
        )

    return handler


def _make_settings(tmp_path: Path, name: str) -> Settings:
    api_keys = json.dumps(
        {
            INGESTOR_KEY: {"principal_id": "siem-1", "role": "siem_ingestor"},
            ANALYST_KEY: {"principal_id": "analyst-1", "role": "soc_analyst"},
            LEAD_KEY: {"principal_id": "lead-1", "role": "soc_lead"},
            ADMIN_KEY: {"principal_id": "admin-1", "role": "admin"},
        }
    )
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        sentinel_env="test",
        sentinel_database_url=f"sqlite+aiosqlite:///{(tmp_path / f'{name}.db').as_posix()}",
        sentinel_checkpointer_url=str(tmp_path / f"{name}_checkpoints.db"),
        sentinel_api_keys_json=SecretStr(api_keys),
        sentinel_hitl_enabled=True,
        sentinel_hitl_policy="risk_gated",
        sentinel_ti_mock_fallback=True,
        sentinel_rag_enabled=False,
    )


def _sample_alert(ext_id: str = "CAN-P5-001") -> dict[str, Any]:
    raw: dict[str, Any] = json.loads(SAMPLE_C2_PATH.read_text(encoding="utf-8"))
    raw["external_alert_id"] = ext_id
    return raw


async def test_checkpointer_manager_persists_and_reopens_without_msgpack_warnings(
    tmp_path: Path,
) -> None:
    """Verify real AsyncSqliteSaver file write/close/reopen/resume with zero warnings."""
    configure_logging(log_level="INFO", log_format="json")
    ckpt_path = tmp_path / "roundtrip_ckpt.db"
    raw = _sample_alert("CAN-P5-CKPT-1")
    alert = default_normalizer_registry().normalize(RawAlertEnvelope.model_validate(raw))
    settings = _make_settings(tmp_path, "ckpt_smoke")
    inv_id = "00000000-0000-0000-0000-000000000001"
    cfg: dict[str, Any] = {"configurable": {"thread_id": inv_id}}

    # Build minimal runtime with a paused threat_analysis -> verdict_approval interrupt
    rt = InvestigationRuntime(
        settings=settings,
        llm_runner=_FakeLLM(_make_handler()),
        ti_client=None,  # type: ignore[arg-type]
        soc_client=None,  # type: ignore[arg-type]
        redactor=Redactor(),
        budget_tracker=BudgetTracker(),
        hitl_enabled=True,
        hitl_policy="risk_gated",
    )

    mgr1 = CheckpointerManager(str(ckpt_path))
    try:
        await mgr1.initialize()
        assert await mgr1.check_health() is True
        # Invoke directly using a 1-node interrupt test over real graph state types
        from langgraph.graph import END, START, StateGraph

        from sentinel_ai.orchestration.nodes.hitl_gates import make_verdict_approval_node

        builder: Any = StateGraph(InvestigationState)
        builder.add_node("verdict_approval", make_verdict_approval_node(rt))
        builder.add_edge(START, "verdict_approval")
        builder.add_edge("verdict_approval", END)
        g1 = builder.compile(checkpointer=mgr1.saver)

        analysis = _make_handler()("threat_analysis", "reasoning", ThreatAnalysisOutput, 1)
        r1 = await g1.ainvoke(
            {
                "investigation_id": inv_id,
                "alert_id": str(alert.alert_id),
                "canonical_alert": alert,
                "threat_analysis": analysis,
            },
            config=cfg,
        )
        assert "__interrupt__" in r1
    finally:
        await mgr1.close()

    # Reopen brand-new connection (simulating restart) and assert zero msgpack warnings
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        mgr2 = CheckpointerManager(str(ckpt_path))
        try:
            await mgr2.initialize()
            g2 = builder.compile(checkpointer=mgr2.saver)
            snap = await g2.aget_state(cfg)
            assert snap.next == ("verdict_approval",)
            assert len(snap.interrupts) == 1
            assert snap.values["canonical_alert"] == alert
            decision = AnalystDecision(
                decision="approve",
                analyst_id="analyst-1",
                analyst_role="soc_analyst",
            )
            r2 = await g2.ainvoke(Command(resume=decision.model_dump(mode="json")), config=cfg)
            assert r2["effective_verdict"] == "true_positive"
        finally:
            await mgr2.close()
    msgpack_warnings = [w for w in caught if "msgpack" in str(w.message).lower()]
    assert msgpack_warnings == []


async def test_two_gate_lifecycle_with_process_restarts_override_and_edit(tmp_path: Path) -> None:
    """Full pause -> restart -> Gate 1 override -> restart -> Gate 2 edit -> verified audit."""
    settings = _make_settings(tmp_path, "two_gate")
    llm = _FakeLLM(_make_handler(severity="high"))

    # Boot 1: Submit alert & run -> pauses at Gate 1 (verdict_approval)
    app1 = create_app(settings=settings, llm_runner=llm, mcp_transport="in_process")
    async with (
        app1.router.lifespan_context(app1),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app1), base_url="http://testserver"
        ) as client1,
    ):
        sub = await client1.post(
            "/api/v1/alerts",
            json=_sample_alert("CAN-P5-2GATE"),
            headers={"X-API-Key": INGESTOR_KEY},
        )
        assert sub.status_code == 202
        inv_id = sub.json()["investigation_id"]

        run_res = await client1.post(
            f"/api/v1/investigations/{inv_id}/run",
            headers={"X-API-Key": ANALYST_KEY},
        )
        assert run_res.status_code == 200
        run_body = run_res.json()
        assert run_body["investigation"]["status"] == "awaiting_approval"
        assert run_body["pending_approval"]["gate_type"] == "verdict"
        gate1_id = run_body["pending_approval"]["approval_id"]

    # Boot 2 (Process Restart 1): pending approval survives; analyst overrides severity high->medium
    app2 = create_app(settings=settings, llm_runner=llm, mcp_transport="in_process")
    async with (
        app2.router.lifespan_context(app2),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app2), base_url="http://testserver"
        ) as client2,
    ):
        pending = await client2.get(
            "/api/v1/approvals/pending",
            headers={"X-API-Key": ANALYST_KEY},
        )
        assert pending.status_code == 200
        assert pending.json()["count"] == 1
        assert pending.json()["items"][0]["approval_id"] == gate1_id
        assert pending.json()["items"][0]["proposed_payload"]["proposed_verdict"] == "true_positive"
        assert len(pending.json()["items"][0]["proposed_payload"]["supporting_evidence"]) >= 1

        verdict_res = await client2.post(
            f"/api/v1/investigations/{inv_id}/approvals/verdict",
            headers={"X-API-Key": ANALYST_KEY, "Idempotency-Key": "idem-gate1-001"},
            json={
                "approval_id": gate1_id,
                "decision": "override_verdict",
                "override_severity": "medium",
                "comments": "Scoped to isolated test workstation; downgrading severity to medium.",
            },
        )
        assert verdict_res.status_code == 200
        v_body = verdict_res.json()
        assert v_body["replayed"] is False
        assert v_body["approval"]["status"] == "resolved"
        assert v_body["approval"]["analyst_id"] == "analyst-1"
        assert v_body["approval"]["analyst_role"] == "soc_analyst"
        assert v_body["investigation_status"] == "awaiting_approval"
        assert v_body["next_pending_approval"]["gate_type"] == "remediation"
        gate2_id = v_body["next_pending_approval"]["approval_id"]

    # Boot 3 (Process Restart 2): Gate 2 survives; analyst edits draft remediation -> completed
    app3 = create_app(settings=settings, llm_runner=llm, mcp_transport="in_process")
    async with (
        app3.router.lifespan_context(app3),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app3), base_url="http://testserver"
        ) as client3,
    ):
        pending_rem = await client3.get(
            "/api/v1/approvals/pending",
            params={"gate_type": "remediation"},
            headers={"X-API-Key": ANALYST_KEY},
        )
        assert pending_rem.status_code == 200
        assert pending_rem.json()["count"] == 1
        assert pending_rem.json()["items"][0]["approval_id"] == gate2_id

        edited_plan = {
            "containment_steps": [
                {
                    "priority": 1,
                    "action": "Collect volatile memory and isolate workstation manually.",
                    "target": "[INTERNAL_HOST_1]",
                    "requires_human_approval": True,
                    "rollback_notes": "Release isolation after forensic dump.",
                }
            ],
            "eradication_recovery_steps": [],
            "sigma_rules": [
                {
                    "title": "Analyst Tuned PowerShell C2 Beacon",
                    "format": "sigma",
                    "rule_body": EDITED_SIGMA_YAML,
                    "mitre_technique_ids": ["T1059.001"],
                    "tuning_notes": "Tuned by Tier 1 analyst.",
                }
            ],
            "escalation_notes": "Draft ready for change window.",
        }
        rem_res = await client3.post(
            f"/api/v1/investigations/{inv_id}/approvals/remediation",
            headers={"X-API-Key": ANALYST_KEY, "Idempotency-Key": "idem-gate2-001"},
            json={
                "approval_id": gate2_id,
                "decision": "edit",
                "edited_remediation": edited_plan,
                "comments": "Added forensic collection before isolation.",
            },
        )
        assert rem_res.status_code == 200
        r_body = rem_res.json()
        assert r_body["investigation_status"] == "completed"
        assert r_body["next_pending_approval"] is None
        assert r_body["approval"]["status"] == "resolved"

        # Verify original model assessment is preserved alongside analyst override in final report
        inv_res = await client3.get(
            f"/api/v1/investigations/{inv_id}",
            headers={"X-API-Key": ANALYST_KEY},
        )
        assert inv_res.status_code == 200
        inv_body = inv_res.json()
        assert inv_body["status"] == "completed"
        assert inv_body["severity"] == "medium"
        assert inv_body["threat_analysis"]["severity"] == "high"  # Original immutable
        report = inv_body["final_report"]
        assert report["verdict"] == "true_positive"
        assert report["severity"] == "medium"
        assert report["original_model_verdict"] == "true_positive"
        assert report["original_model_severity"] == "high"
        assert report["verdict_overridden_by_analyst"] is True
        assert report["remediation_approval_status"] == "edited_draft"
        assert len(report["observed_evidence"]) >= 1
        assert report["remediation_plan"]["containment_steps"][0]["requires_human_approval"] is True
        assert "Human-in-the-Loop Approval Decisions" in report["markdown_report"]
        assert "DRAFT ONLY" in report["markdown_report"]

        # Verify tamper-evident SHA-256 audit chain
        verify = await client3.get(
            f"/api/v1/admin/audit/verify/{inv_id}",
            headers={"X-API-Key": LEAD_KEY},
        )
        assert verify.status_code == 200
        assert verify.json()["valid"] is True
        assert verify.json()["event_count"] >= 6


async def test_reject_as_fp_skips_remediation_and_reject_remediation_preserves_draft(
    tmp_path: Path,
) -> None:
    """Verify Gate 1 reject_as_fp short-circuit and Gate 2 reject full draft + digest retention."""
    settings = _make_settings(tmp_path, "reject_flows")
    llm = _FakeLLM(_make_handler(severity="high"))
    app = create_app(settings=settings, llm_runner=llm, mcp_transport="in_process")

    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client,
    ):
        # Flow A: Gate 1 reject_as_fp -> skips Gate 2, preserves original model assessment
        s1 = await client.post(
            "/api/v1/alerts",
            json=_sample_alert("CAN-P5-FP"),
            headers={"X-API-Key": INGESTOR_KEY},
        )
        inv1 = s1.json()["investigation_id"]
        await client.post(f"/api/v1/investigations/{inv1}/run", headers={"X-API-Key": ANALYST_KEY})
        dec1 = await client.post(
            f"/api/v1/investigations/{inv1}/approvals/verdict",
            headers={"X-API-Key": ANALYST_KEY, "Idempotency-Key": "idem-fp-1"},
            json={
                "decision": "reject_as_fp",
                "comments": "Authorized red-team simulation on isolated host.",
            },
        )
        assert dec1.status_code == 200
        assert dec1.json()["investigation_status"] == "completed"
        assert dec1.json()["next_pending_approval"] is None

        inv1_body = (
            await client.get(f"/api/v1/investigations/{inv1}", headers={"X-API-Key": ANALYST_KEY})
        ).json()
        assert inv1_body["verdict"] == "false_positive"
        assert inv1_body["severity"] == "low"
        assert inv1_body["threat_analysis"]["verdict"] == "true_positive"
        assert inv1_body["threat_analysis"]["severity"] == "high"
        assert inv1_body["final_report"]["original_model_verdict"] == "true_positive"
        assert inv1_body["final_report"]["remediation_plan"] is None

        # Flow B: Gate 1 approve -> Gate 2 reject -> clears active plan, preserves full draft+digest
        s2 = await client.post(
            "/api/v1/alerts",
            json=_sample_alert("CAN-P5-REM-REJ"),
            headers={"X-API-Key": INGESTOR_KEY},
        )
        inv2 = s2.json()["investigation_id"]
        await client.post(f"/api/v1/investigations/{inv2}/run", headers={"X-API-Key": ANALYST_KEY})
        v2 = await client.post(
            f"/api/v1/investigations/{inv2}/approvals/verdict",
            headers={"X-API-Key": ANALYST_KEY, "Idempotency-Key": "idem-remrej-g1"},
            json={"decision": "approve", "comments": "Confirmed TP."},
        )
        assert v2.status_code == 200
        gate2 = v2.json()["next_pending_approval"]
        assert gate2["gate_type"] == "remediation"
        proposed_rem = RemediationPlanOutput.model_validate(
            gate2["proposed_payload"]["proposed_remediation"]
        )
        expected_digest = compute_remediation_digest(proposed_rem)

        rej2 = await client.post(
            f"/api/v1/investigations/{inv2}/approvals/remediation",
            headers={"X-API-Key": ANALYST_KEY, "Idempotency-Key": "idem-remrej-g2"},
            json={
                "decision": "reject",
                "comments": "Host is already decommissioned; containment playbook not applicable.",
            },
        )
        assert rej2.status_code == 200
        assert rej2.json()["investigation_status"] == "completed"
        upd_state = rej2.json()["approval"]["updated_state"]
        assert upd_state["remediation_approval_status"] == "rejected"
        assert upd_state["active_remediation_plan"] is None
        assert upd_state["rejected_remediation_digest"] == expected_digest
        assert upd_state["rejected_remediation_plan"] == proposed_rem.model_dump(mode="json")
        assert "decommissioned" in upd_state["rejection_rationale"]

        inv2_body = (
            await client.get(f"/api/v1/investigations/{inv2}", headers={"X-API-Key": ANALYST_KEY})
        ).json()
        assert inv2_body["remediation_plan"] is None
        assert inv2_body["final_report"]["remediation_approval_status"] == "rejected"
        assert inv2_body["final_report"]["rejected_remediation_digest"] == expected_digest

        audit_events = (
            await client.get(
                f"/api/v1/investigations/{inv2}/audit",
                headers={"X-API-Key": ANALYST_KEY},
            )
        ).json()["items"]
        rem_audit = [
            e
            for e in audit_events
            if e["event_type"] == "analyst_decision_recorded"
            and e["payload"].get("gate_type") == "remediation"
        ]
        assert len(rem_audit) == 1
        assert rem_audit[0]["payload"]["updated_state"]["rejected_remediation_digest"] == (
            expected_digest
        )
        assert rem_audit[0]["payload"]["updated_state"]["rejected_remediation_plan"] == (
            proposed_rem.model_dump(mode="json")
        )


async def test_idempotency_duplicate_rejection_and_concurrent_race(tmp_path: Path) -> None:
    """Verify idempotent replay, key-conflict 409, duplicate 409, and concurrent CAS race."""
    settings = _make_settings(tmp_path, "idem_race")
    llm = _FakeLLM(_make_handler(severity="high"))
    app = create_app(settings=settings, llm_runner=llm, mcp_transport="in_process")

    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client,
    ):
        # 1. Idempotency replay, payload conflict, and duplicate without key
        s1 = await client.post(
            "/api/v1/alerts",
            json=_sample_alert("CAN-P5-IDEM"),
            headers={"X-API-Key": INGESTOR_KEY},
        )
        inv1 = s1.json()["investigation_id"]
        await client.post(f"/api/v1/investigations/{inv1}/run", headers={"X-API-Key": ANALYST_KEY})

        first = await client.post(
            f"/api/v1/investigations/{inv1}/approvals/verdict",
            headers={"X-API-Key": ANALYST_KEY, "Idempotency-Key": "idem-same-1"},
            json={"decision": "approve", "comments": "Looks malicious."},
        )
        assert first.status_code == 200
        assert first.json()["replayed"] is False

        audit_count_before = (
            await client.get(
                f"/api/v1/investigations/{inv1}/audit", headers={"X-API-Key": ANALYST_KEY}
            )
        ).json()["count"]

        replay = await client.post(
            f"/api/v1/investigations/{inv1}/approvals/verdict",
            headers={"X-API-Key": ANALYST_KEY, "Idempotency-Key": "idem-same-1"},
            json={"decision": "approve", "comments": "Looks malicious."},
        )
        assert replay.status_code == 200
        assert replay.headers.get("X-Idempotent-Replay") == "true"
        assert replay.json()["replayed"] is True
        assert replay.json()["approval"]["approval_id"] == first.json()["approval"]["approval_id"]

        audit_count_after = (
            await client.get(
                f"/api/v1/investigations/{inv1}/audit", headers={"X-API-Key": ANALYST_KEY}
            )
        ).json()["count"]
        assert audit_count_after == audit_count_before

        conflict = await client.post(
            f"/api/v1/investigations/{inv1}/approvals/verdict",
            headers={"X-API-Key": ANALYST_KEY, "Idempotency-Key": "idem-same-1"},
            json={"decision": "reject_as_fp", "comments": "Changed my mind"},
        )
        assert conflict.status_code == 409
        assert conflict.json()["error_code"] == "ERR_IDEMPOTENCY_CONFLICT"

        # Submitting Gate 1 again without key while Gate 2 is active -> 409 gate mismatch
        wrong_gate = await client.post(
            f"/api/v1/investigations/{inv1}/approvals/verdict",
            headers={"X-API-Key": ANALYST_KEY},
            json={"decision": "approve"},
        )
        assert wrong_gate.status_code == 409
        assert wrong_gate.json()["error_code"] == "ERR_APPROVAL_GATE_MISMATCH"

        # 2. Concurrent approval race on a fresh investigation -> strictly 1 winner + 1 409
        s2 = await client.post(
            "/api/v1/alerts",
            json=_sample_alert("CAN-P5-RACE"),
            headers={"X-API-Key": INGESTOR_KEY},
        )
        inv2 = s2.json()["investigation_id"]
        await client.post(f"/api/v1/investigations/{inv2}/run", headers={"X-API-Key": ANALYST_KEY})

        r_a, r_b = await asyncio.gather(
            client.post(
                f"/api/v1/investigations/{inv2}/approvals/verdict",
                headers={"X-API-Key": ANALYST_KEY, "Idempotency-Key": "race-key-a"},
                json={"decision": "approve", "comments": "Analyst A"},
            ),
            client.post(
                f"/api/v1/investigations/{inv2}/approvals/verdict",
                headers={"X-API-Key": LEAD_KEY, "Idempotency-Key": "race-key-b"},
                json={"decision": "approve", "comments": "Lead B"},
            ),
        )
        codes = sorted([r_a.status_code, r_b.status_code])
        assert codes == [200, 409], f"Expected [200, 409], got {codes}"


async def test_rbac_matrix_trusted_identity_and_sigma_validation(tmp_path: Path) -> None:
    """Verify RBAC escalation on critical alerts, identity spoofing rejection, and Sigma checks."""
    settings = _make_settings(tmp_path, "rbac_crit")
    llm = _FakeLLM(_make_handler(severity="critical"))
    app = create_app(settings=settings, llm_runner=llm, mcp_transport="in_process")

    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client,
    ):
        # Missing auth -> 401
        assert (await client.get("/api/v1/approvals/pending")).status_code == 401
        # siem_ingestor -> 403 on approvals
        assert (
            await client.get("/api/v1/approvals/pending", headers={"X-API-Key": INGESTOR_KEY})
        ).status_code == 403

        sub = await client.post(
            "/api/v1/alerts",
            json=_sample_alert("CAN-P5-CRIT"),
            headers={"X-API-Key": INGESTOR_KEY},
        )
        inv_id = sub.json()["investigation_id"]
        assert (
            await client.post(
                f"/api/v1/investigations/{inv_id}/run",
                headers={"X-API-Key": INGESTOR_KEY},
            )
        ).status_code == 403
        await client.post(
            f"/api/v1/investigations/{inv_id}/run",
            headers={"X-API-Key": ANALYST_KEY},
        )

        # Spoofed analyst_id in body -> 422
        spoof = await client.post(
            f"/api/v1/investigations/{inv_id}/approvals/verdict",
            headers={"X-API-Key": ANALYST_KEY},
            json={"decision": "approve", "analyst_id": "admin-1", "analyst_role": "admin"},
        )
        assert spoof.status_code == 422

        # soc_analyst cannot override critical verdict -> 403
        forbidden_override = await client.post(
            f"/api/v1/investigations/{inv_id}/approvals/verdict",
            headers={"X-API-Key": ANALYST_KEY},
            json={"decision": "override_verdict", "override_severity": "low", "comments": "Nope"},
        )
        assert forbidden_override.status_code == 403
        assert forbidden_override.json()["error_code"] == "ERR_AUTHORIZATION"

        # soc_lead can approve critical verdict -> pauses at Gate 2 (critical remediation)
        lead_g1 = await client.post(
            f"/api/v1/investigations/{inv_id}/approvals/verdict",
            headers={"X-API-Key": LEAD_KEY, "Idempotency-Key": "crit-g1"},
            json={"decision": "approve", "comments": "Lead confirmed critical C2."},
        )
        assert lead_g1.status_code == 200
        assert lead_g1.json()["next_pending_approval"]["gate_type"] == "remediation"

        # soc_analyst cannot approve critical remediation -> 403
        forbidden_rem = await client.post(
            f"/api/v1/investigations/{inv_id}/approvals/remediation",
            headers={"X-API-Key": ANALYST_KEY},
            json={"decision": "approve"},
        )
        assert forbidden_rem.status_code == 403

        # Invalid Sigma YAML on edit -> 422 before claiming approval
        bad_sigma = await client.post(
            f"/api/v1/investigations/{inv_id}/approvals/remediation",
            headers={"X-API-Key": LEAD_KEY},
            json={
                "decision": "edit",
                "comments": "Bad sigma test",
                "edited_remediation": {
                    "containment_steps": [],
                    "eradication_recovery_steps": [],
                    "sigma_rules": [
                        {
                            "title": "Broken Rule Missing Detection",
                            "format": "sigma",
                            "rule_body": INVALID_SIGMA_YAML,
                        }
                    ],
                },
            },
        )
        assert bad_sigma.status_code == 422
        assert bad_sigma.json()["error_code"] == "ERR_SIGMA_VALIDATION"

        # soc_lead approves critical remediation -> 200 completed
        ok_rem = await client.post(
            f"/api/v1/investigations/{inv_id}/approvals/remediation",
            headers={"X-API-Key": LEAD_KEY, "Idempotency-Key": "crit-g2"},
            json={"decision": "approve", "comments": "Drafts approved for manual execution."},
        )
        assert ok_rem.status_code == 200
        assert ok_rem.json()["investigation_status"] == "completed"

        # Audit verify RBAC: soc_analyst -> 403, soc_lead -> 200
        assert (
            await client.get(
                f"/api/v1/admin/audit/verify/{inv_id}",
                headers={"X-API-Key": ANALYST_KEY},
            )
        ).status_code == 403
        verify = await client.get(
            f"/api/v1/admin/audit/verify/{inv_id}",
            headers={"X-API-Key": LEAD_KEY},
        )
        assert verify.status_code == 200
        assert verify.json()["valid"] is True


async def test_audit_tamper_detection_and_crash_recovery_windows_a_b_c(tmp_path: Path) -> None:
    """Verify tamper detection and deterministic reconciliation for Crash Windows A, B, and C."""
    settings = _make_settings(tmp_path, "crash_recovery")
    llm = _FakeLLM(_make_handler(severity="high"))

    # Boot 1: Create 4 paused investigations for Windows A, B, C (running), and C (failed_retryable)
    app1 = create_app(settings=settings, llm_runner=llm, mcp_transport="in_process")
    async with (
        app1.router.lifespan_context(app1),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app1), base_url="http://testserver"
        ) as client1,
    ):
        ids: list[str] = []
        ap_ids: list[str] = []
        for idx in range(4):
            s = await client1.post(
                "/api/v1/alerts",
                json=_sample_alert(f"CAN-P5-CRASH-{idx}"),
                headers={"X-API-Key": INGESTOR_KEY},
            )
            inv_id = s.json()["investigation_id"]
            r = await client1.post(
                f"/api/v1/investigations/{inv_id}/run",
                headers={"X-API-Key": ANALYST_KEY},
            )
            ids.append(inv_id)
            ap_ids.append(r.json()["pending_approval"]["approval_id"])

        _inv_a, inv_b, inv_c, inv_fr = ids
        ap_a, ap_b, ap_c, ap_fr = ap_ids

        # Simulate Crash Window A: approval stuck in 'resolving' while interrupt is still in ckpt
        async with app1.state.db_manager.immediate_transaction() as session:
            await session.execute(
                update(ApprovalORM)
                .where(ApprovalORM.approval_id == ap_a)
                .values(
                    status="resolving",
                    idempotency_key="stuck-a",
                    decision="approve",
                    analyst_id="analyst-1",
                    analyst_role="soc_analyst",
                )
            )

        # Simulate Crash Window B: advance LangGraph checkpoint past Gate 1 directly, while DB
        # row stays stuck in 'resolving' (simulating crash right before Tx-Finalize-Step)
        async with app1.state.db_manager.immediate_transaction() as session:
            await session.execute(
                update(ApprovalORM)
                .where(ApprovalORM.approval_id == ap_b)
                .values(
                    status="resolving",
                    idempotency_key="stuck-b",
                    request_hash="hash-b",
                    decision="approve",
                    analyst_id="analyst-1",
                    analyst_role="soc_analyst",
                    analyst_notes="Approved before crash",
                )
            )
        trusted_b = AnalystDecision(
            decision="approve",
            analyst_id="analyst-1",
            analyst_role="soc_analyst",
            analyst_notes="Approved before crash",
        )
        await app1.state.investigation_runner.resume_graph(
            investigation_id=UUID(inv_b),
            resume_value=trusted_b.model_dump(mode="json"),
        )

        # Simulate Crash Window C (running) and failed_retryable with persisted interrupt but
        # missing approval row
        async with app1.state.db_manager.immediate_transaction() as session:
            await session.execute(delete(ApprovalORM).where(ApprovalORM.approval_id == ap_c))
            await session.execute(
                update(InvestigationORM)
                .where(InvestigationORM.investigation_id == inv_c)
                .values(status="running")
            )
            await session.execute(delete(ApprovalORM).where(ApprovalORM.approval_id == ap_fr))
            await session.execute(
                update(InvestigationORM)
                .where(InvestigationORM.investigation_id == inv_fr)
                .values(status="failed_retryable", error_code="ERR_INVESTIGATION_TIMEOUT")
            )

    # Boot 2: Startup lifespan runs reconcile_inflight_approvals() automatically!
    app2 = create_app(settings=settings, llm_runner=llm, mcp_transport="in_process")
    async with (
        app2.router.lifespan_context(app2),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app2), base_url="http://testserver"
        ) as client2,
    ):
        # Window A recovered -> reset cleanly to 'pending' with cleared idempotency_key
        rec_a = (
            await client2.get(f"/api/v1/approvals/{ap_a}", headers={"X-API-Key": ANALYST_KEY})
        ).json()
        assert rec_a["status"] == "pending"
        assert rec_a["idempotency_key"] is None

        # Window B recovered -> Gate 1 marked 'resolved' and Gate 2 hydrated as 'pending'!
        rec_b = (
            await client2.get(f"/api/v1/approvals/{ap_b}", headers={"X-API-Key": ANALYST_KEY})
        ).json()
        assert rec_b["status"] == "resolved"
        pend_b = (
            await client2.get(
                "/api/v1/approvals/pending",
                params={"investigation_id": inv_b},
                headers={"X-API-Key": ANALYST_KEY},
            )
        ).json()
        assert pend_b["count"] == 1
        assert pend_b["items"][0]["gate_type"] == "remediation"

        # Window C recovered -> missing pending approval hydrated & investigation awaiting_approval
        inv_c_rec = (
            await client2.get(f"/api/v1/investigations/{inv_c}", headers={"X-API-Key": ANALYST_KEY})
        ).json()
        assert inv_c_rec["status"] == "awaiting_approval"
        pend_c = (
            await client2.get(
                "/api/v1/approvals/pending",
                params={"investigation_id": inv_c},
                headers={"X-API-Key": ANALYST_KEY},
            )
        ).json()
        assert pend_c["count"] == 1
        assert pend_c["items"][0]["gate_type"] == "verdict"

        # Window C (failed_retryable) recovered -> missing pending approval hydrated cleanly
        inv_fr_rec = (
            await client2.get(
                f"/api/v1/investigations/{inv_fr}",
                headers={"X-API-Key": ANALYST_KEY},
            )
        ).json()
        assert inv_fr_rec["status"] == "awaiting_approval"
        assert inv_fr_rec["error_code"] is None
        pend_fr = (
            await client2.get(
                "/api/v1/approvals/pending",
                params={"investigation_id": inv_fr},
                headers={"X-API-Key": ANALYST_KEY},
            )
        ).json()
        assert pend_fr["count"] == 1
        assert pend_fr["items"][0]["gate_type"] == "verdict"

        # Tamper with seq_id=2 in audit_events for inv_b -> verify_audit_chain detects it!
        verify_ok = (
            await client2.get(
                f"/api/v1/admin/audit/verify/{inv_b}",
                headers={"X-API-Key": LEAD_KEY},
            )
        ).json()
        assert verify_ok["valid"] is True

        async with app2.state.db_manager.immediate_transaction() as session:
            await session.execute(
                update(AuditEventORM)
                .where(
                    (AuditEventORM.investigation_id == inv_b) & (AuditEventORM.seq_id == 2)
                )
                .values(payload_json={"tampered": True})
            )

        verify_bad = (
            await client2.get(
                f"/api/v1/admin/audit/verify/{inv_b}",
                headers={"X-API-Key": LEAD_KEY},
            )
        ).json()
        assert verify_bad["valid"] is False
        assert verify_bad["broken_at_seq"] == 2


async def test_api_alert_ingestion_uses_begin_immediate_for_alert_and_audit(
    tmp_path: Path,
) -> None:
    """Verify POST /api/v1/alerts uses BEGIN IMMEDIATE for the complete write+audit tx."""
    settings = _make_settings(tmp_path, "ingest_begin_immediate")
    app = create_app(
        settings=settings,
        llm_runner=_FakeLLM(_make_handler()),
        mcp_transport="in_process",
    )
    executed_sql: list[str] = []

    def _capture_sql(
        _conn: Any,
        _cursor: Any,
        statement: str,
        _parameters: Any,
        _context: Any,
        _executemany: Any,
    ) -> None:
        executed_sql.append(statement.strip())

    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client,
    ):
        event.listen(app.state.db_manager.engine.sync_engine, "before_cursor_execute", _capture_sql)
        try:
            res = await client.post(
                "/api/v1/alerts",
                json=_sample_alert("CAN-P5-BEGIN-IMM"),
                headers={"X-API-Key": INGESTOR_KEY},
            )
        finally:
            event.remove(
                app.state.db_manager.engine.sync_engine,
                "before_cursor_execute",
                _capture_sql,
            )

        assert res.status_code == 202
        inv_id = res.json()["investigation_id"]
        assert any(stmt.upper() == "BEGIN IMMEDIATE" for stmt in executed_sql), executed_sql
        # Ensure BEGIN IMMEDIATE preceded the very first SELECT/INSERT in the ingestion request
        begin_idx = next(
            i for i, stmt in enumerate(executed_sql) if stmt.upper() == "BEGIN IMMEDIATE"
        )
        assert begin_idx == 0, f"Expected BEGIN IMMEDIATE first, got {executed_sql[:5]}"

        audit_res = await client.get(
            f"/api/v1/investigations/{inv_id}/audit",
            headers={"X-API-Key": ANALYST_KEY},
        )
        assert audit_res.status_code == 200
        assert audit_res.json()["count"] == 1
        assert audit_res.json()["items"][0]["event_type"] == "investigation_queued"
        assert audit_res.json()["items"][0]["seq_id"] == 1
