"""Phase 6 backend integration tests: SSE replay, async /start, auth/me, filters, recovery."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any, TypeVar
from uuid import UUID

import httpx
import pytest
from pydantic import BaseModel, SecretStr
from sqlalchemy import update

from sentinel_ai.api import create_app
from sentinel_ai.config.settings import Settings
from sentinel_ai.domain.exceptions import KnowledgeStoreLockError
from sentinel_ai.domain.schemas.investigation import (
    ActionStep,
    BudgetUsage,
    DetectionRuleDraft,
    EvidenceClaim,
    InferredConclusion,
    MitreMapping,
    RemediationPlanOutput,
    RetrievedChunk,
    ThreatAnalysisOutput,
    TriageOutput,
)
from sentinel_ai.llm.budget import BudgetTracker
from sentinel_ai.llm.router import ModelTier, StructuredCallResult
from sentinel_ai.persistence.models import InvestigationORM
from sentinel_ai.persistence.repositories import SQLAuditRepository
from sentinel_ai.services.event_bus import InvestigationEventBus

TModel = TypeVar("TModel", bound=BaseModel)

INGESTOR_KEY = "sai_p6_ingestor_key_0001"
ANALYST_KEY = "sai_p6_analyst_key_0001"
LEAD_KEY = "sai_p6_lead_key_0001"
ADMIN_KEY = "sai_p6_admin_key_0001"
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


class _FakeLLM:
    def __init__(
        self,
        handler: Callable[[str, ModelTier, type[BaseModel], int], BaseModel],
        *,
        stage_delay_sec: float = 0.0,
    ) -> None:
        self._handler = handler
        self._counts: dict[str, int] = {}
        self._stage_delay_sec = stage_delay_sec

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
        if self._stage_delay_sec > 0:
            await asyncio.sleep(self._stage_delay_sec)
        if budget_tracker is not None:
            budget_tracker.check_available(stage=stage)
        idx = self._counts.get(stage, 0) + 1
        self._counts[stage] = idx
        parsed = self._handler(stage, tier, schema, idx)
        delta = BudgetUsage(prompt_tokens=80, completion_tokens=25, elapsed_ms=2, llm_calls=1)
        if budget_tracker is not None:
            budget_tracker.record_delta(delta)
        return StructuredCallResult(
            parsed=schema.model_validate(parsed.model_dump()),
            usage_delta=delta,
            provider="fake",
            model=f"fake-{tier}",
            used_fallback=False,
        )


class _FakeRetriever:
    def __init__(self) -> None:
        self.closed = False

    async def hybrid_search(
        self,
        *,
        collection: Any,
        query_text: str,
        filters: Any = None,
        top_k: int = 5,
    ) -> list[RetrievedChunk]:
        del query_text, filters, top_k
        return [
            RetrievedChunk(
                chunk_id=f"{collection}:T1059.001:0",
                collection=collection,
                external_id="T1059.001",
                title="PowerShell Execution Playbook",
                content="Inspect encoded PowerShell invocations and outbound C2 connections.",
                score=0.92,
                source="mitre_stix_seed",
                document_version="v1",
            )
        ]

    def close(self) -> None:
        self.closed = True


def _high_tp_handler(
    stage: str,
    _tier: ModelTier,
    _schema: type[BaseModel],
    _idx: int,
) -> BaseModel:
    if stage == "triage":
        return TriageOutput(
            alert_category="c2_beaconing",
            initial_severity="high",
            false_positive_likelihood=0.05,
            fast_path_close=False,
            investigation_scope="standard",
            rationale="Suspicious encoded PowerShell beaconing to external IP.",
        )
    if stage == "threat_analysis":
        return ThreatAnalysisOutput(
            verdict="true_positive",
            severity="high",
            confidence=0.88,
            executive_summary="Confirmed PowerShell C2 beacon targeting workstation.",
            observed_evidence=[
                EvidenceClaim(
                    statement="Encoded PowerShell spawned by winword.exe.",
                    evidence_refs=["ev_alert_process"],
                )
            ],
            inferred_conclusions=[
                InferredConclusion(
                    conclusion="Active C2 staging via encoded PowerShell.",
                    supporting_evidence_refs=["ev_alert_process"],
                    confidence=0.88,
                )
            ],
            mitre_mappings=[
                MitreMapping(
                    technique_id="T1059.001",
                    technique_name="PowerShell",
                    tactic="execution",
                    confidence=0.9,
                    evidence_refs=["ev_alert_process"],
                    rag_chunk_id="mitre_attack:T1059.001:0",
                )
            ],
        )
    if stage == "remediation":
        return RemediationPlanOutput(
            containment_steps=[
                ActionStep(
                    priority=1,
                    action="Isolate affected endpoint via EDR console (draft only).",
                    target="[INTERNAL_HOST_1]",
                    requires_human_approval=True,
                )
            ],
            eradication_recovery_steps=[
                ActionStep(
                    priority=2,
                    action="Revoke user sessions and rotate credentials.",
                    target="user-account",
                    requires_human_approval=True,
                )
            ],
            sigma_rules=[
                DetectionRuleDraft(
                    title="Suspicious Encoded PowerShell C2 Beacon",
                    format="sigma",
                    rule_body=VALID_SIGMA_YAML,
                    mitre_technique_ids=["T1059.001"],
                )
            ],
            escalation_notes="Escalate to Tier 2 IR upon analyst confirmation.",
        )
    raise AssertionError(f"Unexpected stage: {stage}")


def _make_settings(tmp_path: Path, *, rag_enabled: bool = False) -> Settings:
    api_keys = {
        INGESTOR_KEY: {"principal_id": "siem-bot", "role": "siem_ingestor"},
        ANALYST_KEY: {"principal_id": "analyst-1", "role": "soc_analyst"},
        LEAD_KEY: {"principal_id": "lead-1", "role": "soc_lead"},
        ADMIN_KEY: {"principal_id": "admin-1", "role": "admin"},
    }
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        sentinel_env="test",
        sentinel_api_keys_json=SecretStr(json.dumps(api_keys)),
        sentinel_database_url=f"sqlite+aiosqlite:///{(tmp_path / 'domain.db').as_posix()}",
        sentinel_checkpointer_url=(tmp_path / "checkpoints.db").as_posix(),
        sentinel_hitl_enabled=True,
        sentinel_hitl_policy="risk_gated",
        sentinel_rag_enabled=rag_enabled,
        sentinel_ti_mock_fallback=True,
    )


def _parse_sse_frames(raw_text: str) -> list[dict[str, Any]]:
    frames: list[dict[str, Any]] = []
    event_id: int | None = None
    event_name: str | None = None
    data_lines: list[str] = []
    for line in raw_text.splitlines():
        if line == "":
            if data_lines:
                frames.append(
                    {
                        "id": event_id,
                        "event": event_name,
                        "data": json.loads("\n".join(data_lines)),
                    }
                )
            event_id = None
            event_name = None
            data_lines = []
        elif line.startswith(":"):
            continue
        elif line.startswith("id:"):
            event_id = int(line.split(":", 1)[1].strip())
        elif line.startswith("event:"):
            event_name = line.split(":", 1)[1].strip()
        elif line.startswith("data:"):
            data_lines.append(line.split(":", 1)[1].strip())
    return frames


async def test_auth_me_all_roles_and_rbac_matrix(tmp_path: Path) -> None:
    """GET /api/v1/auth/me exposes role capabilities; siem_ingestor is blocked from /start & SSE."""
    settings = _make_settings(tmp_path)
    app = create_app(
        settings,
        llm_runner=_FakeLLM(_high_tp_handler),
        mcp_transport="in_process",
    )
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client,
    ):
        unauth = await client.get("/api/v1/auth/me")
        assert unauth.status_code == 401

        expected = {
            INGESTOR_KEY: ("siem-bot", "siem_ingestor", False, False, False, False),
            ANALYST_KEY: ("analyst-1", "soc_analyst", True, False, False, False),
            LEAD_KEY: ("lead-1", "soc_lead", True, True, True, False),
            ADMIN_KEY: ("admin-1", "admin", True, True, True, True),
        }
        for key, (pid, role, can_view, can_crit, can_verify, can_admin) in expected.items():
            res = await client.get("/api/v1/auth/me", headers={"X-API-Key": key})
            assert res.status_code == 200
            body = res.json()
            assert body["principal_id"] == pid
            assert body["role"] == role
            caps = body["capabilities"]
            assert caps["can_submit_alerts"] is True
            assert caps["can_view_investigations"] is can_view
            assert caps["can_approve_critical"] is can_crit
            assert caps["can_verify_audit"] is can_verify
            assert caps["can_view_admin_status"] is can_admin

        # Samples endpoint works for siem_ingestor
        samples = await client.get("/api/v1/alerts/samples", headers={"X-API-Key": INGESTOR_KEY})
        assert samples.status_code == 200
        assert samples.json()["count"] >= 3

        # Submit alert as siem_ingestor, verify /start and /events return 403 for siem_ingestor
        sample_env = samples.json()["items"][0]["envelope"]
        sub = await client.post(
            "/api/v1/alerts",
            headers={"X-API-Key": INGESTOR_KEY},
            json=sample_env,
        )
        assert sub.status_code == 202
        inv_id = sub.json()["investigation_id"]

        for method, path in (
            ("POST", f"/api/v1/investigations/{inv_id}/start"),
            ("GET", f"/api/v1/investigations/{inv_id}/events"),
        ):
            denied = await client.request(method, path, headers={"X-API-Key": INGESTOR_KEY})
            assert denied.status_code == 403


async def test_async_start_sse_stream_replay_json_fallback_and_filters(tmp_path: Path) -> None:
    """Async /start streams concise stage_completed SSE events, replays Last-Event-ID, & filters."""
    settings = _make_settings(tmp_path)
    retriever = _FakeRetriever()
    app = create_app(
        settings,
        llm_runner=_FakeLLM(_high_tp_handler, stage_delay_sec=0.05),
        mcp_transport="in_process",
        knowledge_retriever=retriever,
    )
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client,
    ):
        payload = json.loads(SAMPLE_C2_PATH.read_text(encoding="utf-8"))
        sub = await client.post(
            "/api/v1/alerts",
            headers={"X-API-Key": ANALYST_KEY},
            json=payload,
        )
        assert sub.status_code == 202
        inv_id = sub.json()["investigation_id"]

        # Severity & source filters work even while queued (uses source_severity fallback)
        inv_filtered = await client.get(
            "/api/v1/investigations?status=queued&severity=high",
            headers={"X-API-Key": ANALYST_KEY},
        )
        assert inv_filtered.status_code == 200
        assert inv_filtered.json()["count"] == 1

        alert_filtered = await client.get(
            "/api/v1/alerts?severity=high&source_system=canonical",
            headers={"X-API-Key": ANALYST_KEY},
        )
        assert alert_filtered.status_code == 200
        assert alert_filtered.json()["count"] == 1

        # Start asynchronously -> 202 Accepted; immediate duplicate -> 409 Conflict
        started = await client.post(
            f"/api/v1/investigations/{inv_id}/start",
            headers={"X-API-Key": ANALYST_KEY},
        )
        assert started.status_code == 202
        assert started.json()["status"] == "running"
        assert started.json()["stream_url"] == f"/api/v1/investigations/{inv_id}/events"

        dup = await client.post(
            f"/api/v1/investigations/{inv_id}/start",
            headers={"X-API-Key": ANALYST_KEY},
        )
        assert dup.status_code == 409

        # Consume live SSE stream until Gate 1 approval_required closes it
        sse_res = await client.get(
            f"/api/v1/investigations/{inv_id}/events",
            headers={"X-API-Key": ANALYST_KEY, "Accept": "text/event-stream"},
        )
        assert sse_res.status_code == 200
        assert sse_res.headers["content-type"].startswith("text/event-stream")
        frames = _parse_sse_frames(sse_res.text)
        seqs = [f["id"] for f in frames]
        assert seqs == list(range(1, len(seqs) + 1)), f"Expected contiguous seq_ids, got {seqs}"

        event_types = [f["event"] for f in frames]
        assert "stage_completed" in event_types
        assert event_types[-1] == "approval_required"
        stage_names = [
            f["data"]["stage_name"] for f in frames if f["event"] == "stage_completed"
        ]
        assert "triage" in stage_names
        assert "threat_analysis" in stage_names

        # Verify SSE frames strictly follow the allowlisted InvestigationProgressEvent schema
        expected_top_keys = {
            "investigation_id",
            "seq_id",
            "event_type",
            "stage_name",
            "created_at",
            "summary",
        }
        for frame in frames:
            assert set(frame["data"].keys()) == expected_top_keys
            summary = frame["data"]["summary"]
            for val in summary.values():
                assert isinstance(val, (str, int, float, bool))
            assert "comments" not in summary
            assert "previous_state" not in summary
            assert "updated_state" not in summary
            assert "checkpoint_interrupt_id" not in summary
            assert "approval_id" not in summary

        # Verify Last-Event-ID replay returns strictly seq > 3 with zero gaps or duplicates
        replay_res = await client.get(
            f"/api/v1/investigations/{inv_id}/events",
            headers={
                "X-API-Key": ANALYST_KEY,
                "Accept": "text/event-stream",
                "Last-Event-ID": "3",
            },
        )
        replay_frames = _parse_sse_frames(replay_res.text)
        assert [f["id"] for f in replay_frames] == seqs[3:]

        # Verify JSON batch fallback mode
        json_res = await client.get(
            f"/api/v1/investigations/{inv_id}/events?after_seq=3",
            headers={"X-API-Key": ANALYST_KEY, "Accept": "application/json"},
        )
        assert json_res.status_code == 200
        batch = json_res.json()
        assert batch["status"] == "awaiting_approval"
        assert [item["seq_id"] for item in batch["items"]] == seqs[3:]

        # Verify paused InvestigationRecord exposes evidence, provenance, & RAG knowledge
        inv_detail = await client.get(
            f"/api/v1/investigations/{inv_id}",
            headers={"X-API-Key": ANALYST_KEY},
        )
        detail = inv_detail.json()
        assert detail["status"] == "awaiting_approval"
        assert detail["last_completed_stage"] == "threat_analysis"
        assert len(detail["evidence_items"]) >= 1
        assert len(detail["retrieved_knowledge"]) >= 1

    # Caller-injected retriever must NEVER be closed by create_app() shutdown
    assert retriever.closed is False


async def test_astream_phase5_parity_across_restart_and_owned_rag_degradation(
    tmp_path: Path,
    monkeypatch: Any,
) -> None:
    """astream preserves Gate 1 -> restart -> Gate 2 -> completed; locked RAG degrades cleanly."""
    settings = _make_settings(tmp_path, rag_enabled=True)

    def _fail_lock(_settings: Settings) -> Any:
        raise KnowledgeStoreLockError("Simulated embedded Qdrant file lock")

    monkeypatch.setattr("sentinel_ai.api.app.create_knowledge_retriever", _fail_lock)

    # Boot 1: RAG lock degrades gracefully; investigation pauses at Gate 1
    app1 = create_app(
        settings,
        llm_runner=_FakeLLM(_high_tp_handler),
        mcp_transport="in_process",
    )
    async with (
        app1.router.lifespan_context(app1),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app1),
            base_url="http://test",
        ) as client1,
    ):
        assert app1.state.investigation_runner.knowledge_retriever is None
        payload = json.loads(SAMPLE_C2_PATH.read_text(encoding="utf-8"))
        sub = await client1.post(
            "/api/v1/alerts",
            headers={"X-API-Key": ANALYST_KEY},
            json=payload,
        )
        inv_id = sub.json()["investigation_id"]
        run_res = await client1.post(
            f"/api/v1/investigations/{inv_id}/run",
            headers={"X-API-Key": ANALYST_KEY},
        )
        assert run_res.status_code == 200
        assert run_res.json()["investigation"]["status"] == "awaiting_approval"
        assert run_res.json()["pending_approval"]["gate_type"] == "verdict"

    # Boot 2: Fresh app instance resumes Gate 1 -> Gate 2 -> completed from checkpoints.db
    app2 = create_app(
        settings,
        llm_runner=_FakeLLM(_high_tp_handler),
        mcp_transport="in_process",
    )
    async with (
        app2.router.lifespan_context(app2),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app2),
            base_url="http://test",
        ) as client2,
    ):
        g1 = await client2.post(
            f"/api/v1/investigations/{inv_id}/approvals/verdict",
            headers={"X-API-Key": ANALYST_KEY, "Idempotency-Key": "p6-g1-key"},
            json={"decision": "approve", "comments": "Confirmed via C2 telemetry"},
        )
        assert g1.status_code == 200
        assert g1.json()["investigation_status"] == "awaiting_approval"
        assert g1.json()["next_pending_approval"]["gate_type"] == "remediation"

        g2 = await client2.post(
            f"/api/v1/investigations/{inv_id}/approvals/remediation",
            headers={"X-API-Key": ANALYST_KEY, "Idempotency-Key": "p6-g2-key"},
            json={"decision": "approve", "comments": "Draft approved for manual ticket"},
        )
        assert g2.status_code == 200
        assert g2.json()["investigation_status"] == "completed"

        verify = await client2.get(
            f"/api/v1/admin/audit/verify/{inv_id}",
            headers={"X-API-Key": LEAD_KEY},
        )
        assert verify.status_code == 200
        assert verify.json()["valid"] is True


async def test_retry_fresh_reset_and_idempotent_reconciliation(tmp_path: Path) -> None:
    """failed_retryable resets stale checkpoints on retry; reconciliation never duplicates audit."""
    settings = _make_settings(tmp_path)
    should_fail = {"flag": True}

    def _flaky_handler(
        stage: str,
        tier: ModelTier,
        schema: type[BaseModel],
        idx: int,
    ) -> BaseModel:
        if stage == "threat_analysis" and should_fail["flag"]:
            raise TimeoutError("Simulated transient LLM timeout")
        return _high_tp_handler(stage, tier, schema, idx)

    app = create_app(
        settings,
        llm_runner=_FakeLLM(_flaky_handler),
        mcp_transport="in_process",
    )
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client,
    ):
        payload = json.loads(SAMPLE_C2_PATH.read_text(encoding="utf-8"))
        sub = await client.post(
            "/api/v1/alerts",
            headers={"X-API-Key": ANALYST_KEY},
            json=payload,
        )
        inv_id = sub.json()["investigation_id"]

        # First attempt fails mid-run at threat_analysis -> failed_retryable
        started1 = await client.post(
            f"/api/v1/investigations/{inv_id}/start",
            headers={"X-API-Key": ANALYST_KEY},
        )
        assert started1.status_code == 202
        sse1 = await client.get(
            f"/api/v1/investigations/{inv_id}/events",
            headers={"X-API-Key": ANALYST_KEY, "Accept": "text/event-stream"},
        )
        frames1 = _parse_sse_frames(sse1.text)
        assert frames1[-1]["event"] == "investigation_failed"

        inv_after_fail = await client.get(
            f"/api/v1/investigations/{inv_id}",
            headers={"X-API-Key": ANALYST_KEY},
        )
        assert inv_after_fail.json()["status"] == "failed_retryable"

        # Simulate stale running row + run reconciliation twice -> zero duplicate failure audits
        async with app.state.db_manager.immediate_transaction() as session:
            await session.execute(
                update(InvestigationORM)
                .where(InvestigationORM.investigation_id == inv_id)
                .values(status="running")
            )
        await app.state.approval_service.reconcile_investigation(UUID(inv_id))
        await app.state.approval_service.reconcile_investigation(UUID(inv_id))
        audit_mid = await client.get(
            f"/api/v1/investigations/{inv_id}/audit",
            headers={"X-API-Key": ANALYST_KEY},
        )
        failed_events = [
            e for e in audit_mid.json()["items"] if e["event_type"] == "investigation_failed"
        ]
        assert len(failed_events) == 1

        # Second attempt succeeds cleanly with retry_mode=fresh_reset (stale checkpoint wiped)
        should_fail["flag"] = False
        started2 = await client.post(
            f"/api/v1/investigations/{inv_id}/start",
            headers={"X-API-Key": ANALYST_KEY},
        )
        assert started2.status_code == 202
        assert started2.json()["retry_mode"] == "fresh_reset"

        sse2 = await client.get(
            f"/api/v1/investigations/{inv_id}/events",
            headers={"X-API-Key": ANALYST_KEY, "Accept": "text/event-stream"},
        )
        frames2 = _parse_sse_frames(sse2.text)
        assert frames2[-1]["event"] == "approval_required"
        # Budget was reset cleanly (no double-counted stale checkpoint tokens)
        inv_ok = await client.get(
            f"/api/v1/investigations/{inv_id}",
            headers={"X-API-Key": ANALYST_KEY},
        )
        assert inv_ok.json()["status"] == "awaiting_approval"
        assert inv_ok.json()["budget_usage"]["llm_calls"] == 2


async def test_sse_payload_security_excludes_sensitive_audit_fields_and_scrubs_secrets(
    tmp_path: Path,
) -> None:
    """SSE and JSON /events expose only allowlisted, scrubbed summaries; /audit keeps full data."""
    settings = _make_settings(tmp_path)
    app = create_app(
        settings,
        llm_runner=_FakeLLM(_high_tp_handler),
        mcp_transport="in_process",
    )
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client,
    ):
        payload = json.loads(SAMPLE_C2_PATH.read_text(encoding="utf-8"))
        sub = await client.post(
            "/api/v1/alerts",
            headers={"X-API-Key": ANALYST_KEY},
            json=payload,
        )
        inv_id = sub.json()["investigation_id"]
        await client.post(
            f"/api/v1/investigations/{inv_id}/run",
            headers={"X-API-Key": ANALYST_KEY},
        )
        # Submit Gate 1 decision with analyst comments & idempotency key
        secret_comment = "Analyst verified C2 callback; internal note only."
        g1 = await client.post(
            f"/api/v1/investigations/{inv_id}/approvals/verdict",
            headers={"X-API-Key": ANALYST_KEY, "Idempotency-Key": "sensitive-idem-key-999"},
            json={"decision": "approve", "comments": secret_comment},
        )
        assert g1.status_code == 200

        # Append an audit event containing sensitive internal context & secret in reason_for_pause
        sensitive_reason = (
            "Host dc01.corp.local user jdoe@corp.local token AKIAIOSFODNN7EXAMPLE"
        )
        async with app.state.db_manager.immediate_transaction() as session:
            await SQLAuditRepository(session).append_event(
                investigation_id=UUID(inv_id),
                event_type="approval_required",
                stage_name="remediation_approval",
                actor_id="system",
                payload={
                    "gate_type": "remediation",
                    "reason_for_pause": sensitive_reason,
                    "approval_id": "ap-secret-1",
                    "checkpoint_interrupt_id": "ckpt-int-secret-1",
                    "previous_state": {"sensitive": True},
                    "updated_state": {"remediation_plan": {"steps": ["isolate"]}},
                },
            )

        sse_res = await client.get(
            f"/api/v1/investigations/{inv_id}/events",
            headers={"X-API-Key": ANALYST_KEY, "Accept": "text/event-stream"},
        )
        json_res = await client.get(
            f"/api/v1/investigations/{inv_id}/events?format=json",
            headers={"X-API-Key": ANALYST_KEY, "Accept": "application/json"},
        )
        assert sse_res.status_code == 200
        assert json_res.status_code == 200

        # Neither SSE nor JSON /events may leak comments, reason_for_pause, state dumps, or hashes
        for body_text in (sse_res.text, json_res.text):
            assert secret_comment not in body_text
            assert "sensitive-idem-key-999" not in body_text
            assert "reason_for_pause" not in body_text
            assert "dc01.corp.local" not in body_text
            assert "jdoe@corp.local" not in body_text
            assert "AKIAIOSFODNN7EXAMPLE" not in body_text
            assert "ckpt-int-secret-1" not in body_text
            assert "previous_state" not in body_text
            assert "updated_state" not in body_text
            assert "event_hash" not in body_text
            assert "prev_hash" not in body_text
            assert "actor_id" not in body_text

        frames = _parse_sse_frames(sse_res.text)
        decision_frames = [f for f in frames if f["event"] == "analyst_decision_recorded"]
        assert len(decision_frames) == 1
        assert decision_frames[0]["data"]["summary"] == {
            "decision": "approve",
            "gate_type": "verdict",
        }
        approval_frames = [f for f in frames if f["event"] == "approval_required"]
        assert len(approval_frames) >= 2
        for ap_frame in approval_frames:
            assert set(ap_frame["data"]["summary"].keys()) == {"gate_type"}
        assert frames[-1]["data"]["summary"] == {"gate_type": "remediation"}

        json_items = json_res.json()["items"]
        json_approvals = [item for item in json_items if item["event_type"] == "approval_required"]
        assert len(json_approvals) >= 2
        for ap_item in json_approvals:
            assert set(ap_item["summary"].keys()) == {"gate_type"}

        # Full audit records (including comments & reason_for_pause) remain on /audit
        audit_res = await client.get(
            f"/api/v1/investigations/{inv_id}/audit",
            headers={"X-API-Key": ANALYST_KEY},
        )
        assert audit_res.status_code == 200
        decision_audits = [
            e for e in audit_res.json()["items"] if e["event_type"] == "analyst_decision_recorded"
        ]
        assert decision_audits[0]["actor_id"] == "analyst-1"
        assert decision_audits[0]["payload"]["comments"] == secret_comment
        assert "previous_state" in decision_audits[0]["payload"]
        assert "event_hash" in decision_audits[0]
        assert audit_res.json()["items"][-1]["payload"]["reason_for_pause"] == sensitive_reason


async def test_event_bus_overflow_triggers_sse_gap_backfill_without_duplicates(
    tmp_path: Path,
) -> None:
    """When a subscriber queue overflows and drops live events, SSE backfills all seq_ids."""
    settings = _make_settings(tmp_path)
    app = create_app(
        settings,
        llm_runner=_FakeLLM(_high_tp_handler),
        mcp_transport="in_process",
    )
    # Tiny 2-slot queue so bursting 6 events deterministically overflows & drops 4 items
    tiny_bus = InvestigationEventBus(max_queue_size=2)
    app.state.event_bus = tiny_bus

    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client,
    ):
        payload = json.loads(SAMPLE_C2_PATH.read_text(encoding="utf-8"))
        sub = await client.post(
            "/api/v1/alerts",
            headers={"X-API-Key": ANALYST_KEY},
            json=payload,
        )
        inv_id_str = sub.json()["investigation_id"]
        inv_uuid = UUID(inv_id_str)

        # Put investigation into running state with seq 2 persisted
        async with app.state.db_manager.immediate_transaction() as session:
            await session.execute(
                update(InvestigationORM)
                .where(InvestigationORM.investigation_id == inv_id_str)
                .values(status="running")
            )
            await SQLAuditRepository(session).append_event(
                investigation_id=inv_uuid,
                event_type="stage_started",
                stage_name="orchestration",
                actor_id="analyst-1",
                payload={"retry_mode": "initial"},
            )

        collected_chunks: list[str] = []

        async def _consume_sse() -> None:
            async with client.stream(
                "GET",
                f"/api/v1/investigations/{inv_id_str}/events",
                headers={"X-API-Key": ANALYST_KEY, "Accept": "text/event-stream"},
            ) as resp:
                assert resp.status_code == 200
                async for text_chunk in resp.aiter_text():
                    collected_chunks.append(text_chunk)

        consumer_task = asyncio.create_task(_consume_sse())

        # Wait until SSE endpoint has subscribed to the tiny bus
        for _ in range(50):
            if tiny_bus.subscriber_count(inv_uuid) == 1:
                break
            await asyncio.sleep(0.01)
        assert tiny_bus.subscriber_count(inv_uuid) == 1

        # Persist seqs 3..8 in SQLite first
        burst_events = []
        stage_sequence = [
            ("stage_completed", "triage"),
            ("stage_completed", "enrich_threat_intel"),
            ("stage_completed", "enrich_soc_context"),
            ("stage_completed", "threat_analysis"),
            ("stage_completed", "verify_and_report"),
            ("investigation_completed", "verify_and_report"),
        ]
        async with app.state.db_manager.immediate_transaction() as session:
            audit_repo = SQLAuditRepository(session)
            for etype, stage in stage_sequence:
                burst_events.append(
                    await audit_repo.append_event(
                        investigation_id=inv_uuid,
                        event_type=etype,  # type: ignore[arg-type]
                        stage_name=stage,
                        actor_id="system",
                        payload={"stage": stage},
                    )
                )
            await session.execute(
                update(InvestigationORM)
                .where(InvestigationORM.investigation_id == inv_id_str)
                .values(status="completed")
            )

        # Publish all 6 synchronously in one event-loop tick -> queue(maxsize=2) drops seqs 3..6
        for ev in burst_events:
            tiny_bus.publish(ev)

        await asyncio.wait_for(consumer_task, timeout=5.0)
        frames = _parse_sse_frames("".join(collected_chunks))
        assert [f["id"] for f in frames] == [1, 2, 3, 4, 5, 6, 7, 8]
        assert frames[-1]["event"] == "investigation_completed"


async def test_owned_rag_retriever_closed_on_startup_failure_and_narrow_except(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Owned retriever closes if startup fails before yield; unexpected errors propagate."""
    settings = _make_settings(tmp_path, rag_enabled=True)
    owned_fake = _FakeRetriever()

    monkeypatch.setattr(
        "sentinel_ai.api.app.create_knowledge_retriever",
        lambda _settings: owned_fake,
    )

    async def _boom(*_args: Any, **_kwargs: Any) -> None:
        raise RuntimeError("Simulated DB bootstrap failure before yield")

    monkeypatch.setattr("sentinel_ai.api.app.initialize_soc_database", _boom)

    app = create_app(
        settings,
        llm_runner=_FakeLLM(_high_tp_handler),
        mcp_transport="in_process",
    )
    with pytest.raises(RuntimeError, match="Simulated DB bootstrap failure"):
        async with app.router.lifespan_context(app):
            pass

    assert owned_fake.closed is True

    # Unexpected programming errors during retriever init must NOT be swallowed
    def _programming_bug(_settings: Settings) -> Any:
        raise TypeError("Unexpected programming bug")

    monkeypatch.setattr("sentinel_ai.api.app.create_knowledge_retriever", _programming_bug)
    app_bug = create_app(
        settings,
        llm_runner=_FakeLLM(_high_tp_handler),
        mcp_transport="in_process",
    )
    with pytest.raises(TypeError, match="Unexpected programming bug"):
        async with app_bug.router.lifespan_context(app_bug):
            pass
