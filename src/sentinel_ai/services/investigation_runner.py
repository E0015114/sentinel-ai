"""End-to-end investigation execution service binding LangGraph, checkpointer, MCP, and SQLite."""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import httpx
import structlog
from langgraph.types import Command

from sentinel_ai.config.logging import get_logger
from sentinel_ai.config.settings import Settings
from sentinel_ai.domain.exceptions import (
    InvalidStateTransitionError,
    InvestigationTimeoutError,
    LLMBudgetExceededError,
    LLMProviderUnavailableError,
    ResourceNotFoundError,
    SentinelError,
)
from sentinel_ai.domain.ports.retriever import KnowledgeRetriever
from sentinel_ai.domain.schemas.alert import CanonicalAlert, RawAlertEnvelope
from sentinel_ai.domain.schemas.approval import ApprovalRecord, InterruptPayload
from sentinel_ai.domain.schemas.investigation import (
    BudgetUsage,
    FinalInvestigationReport,
    InvestigationRecord,
)
from sentinel_ai.domain.schemas.remediation import compute_remediation_digest
from sentinel_ai.llm.budget import BudgetTracker
from sentinel_ai.llm.router import LLMRouter, StructuredLLMRunner
from sentinel_ai.orchestration.graph import DEFAULT_RECURSION_LIMIT, build_investigation_graph
from sentinel_ai.orchestration.mcp_client import InvestigationMCPContext, MCPTransportMode
from sentinel_ai.orchestration.normalizers import default_normalizer_registry
from sentinel_ai.orchestration.state import InvestigationRuntime, InvestigationState
from sentinel_ai.persistence.bootstrap import (
    DEFAULT_ALLOWLISTS_SEED_PATH,
    DEFAULT_ASSETS_SEED_PATH,
    initialize_soc_database,
)
from sentinel_ai.persistence.checkpointer import CheckpointerManager, create_checkpointer_manager
from sentinel_ai.persistence.database import DatabaseManager, create_database_manager
from sentinel_ai.persistence.repositories import (
    SQLAlertRepository,
    SQLApprovalRepository,
    SQLAuditRepository,
    SQLInvestigationRepository,
)
from sentinel_ai.security.mitre_validator import MitreCatalog, get_default_mitre_catalog
from sentinel_ai.security.redactor import Redactor
from sentinel_ai.services.alert_ingestion import AlertIngestionService

logger = get_logger(__name__)


@dataclass(frozen=True)
class InvestigationRunOutcome:
    """Result of executing a LangGraph investigation (completed or paused at HITL)."""

    record: InvestigationRecord
    final_state: dict[str, Any]
    report: FinalInvestigationReport | None
    correlation_id: str
    pending_approval: ApprovalRecord | None = None


def extract_interrupt_info(result: dict[str, Any]) -> tuple[str, InterruptPayload] | None:
    """Extract (checkpoint_interrupt_id, InterruptPayload) from a paused LangGraph result.

    Fails explicitly if LangGraph emits an interrupt without a stable non-empty ID.
    """
    raw_interrupts = result.get("__interrupt__")
    if not raw_interrupts:
        return None
    first = raw_interrupts[0]
    raw_id = getattr(first, "id", None)
    interrupt_id = str(raw_id).strip() if raw_id is not None else ""
    if not interrupt_id:
        raise SentinelError(
            "LangGraph returned an interrupt without a stable interrupt ID.",
            error_code="ERR_MISSING_INTERRUPT_ID",
        )
    value = getattr(first, "value", first)
    payload = InterruptPayload.model_validate(value)
    return interrupt_id, payload


def build_pause_previous_state(
    payload: InterruptPayload,
    state: dict[str, Any],
) -> dict[str, Any]:
    """Capture structured pre-decision state snapshot for approval & audit history."""
    if payload.gate_type == "remediation":
        plan = payload.proposed_remediation or state.get("remediation_plan")
        plan_json = plan.model_dump(mode="json") if plan is not None else None
        digest = (
            payload.proposed_remediation_digest
            or (compute_remediation_digest(plan) if plan is not None else None)
        )
        return {
            "status": "awaiting_approval",
            "gate_type": "remediation",
            "verdict": payload.proposed_verdict,
            "severity": payload.proposed_severity,
            "verification_status": payload.verification_status,
            "remediation_plan_digest": digest,
            "remediation_plan": plan_json,
            "containment_count": len(plan.containment_steps) if plan else 0,
            "eradication_count": len(plan.eradication_recovery_steps) if plan else 0,
            "sigma_count": len(plan.sigma_rules) if plan else 0,
        }

    analysis = state.get("threat_analysis")
    evidence_ids = [ev.evidence_id for ev in state.get("evidence_items", [])]
    return {
        "status": "awaiting_approval",
        "gate_type": "verdict",
        "model_verdict": analysis.verdict if analysis is not None else payload.proposed_verdict,
        "model_severity": analysis.severity if analysis is not None else payload.proposed_severity,
        "model_confidence": (
            analysis.confidence if analysis is not None else payload.confidence
        ),
        "mitre_ids": list(payload.mitre_ids),
        "supporting_evidence_ids": evidence_ids[:20],
    }


def build_paused_investigation_record(
    record: InvestigationRecord,
    *,
    state: dict[str, Any],
    payload: InterruptPayload,
    approval: ApprovalRecord,
) -> InvestigationRecord:
    """Build updated InvestigationRecord snapshot when paused at a HITL gate."""
    hydrated_payload = payload.model_copy(update={"approval_id": approval.approval_id})
    analysis = state.get("threat_analysis")
    eff_verdict = state.get("effective_verdict") or (
        analysis.verdict if analysis is not None else payload.proposed_verdict
    )
    eff_severity = state.get("effective_severity") or (
        analysis.severity if analysis is not None else payload.proposed_severity
    )
    rem_status = (
        "pending"
        if payload.gate_type == "remediation"
        else state.get("remediation_approval_status", "not_required")
    )
    return record.model_copy(
        update={
            "status": "awaiting_approval",
            "verdict": eff_verdict,
            "severity": eff_severity,
            "confidence": analysis.confidence if analysis is not None else payload.confidence,
            "hitl_required": True,
            "active_approval_id": approval.approval_id,
            "remediation_approval_status": rem_status,
            "interrupt_payload": hydrated_payload,
            "triage_result": state.get("triage_result") or record.triage_result,
            "ioc_enrichments": list(state.get("ioc_enrichments") or record.ioc_enrichments),
            "soc_context": state.get("soc_context") or record.soc_context,
            "threat_analysis": analysis or record.threat_analysis,
            "remediation_plan": (
                payload.proposed_remediation
                if payload.proposed_remediation is not None
                else state.get("remediation_plan") or record.remediation_plan
            ),
            "budget_usage": state.get("budget_usage", record.budget_usage),
            "warnings": list(state.get("warnings", record.warnings)),
            "error_code": None,
            "completed_at": None,
        }
    )


def build_completed_investigation_record(
    record: InvestigationRecord,
    *,
    state: dict[str, Any],
    report: FinalInvestigationReport,
) -> InvestigationRecord:
    """Build updated InvestigationRecord snapshot when workflow reaches END cleanly."""
    return record.model_copy(
        update={
            "status": "completed",
            "verdict": report.verdict,
            "severity": report.severity,
            "confidence": report.confidence,
            "hitl_required": bool(
                state.get("hitl_required", False)
                or record.hitl_required
                or report.analyst_decision is not None
                or report.remediation_decision is not None
            ),
            "active_approval_id": None,
            "remediation_approval_status": report.remediation_approval_status,
            "interrupt_payload": None,
            "triage_result": state.get("triage_result") or record.triage_result,
            "ioc_enrichments": list(report.ioc_enrichments),
            "soc_context": report.soc_context,
            "threat_analysis": state.get("threat_analysis") or record.threat_analysis,
            "remediation_plan": report.remediation_plan,
            "final_report": report,
            "budget_usage": state.get("budget_usage", record.budget_usage),
            "warnings": list(state.get("warnings", report.warnings)),
            "error_code": None,
            "completed_at": datetime.now(UTC),
        }
    )


class InvestigationRunnerService:
    """Executes and resumes LangGraph investigations with SQLite checkpointing and audit logs."""

    def __init__(
        self,
        settings: Settings,
        *,
        db_manager: DatabaseManager | None = None,
        checkpointer_manager: CheckpointerManager | None = None,
        hitl_enabled: bool | None = None,
        llm_runner: StructuredLLMRunner | None = None,
        mcp_transport: MCPTransportMode = "stdio",
        http_transport: httpx.AsyncBaseTransport | None = None,
        mitre_catalog: MitreCatalog | None = None,
        knowledge_retriever: KnowledgeRetriever | None = None,
        assets_seed_path: Path | None = DEFAULT_ASSETS_SEED_PATH,
        allowlists_path: Path = DEFAULT_ALLOWLISTS_SEED_PATH,
    ) -> None:
        self._settings = settings
        self._db_manager = (
            db_manager
            if db_manager is not None
            else create_database_manager(settings.sentinel_database_url)
        )
        self._owns_db_manager = db_manager is None
        self._hitl_enabled = (
            settings.sentinel_hitl_enabled if hitl_enabled is None else hitl_enabled
        )
        self._checkpointer_manager = checkpointer_manager
        self._owns_checkpointer = False
        if self._checkpointer_manager is None and self._hitl_enabled:
            self._checkpointer_manager = create_checkpointer_manager(
                settings.sentinel_checkpointer_url
            )
            self._owns_checkpointer = True
        self._llm_runner: StructuredLLMRunner = (
            llm_runner if llm_runner is not None else LLMRouter(settings)
        )
        self._mcp_transport = mcp_transport
        self._http_transport = http_transport
        self._mitre_catalog = (
            mitre_catalog if mitre_catalog is not None else get_default_mitre_catalog()
        )
        self._knowledge_retriever = knowledge_retriever
        self._assets_seed_path = assets_seed_path
        self._allowlists_path = allowlists_path
        self._inflight_tasks: set[asyncio.Task[Any]] = set()

    @property
    def db_manager(self) -> DatabaseManager:
        """Return the active DatabaseManager."""
        return self._db_manager

    @property
    def checkpointer_manager(self) -> CheckpointerManager | None:
        """Return the active CheckpointerManager (if configured)."""
        return self._checkpointer_manager

    @property
    def hitl_enabled(self) -> bool:
        """Return True if HITL interrupt gates are active for this runner."""
        return self._hitl_enabled

    async def ensure_checkpointer(self) -> CheckpointerManager | None:
        """Lazily initialize the CheckpointerManager when present."""
        if self._checkpointer_manager is None:
            return None
        if not self._checkpointer_manager.is_initialized:
            await self._checkpointer_manager.initialize()
        return self._checkpointer_manager

    async def drain_inflight_tasks(self, timeout_sec: float = 10.0) -> None:
        """Wait for shielded in-flight tasks before closing SQLite handles on shutdown."""
        if not self._inflight_tasks:
            return
        pending = list(self._inflight_tasks)
        _, still_pending = await asyncio.wait(pending, timeout=timeout_sec)
        for task in still_pending:
            task.cancel()
        if still_pending:
            await asyncio.gather(*still_pending, return_exceptions=True)

    async def close(self) -> None:
        """Drain shielded tasks and close owned checkpointer / DB resources cleanly."""
        await self.drain_inflight_tasks()
        if self._owns_checkpointer and self._checkpointer_manager is not None:
            await self._checkpointer_manager.close()
        if self._owns_db_manager:
            await self._db_manager.dispose()

    def _track_task(self, task: asyncio.Task[Any]) -> None:
        self._inflight_tasks.add(task)
        task.add_done_callback(self._inflight_tasks.discard)

    async def run_for_raw_alert(
        self,
        envelope: RawAlertEnvelope,
        *,
        actor_id: str = "cli",
        correlation_id: str | None = None,
        restore_internal_entities: bool = False,
    ) -> InvestigationRunOutcome:
        """Idempotently ingest a RawAlertEnvelope and execute the LangGraph investigation."""
        await initialize_soc_database(
            self._db_manager,
            assets_seed_path=self._assets_seed_path,
        )
        registry = default_normalizer_registry()
        async with self._db_manager.immediate_transaction() as session:
            ingest_svc = AlertIngestionService(
                alert_repo=SQLAlertRepository(session),
                investigation_repo=SQLInvestigationRepository(session),
                audit_repo=SQLAuditRepository(session),
                normalizer_registry=registry,
                settings=self._settings,
                transaction=session,
            )
            submission = await ingest_svc.submit_alert(envelope, actor_id=actor_id)

        return await self.run_for_investigation_id(
            submission.investigation.investigation_id,
            correlation_id=correlation_id,
            restore_internal_entities=restore_internal_entities,
        )

    async def run_for_alert_file(
        self,
        alert_file: Path,
        *,
        actor_id: str = "cli",
        correlation_id: str | None = None,
        restore_internal_entities: bool = False,
    ) -> InvestigationRunOutcome:
        """Load a sample SIEM alert JSON file and execute the full investigation."""
        payload = json.loads(alert_file.read_text(encoding="utf-8"))
        envelope = RawAlertEnvelope.model_validate(payload)
        return await self.run_for_raw_alert(
            envelope,
            actor_id=actor_id,
            correlation_id=correlation_id,
            restore_internal_entities=restore_internal_entities,
        )

    async def run_for_investigation_id(
        self,
        investigation_id: UUID,
        *,
        actor_id: str = "system",
        correlation_id: str | None = None,
        restore_internal_entities: bool = False,
    ) -> InvestigationRunOutcome:
        """Execute LangGraph orchestration for an existing queued/retryable investigation."""
        await initialize_soc_database(
            self._db_manager,
            assets_seed_path=self._assets_seed_path,
        )
        await self.ensure_checkpointer()

        corr_id = correlation_id or str(uuid4())
        async with self._db_manager.immediate_transaction() as session:
            inv_repo = SQLInvestigationRepository(session)
            alert_repo = SQLAlertRepository(session)
            audit_repo = SQLAuditRepository(session)
            record = await inv_repo.get_by_id(investigation_id)
            if record is None:
                raise ResourceNotFoundError(
                    f"Investigation '{investigation_id}' not found",
                    details={"investigation_id": str(investigation_id)},
                )
            if record.status not in {"queued", "failed_retryable"}:
                raise InvalidStateTransitionError(
                    f"Investigation '{investigation_id}' cannot be started from status "
                    f"'{record.status}'",
                    details={
                        "investigation_id": str(investigation_id),
                        "status": record.status,
                    },
                )
            alert: CanonicalAlert | None = record.canonical_alert
            if alert is None:
                alert = await alert_repo.get_by_id(record.alert_id)
            if alert is None:
                raise ResourceNotFoundError(
                    f"Canonical alert '{record.alert_id}' not found for investigation "
                    f"'{investigation_id}'",
                    details={"alert_id": str(record.alert_id)},
                )

            previous_status = record.status
            started_at = datetime.now(UTC)
            running_record = record.model_copy(
                update={
                    "status": "running",
                    "canonical_alert": alert,
                    "error_code": None,
                    "started_at": started_at,
                }
            )
            await inv_repo.update(running_record)
            await audit_repo.append_event(
                investigation_id=investigation_id,
                event_type="stage_started",
                stage_name="orchestration",
                actor_id=actor_id,
                payload={
                    "correlation_id": corr_id,
                    "hitl_enabled": self._hitl_enabled,
                    "previous_state": {"status": previous_status},
                    "updated_state": {"status": "running"},
                },
            )

        # Shield execution + atomic Domain DB commit from HTTP client disconnects
        task = asyncio.create_task(
            self._execute_and_persist(
                record=running_record,
                alert=alert,
                correlation_id=corr_id,
                restore_internal_entities=restore_internal_entities,
            )
        )
        self._track_task(task)
        try:
            return await asyncio.wait_for(
                asyncio.shield(task),
                timeout=float(self._settings.sentinel_investigation_timeout_sec),
            )
        except TimeoutError as exc:
            raise InvestigationTimeoutError(
                f"Investigation '{investigation_id}' exceeded request timeout "
                f"({self._settings.sentinel_investigation_timeout_sec}s); durable execution "
                "continues safely in the background.",
                details={"investigation_id": str(investigation_id)},
            ) from exc

    async def resume_graph(
        self,
        *,
        investigation_id: UUID,
        resume_value: dict[str, Any],
        correlation_id: str | None = None,
        restore_internal_entities: bool = False,
    ) -> dict[str, Any]:
        """Resume a paused LangGraph checkpoint via Command(resume=...) with fresh runtime."""
        ckpt_mgr = await self.ensure_checkpointer()
        if ckpt_mgr is None:
            raise SentinelError(
                "Cannot resume investigation without an initialized SQLite checkpointer.",
                error_code="ERR_CHECKPOINTER_UNAVAILABLE",
            )

        corr_id = correlation_id or str(uuid4())
        structlog.contextvars.bind_contextvars(
            investigation_id=str(investigation_id),
            correlation_id=corr_id,
        )
        try:
            async with InvestigationMCPContext(
                self._settings,
                transport=self._mcp_transport,
                db_manager=self._db_manager,
                http_transport=self._http_transport,
                assets_seed_path=self._assets_seed_path,
                allowlists_path=self._allowlists_path,
            ) as mcp_ctx:
                if mcp_ctx.ti_client is None or mcp_ctx.soc_client is None:
                    raise SentinelError("Failed to initialize MCP client sessions.")

                runtime = self._build_runtime(
                    ti_client=mcp_ctx.ti_client,
                    soc_client=mcp_ctx.soc_client,
                    restore_internal_entities=restore_internal_entities,
                )
                graph = build_investigation_graph(runtime, checkpointer=ckpt_mgr.saver)
                config: dict[str, Any] = {
                    "configurable": {"thread_id": str(investigation_id)},
                    "recursion_limit": DEFAULT_RECURSION_LIMIT,
                }
                result: dict[str, Any] = await asyncio.wait_for(
                    graph.ainvoke(Command(resume=resume_value), config=config),
                    timeout=float(self._settings.sentinel_investigation_timeout_sec),
                )
                return dict(result)
        finally:
            structlog.contextvars.unbind_contextvars("investigation_id", "correlation_id")

    async def get_checkpoint_snapshot(self, investigation_id: UUID) -> Any | None:
        """Inspect persisted LangGraph StateSnapshot for crash reconciliation (read-only)."""
        ckpt_mgr = await self.ensure_checkpointer()
        if ckpt_mgr is None:
            return None
        # Minimal placeholder runtime (no nodes are executed by aget_state)
        runtime = InvestigationRuntime(
            settings=self._settings,
            llm_runner=self._llm_runner,
            ti_client=None,  # type: ignore[arg-type]
            soc_client=None,  # type: ignore[arg-type]
            redactor=Redactor(
                internal_domains=self._settings.get_internal_domains(),
                mask_pii=self._settings.sentinel_pii_redaction_enabled,
            ),
            budget_tracker=BudgetTracker(
                max_tokens=self._settings.sentinel_max_tokens_per_investigation,
                max_wall_clock_sec=self._settings.sentinel_investigation_timeout_sec,
            ),
            mitre_catalog=self._mitre_catalog,
            knowledge_retriever=self._knowledge_retriever,
            allowlists_path=self._allowlists_path,
            hitl_enabled=self._hitl_enabled,
            hitl_policy=self._settings.sentinel_hitl_policy,
        )
        graph = build_investigation_graph(runtime, checkpointer=ckpt_mgr.saver)
        config: dict[str, Any] = {"configurable": {"thread_id": str(investigation_id)}}
        return await graph.aget_state(config)

    def _build_runtime(
        self,
        *,
        ti_client: Any,
        soc_client: Any,
        restore_internal_entities: bool,
    ) -> InvestigationRuntime:
        return InvestigationRuntime(
            settings=self._settings,
            llm_runner=self._llm_runner,
            ti_client=ti_client,
            soc_client=soc_client,
            redactor=Redactor(
                internal_domains=self._settings.get_internal_domains(),
                mask_pii=self._settings.sentinel_pii_redaction_enabled,
            ),
            budget_tracker=BudgetTracker(
                max_tokens=self._settings.sentinel_max_tokens_per_investigation,
                max_wall_clock_sec=self._settings.sentinel_investigation_timeout_sec,
            ),
            mitre_catalog=self._mitre_catalog,
            knowledge_retriever=self._knowledge_retriever,
            allowlists_path=self._allowlists_path,
            restore_internal_entities=restore_internal_entities,
            hitl_enabled=self._hitl_enabled,
            hitl_policy=self._settings.sentinel_hitl_policy,
        )

    async def _execute_and_persist(
        self,
        *,
        record: InvestigationRecord,
        alert: CanonicalAlert,
        correlation_id: str,
        restore_internal_entities: bool,
    ) -> InvestigationRunOutcome:
        structlog.contextvars.bind_contextvars(
            investigation_id=str(record.investigation_id),
            alert_id=str(alert.alert_id),
            correlation_id=correlation_id,
        )
        try:
            logger.info(
                "investigation_execution_started",
                source_system=alert.source_system,
                external_alert_id=alert.external_alert_id,
                mcp_transport=self._mcp_transport,
                hitl_enabled=self._hitl_enabled,
                restore_internal_entities=restore_internal_entities,
            )

            ckpt_mgr = await self.ensure_checkpointer()
            saver = ckpt_mgr.saver if ckpt_mgr is not None else None

            async with InvestigationMCPContext(
                self._settings,
                transport=self._mcp_transport,
                db_manager=self._db_manager,
                http_transport=self._http_transport,
                assets_seed_path=self._assets_seed_path,
                allowlists_path=self._allowlists_path,
            ) as mcp_ctx:
                if mcp_ctx.ti_client is None or mcp_ctx.soc_client is None:
                    raise SentinelError("Failed to initialize MCP client sessions.")

                runtime = self._build_runtime(
                    ti_client=mcp_ctx.ti_client,
                    soc_client=mcp_ctx.soc_client,
                    restore_internal_entities=restore_internal_entities,
                )

                graph = build_investigation_graph(runtime, checkpointer=saver)
                initial_state: InvestigationState = {
                    "investigation_id": str(record.investigation_id),
                    "alert_id": str(alert.alert_id),
                    "correlation_id": correlation_id,
                    "canonical_alert": alert,
                    "allowlist_match": None,
                    "allowlist_conflicts": [],
                    "prompt_injection_detected": False,
                    "prompt_injection_rules": [],
                    "triage_result": None,
                    "investigation_plan": None,
                    "ioc_enrichments": [],
                    "soc_context": None,
                    "soc_details": {},
                    "ti_degraded": False,
                    "soc_degraded": False,
                    "evidence_items": [],
                    "provenance_records": [],
                    "rag_evidence": [],
                    "rag_degraded": False,
                    "rag_failed_collections": [],
                    "threat_analysis": None,
                    "remediation_plan": None,
                    "sigma_validation_errors": {},
                    "hitl_required": False,
                    "verdict_decision": None,
                    "effective_verdict": None,
                    "effective_severity": None,
                    "remediation_decision": None,
                    "remediation_approval_status": "not_required",
                    "rejected_remediation_draft": None,
                    "rejected_remediation_digest": None,
                    "verification_result": None,
                    "verification_retries": 0,
                    "final_report": None,
                    "budget_usage": BudgetUsage(),
                    "warnings": [],
                    "errors": [],
                    "status": "running",
                }
                config: dict[str, Any] = {"recursion_limit": DEFAULT_RECURSION_LIMIT}
                if saver is not None:
                    config["configurable"] = {"thread_id": str(record.investigation_id)}

                final_state = await asyncio.wait_for(
                    graph.ainvoke(initial_state, config=config),
                    timeout=float(self._settings.sentinel_investigation_timeout_sec),
                )

            # Check if paused at a HITL gate (Tx-Pause: atomic single BEGIN IMMEDIATE commit)
            interrupt_info = extract_interrupt_info(final_state)
            if interrupt_info is not None:
                interrupt_id, payload = interrupt_info
                prev_state = build_pause_previous_state(payload, final_state)
                pending_record = ApprovalRecord(
                    investigation_id=record.investigation_id,
                    gate_type=payload.gate_type,
                    checkpoint_interrupt_id=interrupt_id,
                    status="pending",
                    proposed_payload=payload,
                    previous_state=prev_state,
                    previous_verdict=payload.proposed_verdict,
                    previous_severity=payload.proposed_severity,
                )
                async with self._db_manager.immediate_transaction() as session:
                    approval_repo = SQLApprovalRepository(session)
                    inv_repo = SQLInvestigationRepository(session)
                    audit_repo = SQLAuditRepository(session)

                    created_approval = await approval_repo.create_pending(pending_record)
                    paused_inv = build_paused_investigation_record(
                        record,
                        state=final_state,
                        payload=payload,
                        approval=created_approval,
                    )
                    persisted = await inv_repo.update(paused_inv)
                    stage = (
                        "remediation_approval"
                        if payload.gate_type == "remediation"
                        else "verdict_approval"
                    )
                    await audit_repo.append_event(
                        investigation_id=record.investigation_id,
                        event_type="approval_required",
                        stage_name=stage,
                        actor_id="system",
                        payload={
                            "approval_id": str(created_approval.approval_id),
                            "gate_type": payload.gate_type,
                            "checkpoint_interrupt_id": interrupt_id,
                            "reason_for_pause": payload.reason_for_pause,
                            "previous_state": {"status": "running"},
                            "updated_state": prev_state,
                        },
                    )

                logger.info(
                    "investigation_paused_for_approval",
                    gate_type=payload.gate_type,
                    approval_id=str(created_approval.approval_id),
                    proposed_verdict=payload.proposed_verdict,
                    proposed_severity=payload.proposed_severity,
                )
                return InvestigationRunOutcome(
                    record=persisted,
                    final_state=dict(final_state),
                    report=None,
                    correlation_id=correlation_id,
                    pending_approval=created_approval,
                )

            report: FinalInvestigationReport | None = final_state.get("final_report")
            if report is None:
                raise SentinelError(
                    "Investigation workflow ended without producing a FinalInvestigationReport.",
                    error_code="ERR_MISSING_FINAL_REPORT",
                    details={"investigation_id": str(record.investigation_id)},
                )

            completed_record = build_completed_investigation_record(
                record,
                state=final_state,
                report=report,
            )
            async with self._db_manager.immediate_transaction() as session:
                inv_repo = SQLInvestigationRepository(session)
                audit_repo = SQLAuditRepository(session)
                persisted = await inv_repo.update(completed_record)
                await audit_repo.append_event(
                    investigation_id=record.investigation_id,
                    event_type="investigation_completed",
                    stage_name="verify_and_report",
                    actor_id="system",
                    payload={
                        "verdict": persisted.verdict,
                        "severity": persisted.severity,
                        "confidence": persisted.confidence,
                        "verification_status": report.verification_status,
                        "remediation_approval_status": report.remediation_approval_status,
                        "llm_calls": persisted.budget_usage.llm_calls,
                        "total_tokens": persisted.budget_usage.total_tokens,
                    },
                )

            logger.info(
                "investigation_execution_completed",
                status=persisted.status,
                verdict=persisted.verdict,
                severity=persisted.severity,
                llm_calls=persisted.budget_usage.llm_calls,
                total_tok_count=persisted.budget_usage.total_tokens,
            )
            return InvestigationRunOutcome(
                record=persisted,
                final_state=dict(final_state),
                report=report,
                correlation_id=correlation_id,
                pending_approval=None,
            )
        except Exception as exc:
            is_retryable = isinstance(
                exc,
                (TimeoutError, LLMProviderUnavailableError, LLMBudgetExceededError),
            )
            if isinstance(exc, SentinelError):
                error_code = exc.error_code
            elif isinstance(exc, TimeoutError):
                error_code = "ERR_INVESTIGATION_TIMEOUT"
            else:
                error_code = "ERR_ORCHESTRATION_FAILED"
            failed_record = record.model_copy(
                update={
                    "status": "failed_retryable" if is_retryable else "failed",
                    "error_code": error_code,
                    "warnings": [
                        *record.warnings,
                        f"Investigation failed ({error_code}): {type(exc).__name__}",
                    ],
                    "completed_at": datetime.now(UTC),
                }
            )
            async with self._db_manager.immediate_transaction() as session:
                inv_repo = SQLInvestigationRepository(session)
                audit_repo = SQLAuditRepository(session)
                await inv_repo.update(failed_record)
                await audit_repo.append_event(
                    investigation_id=record.investigation_id,
                    event_type="investigation_failed",
                    stage_name="orchestration",
                    actor_id="system",
                    payload={
                        "status": failed_record.status,
                        "error_code": error_code,
                        "error_type": type(exc).__name__,
                    },
                )

            logger.error(
                "investigation_execution_failed",
                status=failed_record.status,
                error_code=error_code,
                error_type=type(exc).__name__,
            )
            raise
        finally:
            structlog.contextvars.unbind_contextvars(
                "investigation_id",
                "alert_id",
                "correlation_id",
            )
