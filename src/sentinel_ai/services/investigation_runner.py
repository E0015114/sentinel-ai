"""End-to-end investigation execution service binding LangGraph, MCP, LLM, and persistence."""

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

from sentinel_ai.config.logging import get_logger
from sentinel_ai.config.settings import Settings
from sentinel_ai.domain.exceptions import (
    LLMBudgetExceededError,
    LLMProviderUnavailableError,
    ResourceNotFoundError,
    SentinelError,
)
from sentinel_ai.domain.ports.retriever import KnowledgeRetriever
from sentinel_ai.domain.schemas.alert import CanonicalAlert, RawAlertEnvelope
from sentinel_ai.domain.schemas.investigation import (
    BudgetUsage,
    FinalInvestigationReport,
    InvestigationRecord,
)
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
from sentinel_ai.persistence.database import DatabaseManager, create_database_manager
from sentinel_ai.persistence.repositories import SQLAlertRepository, SQLInvestigationRepository
from sentinel_ai.security.mitre_validator import MitreCatalog, get_default_mitre_catalog
from sentinel_ai.security.redactor import Redactor
from sentinel_ai.services.alert_ingestion import AlertIngestionService

logger = get_logger(__name__)


@dataclass(frozen=True)
class InvestigationRunOutcome:
    """Result of executing a complete Phase 3 LangGraph investigation."""

    record: InvestigationRecord
    final_state: dict[str, Any]
    report: FinalInvestigationReport | None
    correlation_id: str


class InvestigationRunnerService:
    """Executes Phase 3 LangGraph investigations with correlation IDs and SQLite persistence."""

    def __init__(
        self,
        settings: Settings,
        *,
        db_manager: DatabaseManager | None = None,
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

    async def close(self) -> None:
        """Dispose the DatabaseManager if owned by this runner."""
        if self._owns_db_manager:
            await self._db_manager.dispose()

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
        async with self._db_manager.session() as session:
            ingest_svc = AlertIngestionService(
                alert_repo=SQLAlertRepository(session),
                investigation_repo=SQLInvestigationRepository(session),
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
        correlation_id: str | None = None,
        restore_internal_entities: bool = False,
    ) -> InvestigationRunOutcome:
        """Execute LangGraph orchestration for an existing persisted InvestigationRecord."""
        await initialize_soc_database(
            self._db_manager,
            assets_seed_path=self._assets_seed_path,
        )

        async with self._db_manager.session() as session:
            inv_repo = SQLInvestigationRepository(session)
            alert_repo = SQLAlertRepository(session)
            record = await inv_repo.get_by_id(investigation_id)
            if record is None:
                raise ResourceNotFoundError(
                    f"Investigation '{investigation_id}' not found",
                    details={"investigation_id": str(investigation_id)},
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
            await session.commit()

        corr_id = correlation_id or str(uuid4())
        return await self._execute_and_persist(
            record=running_record,
            alert=alert,
            correlation_id=corr_id,
            restore_internal_entities=restore_internal_entities,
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
                restore_internal_entities=restore_internal_entities,
            )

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

                runtime = InvestigationRuntime(
                    settings=self._settings,
                    llm_runner=self._llm_runner,
                    ti_client=mcp_ctx.ti_client,
                    soc_client=mcp_ctx.soc_client,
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
                )

                graph = build_investigation_graph(runtime)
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
                    "verification_result": None,
                    "verification_retries": 0,
                    "final_report": None,
                    "budget_usage": BudgetUsage(),
                    "warnings": [],
                    "errors": [],
                    "status": "running",
                }

                final_state = await asyncio.wait_for(
                    graph.ainvoke(
                        initial_state,
                        config={"recursion_limit": DEFAULT_RECURSION_LIMIT},
                    ),
                    timeout=float(self._settings.sentinel_investigation_timeout_sec),
                )

            report: FinalInvestigationReport | None = final_state.get("final_report")
            if report is None:
                raise SentinelError(
                    "Investigation workflow ended without producing a FinalInvestigationReport.",
                    error_code="ERR_MISSING_FINAL_REPORT",
                    details={"investigation_id": str(record.investigation_id)},
                )

            completed_record = record.model_copy(
                update={
                    "status": "completed",
                    "verdict": report.verdict,
                    "severity": report.severity,
                    "confidence": report.confidence,
                    "triage_result": final_state.get("triage_result"),
                    "ioc_enrichments": list(report.ioc_enrichments),
                    "soc_context": report.soc_context,
                    "threat_analysis": final_state.get("threat_analysis"),
                    "remediation_plan": report.remediation_plan,
                    "final_report": report,
                    "budget_usage": final_state.get("budget_usage", BudgetUsage()),
                    "warnings": list(final_state.get("warnings", [])),
                    "error_code": None,
                    "completed_at": datetime.now(UTC),
                }
            )
            async with self._db_manager.session() as session:
                inv_repo = SQLInvestigationRepository(session)
                persisted = await inv_repo.update(completed_record)
                await session.commit()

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
            async with self._db_manager.session() as session:
                inv_repo = SQLInvestigationRepository(session)
                await inv_repo.update(failed_record)
                await session.commit()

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
