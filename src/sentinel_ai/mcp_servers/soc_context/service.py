"""Strictly read-only SOC Context service backed by Phase 1 SQLite persistence.

All tool operations execute read-only SELECT queries against the Domain DB and
read-only lookups against knowledge/allowlists_seed.yml. Database schema and asset
inventory initialization delegates exclusively to persistence.bootstrap.initialize_soc_database.
"""

from __future__ import annotations

import asyncio
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast
from uuid import UUID

from sentinel_ai.config.logging import get_logger
from sentinel_ai.config.settings import Settings
from sentinel_ai.domain.schemas.alert import AssetContext, CanonicalAlert
from sentinel_ai.domain.schemas.investigation import InvestigationRecord, InvestigationStatus
from sentinel_ai.domain.schemas.mcp import SocContextResult
from sentinel_ai.mcp_servers.common.envelope import build_error_envelope, build_success_envelope
from sentinel_ai.persistence.bootstrap import (
    DEFAULT_ALLOWLISTS_SEED_PATH,
    DEFAULT_ASSETS_SEED_PATH,
    evaluate_allowlist,
    initialize_soc_database,
    load_allowlist_rules,
)
from sentinel_ai.persistence.database import DatabaseManager, create_database_manager
from sentinel_ai.persistence.repositories import (
    SQLAlertRepository,
    SQLAssetRepository,
    SQLInvestigationRepository,
)

logger = get_logger(__name__)

SERVER_NAME = "sentinel-soc-context"
DB_SOURCE_LABEL = "sqlite:sentinel_db"

_VALID_INVESTIGATION_STATUSES: frozenset[str] = frozenset(
    {
        "queued",
        "running",
        "awaiting_approval",
        "completed",
        "failed_retryable",
        "failed",
        "cancelled",
    }
)
_VALID_CRITICALITIES: frozenset[str] = frozenset({"low", "medium", "high", "crown_jewel"})


def _parse_uuid(raw: str, field_name: str) -> UUID:
    try:
        return UUID(raw.strip())
    except ValueError as exc:
        raise ValueError(f"Invalid UUID format for '{field_name}'") from exc


def _serialize_alert_summary(
    alert: CanonicalAlert,
    investigation: InvestigationRecord | None = None,
) -> dict[str, Any]:
    return {
        "alert_id": str(alert.alert_id),
        "external_alert_id": alert.external_alert_id,
        "source_system": alert.source_system,
        "title": alert.title,
        "source_severity": alert.source_severity,
        "alert_timestamp": alert.alert_timestamp.isoformat(),
        "hostname": alert.host.hostname if alert.host else None,
        "internal_ips": list(alert.host.internal_ips) if alert.host else [],
        "username": alert.user.username if alert.user else None,
        "defanged_iocs": [
            {
                "ioc_id": ioc.ioc_id,
                "ioc_type": ioc.ioc_type,
                "defanged_value": ioc.defanged_value,
                "scope": ioc.scope,
            }
            for ioc in alert.extracted_iocs[:25]
        ],
        "extracted_cves": list(alert.extracted_cves[:10]),
        "investigation_id": str(investigation.investigation_id) if investigation else None,
        "investigation_status": investigation.status if investigation else None,
    }


def _serialize_investigation_entry(
    record: InvestigationRecord,
    alert: CanonicalAlert | None,
) -> dict[str, Any]:
    return {
        "investigation_id": str(record.investigation_id),
        "alert_id": str(record.alert_id),
        "external_alert_id": alert.external_alert_id if alert else None,
        "alert_title": alert.title if alert else None,
        "hostname": alert.host.hostname if alert and alert.host else None,
        "status": record.status,
        "verdict": record.verdict,
        "severity": record.severity,
        "confidence": record.confidence,
        "hitl_required": record.hitl_required,
        "error_code": record.error_code,
        "started_at": record.started_at.isoformat() if record.started_at else None,
        "completed_at": record.completed_at.isoformat() if record.completed_at else None,
        "updated_at": record.updated_at.isoformat(),
    }


class SocContextService:
    """Read-only SOC context query service backed by Phase 1 SQLite repositories."""

    def __init__(
        self,
        settings: Settings,
        *,
        db_manager: DatabaseManager | None = None,
        assets_seed_path: Path | None = DEFAULT_ASSETS_SEED_PATH,
        allowlists_path: Path = DEFAULT_ALLOWLISTS_SEED_PATH,
    ) -> None:
        self._settings = settings
        self._known_secrets = settings.iter_secret_values()
        self._db_manager = (
            db_manager
            if db_manager is not None
            else create_database_manager(settings.sentinel_database_url)
        )
        self._owns_db_manager = db_manager is None
        self._assets_seed_path = assets_seed_path
        self._allowlists_path = allowlists_path
        self._initialized = False
        self._init_lock = asyncio.Lock()

    async def initialize(self) -> None:
        """Run the shared idempotent DB + asset-seed bootstrap once."""
        if self._initialized:
            return
        async with self._init_lock:
            if self._initialized:
                return
            await initialize_soc_database(
                self._db_manager,
                assets_seed_path=self._assets_seed_path,
            )
            self._initialized = True

    async def close(self) -> None:
        """Dispose the SQLAlchemy engine if owned by this service."""
        if self._owns_db_manager:
            await self._db_manager.dispose()

    async def search_alerts(
        self,
        *,
        query: str | None = None,
        hostname: str | None = None,
        username: str | None = None,
        ioc_value: str | None = None,
        severity: str | None = None,
        source_system: str | None = None,
        window_hours: int = 168,
        limit: int = 20,
    ) -> dict[str, Any]:
        """Read-only search over persisted Phase 1 alerts."""
        started = time.perf_counter()
        if window_hours < 1 or window_hours > 720:
            return self._validation_error(
                "soc_search_alerts",
                "window_hours must be between 1 and 720",
                started,
            )
        if limit < 1 or limit > 50:
            return self._validation_error(
                "soc_search_alerts",
                "limit must be between 1 and 50",
                started,
            )

        try:
            await self.initialize()
            async with self._db_manager.session() as session:
                alert_repo = SQLAlertRepository(session)
                inv_repo = SQLInvestigationRepository(session)
                alerts = await alert_repo.search(
                    query=query,
                    hostname=hostname,
                    username=username,
                    ioc_value=ioc_value,
                    severity=severity,
                    source_system=source_system,
                    window_hours=window_hours,
                    limit=limit,
                )
                serialized: list[dict[str, Any]] = []
                for alert in alerts:
                    inv = await inv_repo.get_by_alert_id(alert.alert_id)
                    serialized.append(_serialize_alert_summary(alert, inv))
        except Exception as exc:
            logger.error("soc_search_alerts_failed", error_type=type(exc).__name__)
            return build_error_envelope(
                server=SERVER_NAME,
                tool="soc_search_alerts",
                source=DB_SOURCE_LABEL,
                mode="error",
                error_code="ERR_SOC_DB_QUERY",
                error_message=f"Failed to query persisted alerts ({type(exc).__name__})",
                started_monotonic=started,
                known_secrets=self._known_secrets,
            )

        return build_success_envelope(
            server=SERVER_NAME,
            tool="soc_search_alerts",
            source=DB_SOURCE_LABEL,
            mode="local_db",
            data={
                "total_returned": len(serialized),
                "window_hours": window_hours,
                "alerts": serialized,
            },
            started_monotonic=started,
            is_mock=False,
            note="Read-only query against persisted Phase 1 SQLite alerts table.",
            known_secrets=self._known_secrets,
        )

    async def get_investigation_history(
        self,
        *,
        investigation_id: str | None = None,
        alert_id: str | None = None,
        status: str | None = None,
        hostname: str | None = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        """Read-only retrieval of persisted investigation history records."""
        started = time.perf_counter()
        if limit < 1 or limit > 50:
            return self._validation_error(
                "soc_get_investigation_history",
                "limit must be between 1 and 50",
                started,
            )

        parsed_inv_id: UUID | None = None
        parsed_alert_id: UUID | None = None
        normalized_status: InvestigationStatus | None = None
        try:
            if investigation_id and investigation_id.strip():
                parsed_inv_id = _parse_uuid(investigation_id, "investigation_id")
            if alert_id and alert_id.strip():
                parsed_alert_id = _parse_uuid(alert_id, "alert_id")
            if status and status.strip():
                lowered = status.strip().lower()
                if lowered not in _VALID_INVESTIGATION_STATUSES:
                    raise ValueError(
                        f"Invalid status '{status}'. Expected one of: "
                        f"{', '.join(sorted(_VALID_INVESTIGATION_STATUSES))}"
                    )
                normalized_status = cast(InvestigationStatus, lowered)
        except ValueError as exc:
            return self._validation_error("soc_get_investigation_history", str(exc), started)

        try:
            await self.initialize()
            async with self._db_manager.session() as session:
                inv_repo = SQLInvestigationRepository(session)
                history = await inv_repo.list_history(
                    investigation_id=parsed_inv_id,
                    alert_id=parsed_alert_id,
                    status=normalized_status,
                    hostname=hostname,
                    limit=limit,
                )
                serialized = [
                    _serialize_investigation_entry(record, alert) for record, alert in history
                ]
        except Exception as exc:
            logger.error("soc_get_investigation_history_failed", error_type=type(exc).__name__)
            return build_error_envelope(
                server=SERVER_NAME,
                tool="soc_get_investigation_history",
                source=DB_SOURCE_LABEL,
                mode="error",
                error_code="ERR_SOC_DB_QUERY",
                error_message=f"Failed to query investigation history ({type(exc).__name__})",
                started_monotonic=started,
                known_secrets=self._known_secrets,
            )

        return build_success_envelope(
            server=SERVER_NAME,
            tool="soc_get_investigation_history",
            source=DB_SOURCE_LABEL,
            mode="local_db",
            data={
                "total_returned": len(serialized),
                "investigations": serialized,
            },
            started_monotonic=started,
            is_mock=False,
            note="Read-only query against persisted Phase 1 SQLite investigations table.",
            known_secrets=self._known_secrets,
        )

    async def lookup_asset(
        self,
        *,
        asset_id: str | None = None,
        hostname: str | None = None,
        internal_ip: str | None = None,
        query: str | None = None,
        criticality: str | None = None,
        limit: int = 10,
    ) -> dict[str, Any]:
        """Read-only lookup against the seeded SQLite internal asset inventory."""
        started = time.perf_counter()
        if limit < 1 or limit > 50:
            return self._validation_error(
                "soc_lookup_asset",
                "limit must be between 1 and 50",
                started,
            )
        if criticality and criticality.strip().lower() not in _VALID_CRITICALITIES:
            return self._validation_error(
                "soc_lookup_asset",
                (
                    f"Invalid criticality '{criticality}'. Expected one of: "
                    f"{', '.join(sorted(_VALID_CRITICALITIES))}"
                ),
                started,
            )

        try:
            await self.initialize()
            async with self._db_manager.session() as session:
                asset_repo = SQLAssetRepository(session)
                exact_match: AssetContext | None = None
                matches: list[AssetContext] = []

                if asset_id and asset_id.strip():
                    exact_match = await asset_repo.get_by_id(asset_id)
                    if exact_match is not None:
                        matches = [exact_match]
                elif (hostname and hostname.strip()) or (internal_ip and internal_ip.strip()):
                    exact_match = await asset_repo.find_by_host_or_ip(
                        hostname=hostname,
                        internal_ip=internal_ip,
                    )
                    if exact_match is not None:
                        matches = [exact_match]
                else:
                    matches = await asset_repo.search(
                        query=query,
                        criticality=criticality,
                        limit=limit,
                    )
                    if len(matches) == 1:
                        exact_match = matches[0]
        except Exception as exc:
            logger.error("soc_lookup_asset_failed", error_type=type(exc).__name__)
            return build_error_envelope(
                server=SERVER_NAME,
                tool="soc_lookup_asset",
                source=DB_SOURCE_LABEL,
                mode="error",
                error_code="ERR_SOC_DB_QUERY",
                error_message=f"Failed to query asset inventory ({type(exc).__name__})",
                started_monotonic=started,
                known_secrets=self._known_secrets,
            )

        return build_success_envelope(
            server=SERVER_NAME,
            tool="soc_lookup_asset",
            source=f"{DB_SOURCE_LABEL}:assets",
            mode="local_db",
            data={
                "found": len(matches) > 0,
                "total_returned": len(matches),
                "asset": exact_match.model_dump(mode="json") if exact_match else None,
                "assets": [item.model_dump(mode="json") for item in matches],
            },
            started_monotonic=started,
            is_mock=False,
            note="Read-only lookup against SQLite assets table seeded from assets_seed.yml.",
            known_secrets=self._known_secrets,
        )

    async def get_incident_context(
        self,
        *,
        alert_id: str | None = None,
        hostname: str | None = None,
        internal_ip: str | None = None,
        username: str | None = None,
        ioc_value: str | None = None,
        window_hours: int = 168,
        limit: int = 10,
    ) -> dict[str, Any]:
        """Aggregate consolidated read-only SOC context for an alert or entity."""
        started = time.perf_counter()
        if not any(
            val and val.strip()
            for val in (alert_id, hostname, internal_ip, username, ioc_value)
        ):
            return self._validation_error(
                "soc_get_incident_context",
                (
                    "At least one of alert_id, hostname, internal_ip, username, "
                    "or ioc_value is required"
                ),
                started,
            )
        if window_hours < 1 or window_hours > 720:
            return self._validation_error(
                "soc_get_incident_context",
                "window_hours must be between 1 and 720",
                started,
            )
        if limit < 1 or limit > 50:
            return self._validation_error(
                "soc_get_incident_context",
                "limit must be between 1 and 50",
                started,
            )

        parsed_alert_id: UUID | None = None
        if alert_id and alert_id.strip():
            try:
                parsed_alert_id = _parse_uuid(alert_id, "alert_id")
            except ValueError as exc:
                return self._validation_error("soc_get_incident_context", str(exc), started)

        try:
            await self.initialize()
            async with self._db_manager.session() as session:
                alert_repo = SQLAlertRepository(session)
                inv_repo = SQLInvestigationRepository(session)
                asset_repo = SQLAssetRepository(session)

                anchor_alert: CanonicalAlert | None = None
                if parsed_alert_id is not None:
                    anchor_alert = await alert_repo.get_by_id(parsed_alert_id)

                effective_host = hostname
                effective_ip = internal_ip
                effective_user = username
                if anchor_alert is not None:
                    if not effective_host and anchor_alert.host and anchor_alert.host.hostname:
                        effective_host = anchor_alert.host.hostname
                    if not effective_ip and anchor_alert.host and anchor_alert.host.internal_ips:
                        effective_ip = anchor_alert.host.internal_ips[0]
                    if not effective_user and anchor_alert.user and anchor_alert.user.username:
                        effective_user = anchor_alert.user.username

                asset = await asset_repo.find_by_host_or_ip(
                    hostname=effective_host,
                    internal_ip=effective_ip,
                )

                related_alerts = await alert_repo.search(
                    hostname=effective_host,
                    username=effective_user,
                    ioc_value=ioc_value,
                    window_hours=window_hours,
                    limit=limit,
                )
                if anchor_alert is not None and all(
                    a.alert_id != anchor_alert.alert_id for a in related_alerts
                ):
                    related_alerts = [anchor_alert, *related_alerts][:limit]

                history = await inv_repo.list_history(
                    alert_id=parsed_alert_id if not effective_host else None,
                    hostname=effective_host,
                    limit=limit,
                )
                if effective_user:
                    target_user = effective_user.strip().lower()
                    history = [
                        (record, alert)
                        for record, alert in history
                        if alert is not None
                        and alert.user is not None
                        and (
                            target_user in (alert.user.username or "").lower()
                            or target_user in (alert.user.email or "").lower()
                        )
                    ]

                serialized_alerts: list[dict[str, Any]] = []
                for alert in related_alerts:
                    inv = await inv_repo.get_by_alert_id(alert.alert_id)
                    serialized_alerts.append(_serialize_alert_summary(alert, inv))

                serialized_history = [
                    _serialize_investigation_entry(record, alert) for record, alert in history
                ]

            # Read-only allowlist evaluation from knowledge/allowlists_seed.yml
            candidate_iocs: list[str] = []
            candidate_titles: list[str] = []
            if ioc_value:
                candidate_iocs.append(ioc_value)
            if effective_ip:
                candidate_iocs.append(effective_ip)
            for alert in related_alerts:
                candidate_titles.append(alert.title)
                candidate_iocs.extend(ioc.value for ioc in alert.extracted_iocs)

            rules = load_allowlist_rules(self._allowlists_path)
            allowlist_matches = evaluate_allowlist(
                rules,
                iocs=candidate_iocs,
                alert_titles=candidate_titles,
            )

            cutoff_24h = datetime.now(UTC) - timedelta(hours=24)
            recent_24h_count = sum(
                1 for alert in related_alerts if alert.alert_timestamp >= cutoff_24h
            )

            soc_context = SocContextResult(
                asset_id=asset.asset_id if asset else None,
                hostname=asset.hostname if asset else effective_host,
                asset_criticality=asset.criticality if asset else "medium",
                owner_team=asset.owner_team if asset else None,
                recent_alert_count_24h=recent_24h_count,
                related_alert_ids=[str(alert.alert_id) for alert in related_alerts],
                allowlist_hits=[
                    match.reason or match.rule_name or "allowlisted"
                    for match in allowlist_matches
                    if match.matched
                ],
            )
        except Exception as exc:
            logger.error("soc_get_incident_context_failed", error_type=type(exc).__name__)
            return build_error_envelope(
                server=SERVER_NAME,
                tool="soc_get_incident_context",
                source=DB_SOURCE_LABEL,
                mode="error",
                error_code="ERR_SOC_DB_QUERY",
                error_message=f"Failed to assemble SOC incident context ({type(exc).__name__})",
                started_monotonic=started,
                known_secrets=self._known_secrets,
            )

        return build_success_envelope(
            server=SERVER_NAME,
            tool="soc_get_incident_context",
            source=f"{DB_SOURCE_LABEL},allowlists_seed.yml",
            mode="local_db",
            data={
                "soc_context": soc_context.model_dump(mode="json"),
                "asset": asset.model_dump(mode="json") if asset else None,
                "related_alerts": serialized_alerts,
                "investigations": serialized_history,
                "allowlist_matches": [m.model_dump(mode="json") for m in allowlist_matches],
            },
            started_monotonic=started,
            is_mock=False,
            note=(
                "Read-only consolidated context from SQLite alerts, investigations, "
                "assets, and allowlists."
            ),
            known_secrets=self._known_secrets,
        )

    def _validation_error(self, tool: str, message: str, started: float) -> dict[str, Any]:
        return build_error_envelope(
            server=SERVER_NAME,
            tool=tool,
            source=SERVER_NAME,
            mode="validation_blocked",
            error_code="ERR_VALIDATION",
            error_message=message,
            started_monotonic=started,
            known_secrets=self._known_secrets,
        )
