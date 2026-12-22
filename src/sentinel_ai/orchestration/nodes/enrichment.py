"""Stage 2 Parallel Enrichment nodes: Threat Intelligence MCP || SOC Context MCP."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import Any

from sentinel_ai.config.logging import get_logger
from sentinel_ai.domain.schemas.alert import ExtractedIOC
from sentinel_ai.domain.schemas.investigation import EvidenceItem, EvidenceProvenance
from sentinel_ai.domain.schemas.mcp import IOCEnrichmentResult
from sentinel_ai.orchestration.state import InvestigationRuntime, InvestigationState

logger = get_logger(__name__)

_TI_MAX_CONCURRENCY = 5


def make_enrich_threat_intel_node(
    runtime: InvestigationRuntime,
) -> Callable[[InvestigationState], Awaitable[InvestigationState]]:
    """Build Stage 2a deterministic parallel Threat Intelligence MCP enrichment node."""

    async def enrich_threat_intel_node(state: InvestigationState) -> InvestigationState:
        alert = state["canonical_alert"]
        plan = state.get("investigation_plan")
        target_ids = set(plan.target_ioc_ids) if plan and plan.target_ioc_ids else None

        # Defense-in-depth: strictly filter to scope=="public" sorted deterministically by ioc_id
        public_iocs: list[ExtractedIOC] = sorted(
            (
                ioc
                for ioc in alert.extracted_iocs
                if ioc.scope == "public" and (target_ids is None or ioc.ioc_id in target_ids)
            ),
            key=lambda item: item.ioc_id,
        )[: runtime.settings.sentinel_max_iocs_per_alert]

        logger.info(
            "stage_started",
            stage="enrich_threat_intel",
            public_ioc_count=len(public_iocs),
        )

        if not public_iocs:
            logger.info("stage_completed", stage="enrich_threat_intel", enriched_count=0)
            return {
                "ioc_enrichments": [],
                "ti_degraded": False,
                "evidence_items": [
                    EvidenceItem(
                        evidence_id="ev_ioc_none",
                        category="threat_intel",
                        source="sentinel-threat-intel",
                        summary=(
                            "No public external IOCs were eligible for external "
                            "threat-intelligence enrichment."
                        ),
                    )
                ],
                "provenance_records": [],
                "warnings": [],
            }

        semaphore = asyncio.Semaphore(_TI_MAX_CONCURRENCY)

        async def _lookup_one(ioc: ExtractedIOC) -> Any:
            async with semaphore:
                return await runtime.ti_client.lookup_ioc_with_provenance(
                    ioc_id=ioc.ioc_id,
                    ioc_type=ioc.ioc_type,
                    value=ioc.value,
                )

        outcomes = await asyncio.gather(*(_lookup_one(ioc) for ioc in public_iocs))

        enrichments: list[IOCEnrichmentResult] = []
        provenance_records: list[EvidenceProvenance] = []
        evidence_items: list[EvidenceItem] = []
        warnings: list[str] = []
        any_degraded = False

        for outcome in outcomes:
            enrichment: IOCEnrichmentResult = outcome.enrichment
            prov: EvidenceProvenance = outcome.provenance
            enrichments.append(enrichment)
            provenance_records.append(prov)
            if outcome.degraded:
                any_degraded = True
            if outcome.warning:
                warnings.append(outcome.warning)

            hit_summaries = "; ".join(
                f"{hit.provider}={hit.verdict} (conf={hit.confidence:.2f})"
                for hit in enrichment.provider_hits
            )
            status_note = (
                f"error={prov.error_code}"
                if not prov.ok
                else ("mock_mode=true" if enrichment.is_mock else f"source={prov.source}")
            )
            raw_summary = (
                f"IOC {enrichment.ioc_id} ({enrichment.ioc_type}: {enrichment.defanged_value}) -> "
                f"verdict={enrichment.verdict}, risk_score={enrichment.risk_score}, {status_note}"
                + (f"; hits: {hit_summaries}" if hit_summaries else "")
            )
            safe_summary = str(
                runtime.redactor.redact_text(
                    raw_summary,
                    redaction_map=runtime.redaction_map,
                ).redacted
            )
            evidence_items.append(
                EvidenceItem(
                    evidence_id=f"ev_ioc_{enrichment.ioc_id}",
                    category="threat_intel",
                    source=prov.source,
                    summary=safe_summary[:1500],
                    observed_at=enrichment.fetched_at,
                    is_mock=enrichment.is_mock,
                )
            )

        logger.info(
            "stage_completed",
            stage="enrich_threat_intel",
            enriched_count=len(enrichments),
            ti_degraded=any_degraded,
        )
        return {
            "ioc_enrichments": enrichments,
            "ti_degraded": any_degraded,
            "evidence_items": evidence_items,
            "provenance_records": provenance_records,
            "warnings": warnings,
        }

    return enrich_threat_intel_node


def make_enrich_soc_context_node(
    runtime: InvestigationRuntime,
) -> Callable[[InvestigationState], Awaitable[InvestigationState]]:
    """Build Stage 2b deterministic SOC Context MCP enrichment node."""

    async def enrich_soc_context_node(state: InvestigationState) -> InvestigationState:
        alert = state["canonical_alert"]
        hostname = alert.host.hostname if alert.host else None
        internal_ip = (
            alert.host.internal_ips[0] if alert.host and alert.host.internal_ips else None
        )
        username = alert.user.username if alert.user else None

        public_iocs = sorted(
            (ioc for ioc in alert.extracted_iocs if ioc.scope == "public"),
            key=lambda item: item.ioc_id,
        )
        primary_ioc = public_iocs[0].value if public_iocs else None

        logger.info(
            "stage_started",
            stage="enrich_soc_context",
            has_host=bool(hostname),
            has_user=bool(username),
            has_primary_ioc=bool(primary_ioc),
        )

        outcome = await runtime.soc_client.get_incident_context_with_provenance(
            alert_id=str(alert.alert_id),
            hostname=hostname,
            internal_ip=internal_ip,
            username=username,
            primary_ioc=primary_ioc,
        )

        def _redact(text: str) -> str:
            return str(
                runtime.redactor.redact_text(
                    text,
                    redaction_map=runtime.redaction_map,
                ).redacted
            )

        evidence_items: list[EvidenceItem] = []
        if outcome.soc_context is not None:
            ctx = outcome.soc_context
            if ctx.asset_id:
                asset_text = (
                    f"Matched internal asset {ctx.asset_id} "
                    f"(hostname={ctx.hostname or 'unknown'}, criticality={ctx.asset_criticality}, "
                    f"owner_team={ctx.owner_team or 'unknown'})."
                )
            else:
                asset_text = (
                    "No matching asset inventory record found for host "
                    f"'{ctx.hostname or 'unspecified'}' "
                    f"(default criticality={ctx.asset_criticality})."
                )
            evidence_items.append(
                EvidenceItem(
                    evidence_id="ev_soc_asset",
                    category="soc_context",
                    source="sentinel-soc-context",
                    summary=_redact(asset_text),
                )
            )

            related_count = len(ctx.related_alert_ids)
            evidence_items.append(
                EvidenceItem(
                    evidence_id="ev_soc_alerts",
                    category="soc_context",
                    source="sentinel-soc-context",
                    summary=_redact(
                        f"Found {related_count} related persisted SOC alert(s) "
                        f"({ctx.recent_alert_count_24h} within last 24h)."
                    ),
                )
            )

            prior_invs = outcome.soc_details.get("investigations", [])
            evidence_items.append(
                EvidenceItem(
                    evidence_id="ev_soc_history",
                    category="soc_context",
                    source="sentinel-soc-context",
                    summary=(
                        f"Found {len(prior_invs)} historical investigation record(s) in SOC DB."
                    ),
                )
            )

            if ctx.allowlist_hits:
                evidence_items.append(
                    EvidenceItem(
                        evidence_id="ev_soc_allowlist",
                        category="soc_context",
                        source="sentinel-soc-context",
                        summary=_redact(
                            "SOC context allowlist hits: " + "; ".join(ctx.allowlist_hits)
                        ),
                    )
                )
        else:
            evidence_items.append(
                EvidenceItem(
                    evidence_id="ev_soc_unavailable",
                    category="soc_context",
                    source="sentinel-soc-context",
                    summary=(
                        "Internal SOC context lookup failed or returned no context; "
                        "asset criticality and alert history remain unverified."
                    ),
                )
            )

        logger.info(
            "stage_completed",
            stage="enrich_soc_context",
            soc_degraded=outcome.degraded,
            asset_criticality=(
                outcome.soc_context.asset_criticality if outcome.soc_context else None
            ),
        )
        return {
            "soc_context": outcome.soc_context,
            "soc_details": outcome.soc_details,
            "soc_degraded": outcome.degraded,
            "evidence_items": evidence_items,
            "provenance_records": outcome.provenance,
            "warnings": list(outcome.warnings),
        }

    return enrich_soc_context_node
