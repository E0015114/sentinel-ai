"""SOC RAG query builders (strictly excluding IOC reputation targets) and safe retrieval helper."""

from __future__ import annotations

import asyncio
import re
import time
from dataclasses import dataclass, field

from sentinel_ai.config.logging import get_logger
from sentinel_ai.domain.exceptions import SentinelError
from sentinel_ai.domain.ports.retriever import (
    KnowledgeCollection,
    KnowledgeRetriever,
    MetadataFilter,
)
from sentinel_ai.domain.schemas.alert import CanonicalAlert
from sentinel_ai.domain.schemas.investigation import (
    EvidenceProvenance,
    RetrievedChunk,
    ThreatAnalysisOutput,
    TriageOutput,
)

logger = get_logger(__name__)

_DEFAULT_RETRIEVAL_TIMEOUT_SEC = 10.0

# Patterns stripped from RAG queries so vector search is NEVER used for IP/URL/hash reputation
_IPV4_RE = re.compile(r"\b(?:\d{1,3}(?:\.|\[\.\])){3}\d{1,3}\b")
_URL_RE = re.compile(r"\b(?:https?|hxxps?)://\S+", re.IGNORECASE)
_HASH_RE = re.compile(r"\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{64}\b")
_DEFANGED_DOMAIN_RE = re.compile(
    r"\b[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:(?:\.|\[\.\])[a-z0-9-]{1,63})*\[\.\][a-z]{2,24}\b",
    re.IGNORECASE,
)


def _dot_flexible_pattern(value: str) -> str:
    """Match both literal dots and defanged `[.]` variants of an IP/domain/URL IOC."""
    normalized = value.replace("[.]", ".")
    return re.escape(normalized).replace(r"\.", r"(?:\.|\[\.\])")


@dataclass(frozen=True)
class RetrievalTask:
    """Single collection retrieval request with optional relaxed filter fallback."""

    collection: KnowledgeCollection
    query_text: str
    purpose: str
    top_k: int = 5
    filters: MetadataFilter | None = None
    fallback_filters: MetadataFilter | None = None


@dataclass
class SafeRetrievalBatch:
    """Outcome of running multiple collection queries with symmetric partial-degradation safety."""

    chunks: list[RetrievedChunk] = field(default_factory=list)
    provenance_records: list[EvidenceProvenance] = field(default_factory=list)
    failed_collections: list[str] = field(default_factory=list)
    degraded: bool = False
    warnings: list[str] = field(default_factory=list)


def strip_ioc_values_from_query(text: str, alert: CanonicalAlert) -> str:
    """Remove raw/defanged IOC strings so Qdrant is never queried for IOC reputation."""
    cleaned = text
    # Strip every extracted IOC value and any partial/full defanged dot variant explicitly
    for ioc in alert.extracted_iocs:
        for candidate in (ioc.value, ioc.defanged_value):
            if candidate and len(candidate) >= 4:
                cleaned = re.sub(
                    _dot_flexible_pattern(candidate), " ", cleaned, flags=re.IGNORECASE
                )
    if alert.network is not None:
        for net_val in (
            alert.network.src_ip,
            alert.network.dst_ip,
            alert.network.domain,
            alert.network.url,
        ):
            if net_val and len(net_val) >= 4:
                cleaned = re.sub(_dot_flexible_pattern(net_val), " ", cleaned, flags=re.IGNORECASE)
    if alert.process and alert.process.sha256:
        cleaned = re.sub(re.escape(alert.process.sha256), " ", cleaned, flags=re.IGNORECASE)

    # Defense-in-depth regex scrubbing for IPs, URLs, defanged domains, and file hashes
    cleaned = _URL_RE.sub(" ", cleaned)
    cleaned = _IPV4_RE.sub(" ", cleaned)
    cleaned = _DEFANGED_DOMAIN_RE.sub(" ", cleaned)
    cleaned = _HASH_RE.sub(" ", cleaned)
    return re.sub(r"\s+", " ", cleaned).strip()


def _extract_behavior_query(
    alert: CanonicalAlert,
    triage_result: TriageOutput | None,
) -> str:
    parts: list[str] = [alert.title]
    if triage_result is not None:
        parts.append(triage_result.alert_category.replace("_", " "))
        parts.extend(triage_result.investigation_hypotheses[:3])
    if alert.process is not None:
        if alert.process.parent_name:
            parts.append(f"parent:{alert.process.parent_name}")
        if alert.process.name:
            parts.append(f"process:{alert.process.name}")
        if alert.process.command_line:
            parts.append(alert.process.command_line[:300])
    if alert.description:
        parts.append(alert.description[:400])
    return strip_ioc_values_from_query(" ".join(parts), alert)


def _alert_platform(alert: CanonicalAlert) -> str | None:
    if alert.host and alert.host.os_family:
        val = alert.host.os_family.strip().lower()
        if val in {"windows", "linux", "macos", "cloud", "network"}:
            return val
    return None


def build_threat_analysis_retrieval_tasks(
    alert: CanonicalAlert,
    triage_result: TriageOutput | None,
    *,
    top_k: int = 5,
) -> list[RetrievalTask]:
    """Build Stage 3 retrieval tasks for mitre_attack, vulnerabilities, and incident_knowledge."""
    behavior_query = _extract_behavior_query(alert, triage_result)
    platform = _alert_platform(alert)
    category = triage_result.alert_category if triage_result is not None else None

    tasks: list[RetrievalTask] = [
        RetrievalTask(
            collection="mitre_attack",
            query_text=behavior_query,
            purpose="mitre_ttp_grounding",
            top_k=max(1, top_k),
            filters=MetadataFilter(platforms=[platform]) if platform else None,
            fallback_filters=None,
        )
    ]

    extracted_cves = sorted({c.strip().upper() for c in alert.extracted_cves if c.strip()})
    if extracted_cves:
        cve_query = strip_ioc_values_from_query(
            f"{' '.join(extracted_cves)} {alert.title}",
            alert,
        )
        tasks.append(
            RetrievalTask(
                collection="vulnerabilities",
                query_text=cve_query,
                purpose="exact_cve_kev_grounding",
                top_k=max(4, len(extracted_cves) * 2),
                filters=MetadataFilter(external_ids=extracted_cves),
                fallback_filters=None,
            )
        )
    elif category == "web_exploit" or any(
        kw in (alert.title + " " + alert.description).lower()
        for kw in ("cve-", "exploit", "vulnerability", "rce", "sql injection", "ssl vpn", "log4j")
    ):
        tasks.append(
            RetrievalTask(
                collection="vulnerabilities",
                query_text=behavior_query,
                purpose="behavioral_vulnerability_context",
                top_k=min(3, max(1, top_k)),
                filters=None,
            )
        )

    tasks.append(
        RetrievalTask(
            collection="incident_knowledge",
            query_text=behavior_query,
            purpose="synthetic_demo_incident_reference",
            top_k=min(2, max(1, top_k)),
            filters=MetadataFilter(category=category) if category else None,
            fallback_filters=None,
        )
    )
    return tasks


def build_remediation_retrieval_tasks(
    alert: CanonicalAlert,
    threat_analysis: ThreatAnalysisOutput,
    triage_result: TriageOutput | None,
    *,
    top_k: int = 5,
    include_incident_knowledge: bool = True,
) -> list[RetrievalTask]:
    """Build Stage 4 retrieval tasks for playbooks_rules (runbooks + Sigma) and incidents."""
    confirmed_mitre = sorted(
        {m.technique_id.strip().upper() for m in threat_analysis.mitre_mappings if m.technique_id}
    )
    platform = _alert_platform(alert)
    category = triage_result.alert_category if triage_result is not None else None

    mitre_text = " ".join(
        f"{m.technique_id} {m.technique_name} {m.tactic}" for m in threat_analysis.mitre_mappings
    )
    raw_query = " ".join(
        part
        for part in (
            alert.title,
            mitre_text,
            threat_analysis.executive_summary[:350],
            alert.process.name if alert.process and alert.process.name else "",
            alert.process.command_line[:200]
            if alert.process and alert.process.command_line
            else "",
        )
        if part
    )
    query_text = strip_ioc_values_from_query(raw_query, alert)

    runbook_filter = MetadataFilter(
        document_type="runbook",
        mitre_techniques=confirmed_mitre,
        category=category if not confirmed_mitre else None,
    )
    sigma_filter = MetadataFilter(
        document_type="sigma_rule",
        mitre_techniques=confirmed_mitre,
        platforms=[platform] if platform else [],
    )

    tasks: list[RetrievalTask] = [
        RetrievalTask(
            collection="playbooks_rules",
            query_text=query_text,
            purpose="soc_runbook_grounding",
            top_k=min(3, max(1, top_k)),
            filters=runbook_filter,
            fallback_filters=MetadataFilter(document_type="runbook"),
        ),
        RetrievalTask(
            collection="playbooks_rules",
            query_text=query_text,
            purpose="sigma_rule_template_grounding",
            top_k=min(3, max(1, top_k)),
            filters=sigma_filter,
            fallback_filters=MetadataFilter(document_type="sigma_rule"),
        ),
    ]

    if include_incident_knowledge:
        tasks.append(
            RetrievalTask(
                collection="incident_knowledge",
                query_text=query_text,
                purpose="synthetic_demo_remediation_reference",
                top_k=min(2, max(1, top_k)),
                filters=MetadataFilter(mitre_techniques=confirmed_mitre)
                if confirmed_mitre
                else None,
                fallback_filters=None,
            )
        )
    return tasks


async def retrieve_collections_safely(
    retriever: KnowledgeRetriever,
    tasks: list[RetrievalTask],
    *,
    stage: str,
    timeout_sec: float = _DEFAULT_RETRIEVAL_TIMEOUT_SEC,
) -> SafeRetrievalBatch:
    """Execute per-collection hybrid searches with symmetric partial-degradation handling.

    Preserves all successful collection hits when one or more collections fail, identifies
    every failed collection explicitly, sets `degraded=True`, and emits structured provenance.
    """
    batch = SafeRetrievalBatch()
    chunks_by_id: dict[str, RetrievedChunk] = {}

    for task in tasks:
        started = time.perf_counter()
        try:
            hits = await asyncio.wait_for(
                retriever.hybrid_search(
                    collection=task.collection,
                    query_text=task.query_text,
                    filters=task.filters,
                    top_k=task.top_k,
                ),
                timeout=timeout_sec,
            )
            used_relaxed_fallback = False
            if not hits and task.filters is not None:
                hits = await asyncio.wait_for(
                    retriever.hybrid_search(
                        collection=task.collection,
                        query_text=task.query_text,
                        filters=task.fallback_filters,
                        top_k=task.top_k,
                    ),
                    timeout=timeout_sec,
                )
                used_relaxed_fallback = True

            elapsed_ms = max(1, int((time.perf_counter() - started) * 1000))
            for chunk in hits:
                prev = chunks_by_id.get(chunk.chunk_id)
                if prev is None or chunk.score > prev.score:
                    chunks_by_id[chunk.chunk_id] = chunk

            note = (
                f"Retrieved {len(hits)} chunk(s) for {task.purpose}"
                + (" (relaxed filter fallback)" if used_relaxed_fallback else "")
            )
            batch.provenance_records.append(
                EvidenceProvenance(
                    server="sentinel-rag",
                    tool=f"hybrid_search:{task.collection}",
                    source=f"qdrant:{task.collection}",
                    mode="live",
                    target_ref=task.purpose,
                    ok=True,
                    latency_ms=elapsed_ms,
                    note=note,
                )
            )
        except Exception as exc:
            elapsed_ms = max(1, int((time.perf_counter() - started) * 1000))
            err_code = (
                exc.error_code
                if isinstance(exc, SentinelError)
                else ("ERR_RAG_TIMEOUT" if isinstance(exc, TimeoutError) else "ERR_RAG_RETRIEVAL")
            )
            err_msg = f"{type(exc).__name__}: {exc}"[:450]
            batch.degraded = True
            if task.collection not in batch.failed_collections:
                batch.failed_collections.append(task.collection)
            batch.warnings.append(
                f"RAG retrieval degraded during '{stage}' for collection '{task.collection}' "
                f"({err_code}); preserved results from other available collections."
            )
            batch.provenance_records.append(
                EvidenceProvenance(
                    server="sentinel-rag",
                    tool=f"hybrid_search:{task.collection}",
                    source=f"qdrant:{task.collection}",
                    mode="error",
                    target_ref=task.purpose,
                    ok=False,
                    error_code=err_code,
                    error_message=err_msg,
                    latency_ms=elapsed_ms,
                    note=f"Retrieval failed during {stage}",
                )
            )
            logger.warning(
                "rag_retrieval_failed",
                stage=stage,
                collection=task.collection,
                purpose=task.purpose,
                error_code=err_code,
                error_type=type(exc).__name__,
            )

    batch.chunks = sorted(
        chunks_by_id.values(),
        key=lambda c: (c.collection, -c.score, c.chunk_id),
    )
    return batch
