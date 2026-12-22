"""Deterministic opt-in mock fallback for Threat Intelligence MCP demonstrations.

Strict anti-fabrication guarantees:
- Only invoked when SENTINEL_TI_MOCK_FALLBACK=true AND zero supported live providers
  have configured API credentials.
- Always returns verdict='unknown', risk_score=0, confidence=0.0, is_mock=True.
- Never mimics genuine threat intelligence or mixes with live provider findings.
"""

from __future__ import annotations

from datetime import UTC, datetime

from sentinel_ai.domain.schemas.alert import IOCType
from sentinel_ai.domain.schemas.mcp import IOCEnrichmentResult, ProviderHit
from sentinel_ai.mcp_servers.threat_intel.providers import PROVIDER_ENV_VARS, ProviderName
from sentinel_ai.orchestration.normalizers.ioc_extractor import make_ioc_id
from sentinel_ai.security.ioc_validator import defang_ioc


def build_mock_enrichment(
    *,
    ioc_type: IOCType,
    canonical_value: str,
    mocked_providers: list[ProviderName],
) -> IOCEnrichmentResult:
    """Build a clearly labeled, non-fabricated deterministic mock IOCEnrichmentResult."""
    defanged = defang_ioc(ioc_type, canonical_value)
    hits = [
        ProviderHit(
            provider=f"mock:{provider}",
            verdict="unknown",
            confidence=0.0,
            summary=(
                f"[MOCK DATA — NOT LIVE THREAT INTELLIGENCE] Deterministic mock placeholder "
                f"for {defanged}. Configure {PROVIDER_ENV_VARS[provider]} for live {provider} "
                f"lookups."
            ),
            tags=["mock_data", f"mock_{provider}"],
            is_mock=True,
        )
        for provider in mocked_providers
    ]

    return IOCEnrichmentResult(
        ioc_id=make_ioc_id(ioc_type, canonical_value),
        ioc_type=ioc_type,
        defanged_value=defanged,
        verdict="unknown",
        risk_score=0,
        provider_hits=hits,
        is_mock=True,
        cached=False,
        fetched_at=datetime.now(UTC),
    )
