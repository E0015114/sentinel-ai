"""Deterministic SIEM alert normalizers (Canonical, Elastic ECS, Microsoft Sentinel)."""

from sentinel_ai.orchestration.normalizers.adapters import (
    AlertNormalizerAdapter,
    CanonicalAlertAdapter,
    ElasticECSAdapter,
    MicrosoftSentinelAdapter,
)
from sentinel_ai.orchestration.normalizers.ioc_extractor import (
    IOCExtractionOutput,
    extract_iocs_and_cves,
)
from sentinel_ai.orchestration.normalizers.registry import (
    NormalizerRegistry,
    default_normalizer_registry,
    normalize_alert,
)

__all__ = [
    "AlertNormalizerAdapter",
    "CanonicalAlertAdapter",
    "ElasticECSAdapter",
    "IOCExtractionOutput",
    "MicrosoftSentinelAdapter",
    "NormalizerRegistry",
    "default_normalizer_registry",
    "extract_iocs_and_cves",
    "normalize_alert",
]
