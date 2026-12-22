"""Normalizer registry dispatching v1 SIEM payloads into CanonicalAlert."""

from __future__ import annotations

import json

from sentinel_ai.domain.exceptions import PayloadTooLargeError, UnsupportedSourceSystemError
from sentinel_ai.domain.schemas.alert import CanonicalAlert, RawAlertEnvelope, SourceSystem
from sentinel_ai.orchestration.normalizers.adapters import (
    AlertNormalizerAdapter,
    CanonicalAlertAdapter,
    ElasticECSAdapter,
    MicrosoftSentinelAdapter,
)
from sentinel_ai.security.ioc_validator import DEFAULT_INTERNAL_DOMAINS


class NormalizerRegistry:
    """Registry mapping supported v1 source_system slugs to normalizer adapters."""

    def __init__(self, adapters: list[AlertNormalizerAdapter] | None = None) -> None:
        self._adapters: dict[str, AlertNormalizerAdapter] = {}
        for adapter in adapters or [
            CanonicalAlertAdapter(),
            ElasticECSAdapter(),
            MicrosoftSentinelAdapter(),
        ]:
            self.register(adapter)

    def register(self, adapter: AlertNormalizerAdapter) -> None:
        """Register an adapter for its declared source_system."""
        self._adapters[adapter.source_system] = adapter

    @property
    def supported_sources(self) -> tuple[str, ...]:
        """Return all registered v1 SIEM source_system slugs."""
        return tuple(sorted(self._adapters.keys()))

    def normalize(
        self,
        envelope: RawAlertEnvelope,
        *,
        internal_domains: tuple[str, ...] = DEFAULT_INTERNAL_DOMAINS,
        max_public_iocs: int = 25,
        max_payload_bytes: int = 262_144,
    ) -> CanonicalAlert:
        """Validate payload bounds and normalize via the matching v1 SIEM adapter."""
        serialized_size = len(json.dumps(envelope.payload, default=str).encode("utf-8"))
        if serialized_size > max_payload_bytes:
            raise PayloadTooLargeError(
                f"Alert payload size ({serialized_size} bytes) exceeds limit "
                f"({max_payload_bytes} bytes)",
                details={"payload_bytes": serialized_size, "max_bytes": max_payload_bytes},
            )

        adapter = self._adapters.get(envelope.source_system)
        if adapter is None:
            raise UnsupportedSourceSystemError(
                f"Unsupported source_system '{envelope.source_system}'. "
                f"Supported v1 sources: {', '.join(self.supported_sources)}",
                details={"source_system": envelope.source_system},
            )

        return adapter.normalize(
            envelope,
            internal_domains=internal_domains,
            max_public_iocs=max_public_iocs,
        )


def default_normalizer_registry() -> NormalizerRegistry:
    """Return a registry configured with the three v1 adapters (Canonical, ECS, Sentinel)."""
    return NormalizerRegistry()


def normalize_alert(
    envelope: RawAlertEnvelope,
    *,
    internal_domains: tuple[str, ...] = DEFAULT_INTERNAL_DOMAINS,
    max_public_iocs: int = 25,
    max_payload_bytes: int = 262_144,
) -> CanonicalAlert:
    """Convenience entrypoint normalizing an alert via the default v1 registry."""
    return default_normalizer_registry().normalize(
        envelope,
        internal_domains=internal_domains,
        max_public_iocs=max_public_iocs,
        max_payload_bytes=max_payload_bytes,
    )


def get_v1_source_systems() -> tuple[SourceSystem, ...]:
    """Return the locked v1 source systems."""
    return ("canonical", "elastic_ecs", "ms_sentinel")
