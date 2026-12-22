"""Dependency-inversion port protocols for SentinelAI infrastructure boundaries."""

from sentinel_ai.domain.ports.auth import AuthContext, AuthProvider, Role
from sentinel_ai.domain.ports.cache import CacheBackend
from sentinel_ai.domain.ports.dispatcher import TaskDispatcher
from sentinel_ai.domain.ports.mcp_client import SocContextGateway, ThreatIntelGateway
from sentinel_ai.domain.ports.repositories import (
    AlertRepository,
    ApprovalRepository,
    AssetRepository,
    AuditRepository,
    InvestigationRepository,
)
from sentinel_ai.domain.ports.retriever import (
    KnowledgeCollection,
    KnowledgeRetriever,
    MetadataFilter,
)

__all__ = [
    "AlertRepository",
    "ApprovalRepository",
    "AssetRepository",
    "AuditRepository",
    "AuthContext",
    "AuthProvider",
    "CacheBackend",
    "InvestigationRepository",
    "KnowledgeCollection",
    "KnowledgeRetriever",
    "MetadataFilter",
    "Role",
    "SocContextGateway",
    "TaskDispatcher",
    "ThreatIntelGateway",
]
