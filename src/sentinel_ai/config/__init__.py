"""Configuration, environment bootstrap, and secret-safe structured logging."""

from sentinel_ai.config.env_init import EnvInitResult, generate_secure_token, init_local_env
from sentinel_ai.config.logging import configure_logging, get_logger, scrub_secrets
from sentinel_ai.config.settings import (
    EMBEDDING_PROVIDER_DEFAULTS,
    ApiKeyEntry,
    DeploymentMode,
    EmbeddingProviderType,
    EmbeddingSpec,
    LLMProvider,
    Settings,
    SparseProviderType,
    TracingBackend,
    load_settings,
)

__all__ = [
    "EMBEDDING_PROVIDER_DEFAULTS",
    "ApiKeyEntry",
    "DeploymentMode",
    "EmbeddingProviderType",
    "EmbeddingSpec",
    "EnvInitResult",
    "LLMProvider",
    "Settings",
    "SparseProviderType",
    "TracingBackend",
    "configure_logging",
    "generate_secure_token",
    "get_logger",
    "init_local_env",
    "load_settings",
    "scrub_secrets",
]
