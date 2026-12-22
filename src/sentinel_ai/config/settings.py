"""Typed Pydantic v2 settings hierarchy for SentinelAI (Local Lite & Scale-Out)."""

from __future__ import annotations

import json
from typing import Any, Literal

from pydantic import BaseModel, Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

DeploymentMode = Literal["local_lite", "scale_out"]
LLMProvider = Literal["gemini", "openai", "anthropic", "ollama"]
EmbeddingProviderType = Literal["fastembed", "gemini", "openai", "ollama"]
SparseProviderType = Literal["bm25_cyber", "fastembed_bm25"]
CacheBackendType = Literal["sqlite", "redis"]
DispatcherBackendType = Literal["asyncio", "arq"]
QdrantMode = Literal["embedded", "server"]
TracingBackend = Literal["none", "otel", "langsmith", "langfuse"]
RoleType = Literal["siem_ingestor", "soc_analyst", "soc_lead", "admin"]
HITLPolicy = Literal["risk_gated", "always"]


class EmbeddingSpec(BaseModel):
    """Resolved dense embedding provider, model name, and expected vector dimension."""

    provider: EmbeddingProviderType
    model_name: str = Field(min_length=1, max_length=255)
    dimension: int = Field(ge=8, le=8192)


EMBEDDING_PROVIDER_DEFAULTS: dict[EmbeddingProviderType, EmbeddingSpec] = {
    "fastembed": EmbeddingSpec(
        provider="fastembed",
        model_name="BAAI/bge-small-en-v1.5",
        dimension=384,
    ),
    "gemini": EmbeddingSpec(
        provider="gemini",
        model_name="models/gemini-embedding-001",
        dimension=3072,
    ),
    "openai": EmbeddingSpec(
        provider="openai",
        model_name="text-embedding-3-small",
        dimension=1536,
    ),
    "ollama": EmbeddingSpec(
        provider="ollama",
        model_name="nomic-embed-text",
        dimension=768,
    ),
}

KNOWN_EMBEDDING_MODEL_DIMENSIONS: dict[tuple[EmbeddingProviderType, str], int] = {
    ("fastembed", "BAAI/bge-small-en-v1.5"): 384,
    ("fastembed", "BAAI/bge-base-en-v1.5"): 768,
    ("fastembed", "BAAI/bge-large-en-v1.5"): 1024,
    ("fastembed", "sentence-transformers/all-MiniLM-L6-v2"): 384,
    ("gemini", "models/gemini-embedding-001"): 3072,
    ("gemini", "gemini-embedding-001"): 3072,
    ("gemini", "models/text-embedding-004"): 768,
    ("gemini", "text-embedding-004"): 768,
    ("openai", "text-embedding-3-small"): 1536,
    ("openai", "text-embedding-3-large"): 3072,
    ("openai", "text-embedding-ada-002"): 1536,
    ("ollama", "nomic-embed-text"): 768,
    ("ollama", "mxbai-embed-large"): 1024,
    ("ollama", "all-minilm"): 384,
}


class ApiKeyEntry(BaseModel):
    """Represents a principal bound to a configured X-API-Key."""

    principal_id: str = Field(min_length=1, max_length=128)
    role: RoleType


class Settings(BaseSettings):
    """Environment-driven application configuration for SentinelAI."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # --- Runtime & Deployment ---
    sentinel_env: Literal["dev", "test", "staging", "prod"] = "dev"
    sentinel_deployment_mode: DeploymentMode = "local_lite"
    sentinel_log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    sentinel_log_format: Literal["json", "console"] = "json"

    # --- Authentication & RBAC ---
    sentinel_api_keys_json: SecretStr = Field(
        default=SecretStr("{}"),
        description="JSON map of API key -> {principal_id, role}.",
    )
    sentinel_mcp_auth_token: SecretStr = Field(
        default=SecretStr(""),
        description="Shared bearer token authenticating Core -> FastMCP servers.",
    )

    # --- Primary & Fallback LLM Configuration (Gemini Default) ---
    sentinel_llm_provider: LLMProvider = "gemini"
    sentinel_fast_model: str = "gemini-2.5-flash"
    sentinel_reasoning_model: str = "gemini-2.5-pro"
    sentinel_fallback_provider: LLMProvider | None = None
    sentinel_fallback_model: str | None = None

    gemini_api_key: SecretStr | None = None
    openai_api_key: SecretStr | None = None
    anthropic_api_key: SecretStr | None = None
    sentinel_ollama_base_url: str = "http://127.0.0.1:11434"

    # --- Budgets & Safety Limits ---
    sentinel_max_tokens_per_investigation: int = Field(default=30_000, ge=1_000, le=500_000)
    sentinel_node_timeout_sec: int = Field(default=45, ge=5, le=300)
    sentinel_investigation_timeout_sec: int = Field(default=120, ge=15, le=900)
    sentinel_max_iocs_per_alert: int = Field(default=25, ge=1, le=100)
    sentinel_max_payload_bytes: int = Field(default=262_144, ge=1_024, le=1_048_576)

    # --- Security Controls ---
    sentinel_pii_redaction_enabled: bool = True
    sentinel_internal_domains: str = "corp.local,internal,local,lan"

    # --- Human-in-the-Loop (HITL) Approval Controls ---
    sentinel_hitl_enabled: bool = True
    sentinel_hitl_policy: HITLPolicy = "risk_gated"
    sentinel_hitl_confidence_threshold: float = Field(default=0.70, ge=0.0, le=1.0)

    # --- Persistence, Checkpointer & Cache ---
    sentinel_database_url: str = "sqlite+aiosqlite:///./data/sentinel.db"
    sentinel_checkpointer_url: str = "./data/checkpoints.db"
    sentinel_cache_backend: CacheBackendType = "sqlite"
    sentinel_dispatcher_backend: DispatcherBackendType = "asyncio"
    sentinel_redis_url: str | None = None

    # --- Qdrant Hybrid RAG ---
    sentinel_rag_enabled: bool = True
    sentinel_qdrant_mode: QdrantMode = "embedded"
    sentinel_qdrant_path: str = "./data/qdrant"
    sentinel_qdrant_url: str | None = None
    sentinel_embedding_provider: EmbeddingProviderType = "fastembed"
    sentinel_embedding_model: str | None = None
    sentinel_embedding_dim: int | None = Field(default=None, ge=8, le=8192)
    sentinel_sparse_provider: SparseProviderType = "bm25_cyber"
    sentinel_rag_top_k: int = Field(default=5, ge=1, le=20)
    sentinel_nvd_sync_overlap_minutes: int = Field(default=15, ge=0, le=1440)

    # --- MCP Servers ---
    sentinel_threat_intel_mcp_url: str = "http://127.0.0.1:8001/mcp"
    sentinel_soc_context_mcp_url: str = "http://127.0.0.1:8002/mcp"
    sentinel_mcp_http_timeout_sec: float = Field(default=8.0, ge=1.0, le=30.0)
    sentinel_ti_mock_fallback: bool = False

    # --- Optional Threat Intelligence & NVD Keys ---
    nvd_api_key: SecretStr | None = None
    abusech_auth_key: SecretStr | None = None
    virustotal_api_key: SecretStr | None = None
    abuseipdb_api_key: SecretStr | None = None
    otx_api_key: SecretStr | None = None

    # --- Optional Observability ---
    sentinel_tracing_backend: TracingBackend = "none"

    @field_validator(
        "sentinel_fallback_provider",
        "sentinel_fallback_model",
        "sentinel_redis_url",
        "sentinel_qdrant_url",
        "sentinel_embedding_model",
        "sentinel_embedding_dim",
        mode="before",
    )
    @classmethod
    def _empty_str_to_none(cls, value: Any) -> Any:
        if isinstance(value, str) and value.strip() == "":
            return None
        return value

    @field_validator(
        "gemini_api_key",
        "openai_api_key",
        "anthropic_api_key",
        "nvd_api_key",
        "abusech_auth_key",
        "virustotal_api_key",
        "abuseipdb_api_key",
        "otx_api_key",
        mode="before",
    )
    @classmethod
    def _empty_secret_to_none(cls, value: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, SecretStr):
            return value if value.get_secret_value().strip() else None
        if isinstance(value, str):
            stripped = value.strip()
            return SecretStr(stripped) if stripped else None
        return value

    @model_validator(mode="after")
    def _validate_deployment_consistency(self) -> Settings:
        if self.sentinel_qdrant_mode == "server" and not self.sentinel_qdrant_url:
            raise ValueError("SENTINEL_QDRANT_URL is required when SENTINEL_QDRANT_MODE=server")
        if self.sentinel_cache_backend == "redis" and not self.sentinel_redis_url:
            raise ValueError("SENTINEL_REDIS_URL is required when SENTINEL_CACHE_BACKEND=redis")
        if self.sentinel_dispatcher_backend == "arq" and not self.sentinel_redis_url:
            raise ValueError("SENTINEL_REDIS_URL is required when SENTINEL_DISPATCHER_BACKEND=arq")
        # Validate API keys JSON parses cleanly
        self.get_api_key_registry()
        # Validate embedding provider/model/dimension resolution
        self.resolve_embedding_spec()
        return self

    def resolve_embedding_spec(self) -> EmbeddingSpec:
        """Resolve active dense embedding provider, model name, and expected vector dimension."""
        provider = self.sentinel_embedding_provider
        default_spec = EMBEDDING_PROVIDER_DEFAULTS[provider]
        model_name = (
            self.sentinel_embedding_model.strip()
            if self.sentinel_embedding_model is not None
            else default_spec.model_name
        )
        if self.sentinel_embedding_dim is not None:
            dimension = self.sentinel_embedding_dim
        else:
            known_dim = KNOWN_EMBEDDING_MODEL_DIMENSIONS.get((provider, model_name))
            if known_dim is None:
                raise ValueError(
                    f"Unknown embedding dimension for provider='{provider}', "
                    f"model='{model_name}'. Set SENTINEL_EMBEDDING_DIM explicitly or use "
                    f"a known model (default: {default_spec.model_name}, "
                    f"{default_spec.dimension}d)."
                )
            dimension = known_dim
        return EmbeddingSpec(provider=provider, model_name=model_name, dimension=dimension)

    def get_internal_domains(self) -> tuple[str, ...]:
        """Return normalized lowercase internal domain suffixes."""
        return tuple(
            part.strip().lower().lstrip(".")
            for part in self.sentinel_internal_domains.split(",")
            if part.strip()
        )

    def get_api_key_registry(self) -> dict[str, ApiKeyEntry]:
        """Parse and validate SENTINEL_API_KEYS_JSON into a key -> principal mapping."""
        raw = self.sentinel_api_keys_json.get_secret_value().strip()
        if not raw:
            return {}
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError(f"SENTINEL_API_KEYS_JSON must be valid JSON: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValueError("SENTINEL_API_KEYS_JSON must be a JSON object mapping key to entry")
        registry: dict[str, ApiKeyEntry] = {}
        for api_key, meta in parsed.items():
            if not isinstance(api_key, str) or not api_key.strip():
                raise ValueError("API key in SENTINEL_API_KEYS_JSON must be a non-empty string")
            registry[api_key] = ApiKeyEntry.model_validate(meta)
        return registry

    def iter_secret_values(self) -> tuple[str, ...]:
        """Return all configured non-empty raw secret strings for log scrubbing."""
        secrets_list: list[str] = []
        secret_fields: tuple[SecretStr | None, ...] = (
            self.sentinel_mcp_auth_token,
            self.gemini_api_key,
            self.openai_api_key,
            self.anthropic_api_key,
            self.nvd_api_key,
            self.abusech_auth_key,
            self.virustotal_api_key,
            self.abuseipdb_api_key,
            self.otx_api_key,
        )
        for field_val in secret_fields:
            if field_val is not None:
                raw = field_val.get_secret_value().strip()
                if len(raw) >= 6:
                    secrets_list.append(raw)
        for api_key in self.get_api_key_registry():
            if len(api_key.strip()) >= 6:
                secrets_list.append(api_key.strip())
        # Deduplicate longest-first to avoid partial replacement artifacts
        unique = sorted(set(secrets_list), key=len, reverse=True)
        return tuple(unique)


def load_settings(env_file: str | None = ".env") -> Settings:
    """Load and validate Settings from environment variables and an optional .env file."""
    if env_file is None:
        return Settings(_env_file=None)  # type: ignore[call-arg]
    return Settings(_env_file=env_file)  # type: ignore[call-arg]
