"""Phase 0 unit tests for configuration loading, .env bootstrap, and secret-safe logging."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import SecretStr, ValidationError

from sentinel_ai.config import (
    Settings,
    configure_logging,
    get_logger,
    init_local_env,
    load_settings,
    scrub_secrets,
)


@pytest.mark.unit
def test_default_settings_use_gemini_and_local_lite(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "SENTINEL_LLM_PROVIDER",
        "SENTINEL_FAST_MODEL",
        "SENTINEL_REASONING_MODEL",
        "SENTINEL_DEPLOYMENT_MODE",
        "SENTINEL_QDRANT_MODE",
    ):
        monkeypatch.delenv(var, raising=False)

    settings = load_settings(env_file=None)
    assert settings.sentinel_deployment_mode == "local_lite"
    assert settings.sentinel_llm_provider == "gemini"
    assert settings.sentinel_fast_model == "gemini-2.5-flash"
    assert settings.sentinel_reasoning_model == "gemini-2.5-pro"
    assert settings.sentinel_qdrant_mode == "embedded"
    assert settings.nvd_api_key is None
    assert settings.sentinel_max_iocs_per_alert == 25


@pytest.mark.unit
def test_init_local_env_generates_random_keys_and_loads_cleanly(tmp_path: Path) -> None:
    example = Path(".env.example")
    target_env = tmp_path / ".env"

    result = init_local_env(env_path=target_env, example_path=example)
    assert result.created is True
    assert result.api_key_generated is True
    assert result.mcp_token_generated is True

    content = target_env.read_text(encoding="utf-8")
    assert "REPLACE_WITH_RANDOM_DEV_API_KEY" not in content
    assert "REPLACE_WITH_RANDOM_MCP_TOKEN" not in content

    # Second run without --force must not overwrite existing .env
    second = init_local_env(env_path=target_env, example_path=example, force=False)
    assert second.created is False
    assert target_env.read_text(encoding="utf-8") == content

    # Settings must load directly from generated .env with valid RBAC registry
    loaded = load_settings(env_file=str(target_env))
    registry = loaded.get_api_key_registry()
    assert len(registry) == 1
    api_key, entry = next(iter(registry.items()))
    assert api_key.startswith("sai_dev_")
    assert entry.role == "admin"
    assert loaded.sentinel_mcp_auth_token.get_secret_value().startswith("sai_mcp_")
    assert api_key in loaded.iter_secret_values()


@pytest.mark.unit
def test_workspace_dotenv_loads_valid_settings() -> None:
    env_file = Path(".env")
    assert env_file.exists(), "Local .env should exist after init-env"
    settings = load_settings(env_file=str(env_file))
    assert settings.sentinel_llm_provider == "gemini"
    assert len(settings.get_api_key_registry()) >= 1
    assert settings.sentinel_mcp_auth_token.get_secret_value() != ""


@pytest.mark.unit
def test_settings_rejects_inconsistent_scale_out_config() -> None:
    with pytest.raises(ValidationError, match="SENTINEL_QDRANT_URL"):
        Settings(_env_file=None, sentinel_qdrant_mode="server", sentinel_qdrant_url=None)  # type: ignore[call-arg]

    with pytest.raises(ValidationError, match="SENTINEL_REDIS_URL"):
        Settings(_env_file=None, sentinel_cache_backend="redis", sentinel_redis_url="")  # type: ignore[call-arg]

    with pytest.raises(ValidationError, match="SENTINEL_API_KEYS_JSON"):
        Settings(_env_file=None, sentinel_api_keys_json=SecretStr("{bad json"))  # type: ignore[call-arg]


@pytest.mark.security
def test_structured_logging_never_leaks_secrets(capsys: pytest.CaptureFixture[str]) -> None:
    dev_api_key = "sai_dev_super_secret_local_key_998877"
    gemini_key = "AIzaSyD1234567890abcdefghijklmnopqrstuv"
    aws_key = "AKIAIOSFODNN7EXAMPLE"
    jwt_val = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
        "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
    )

    configure_logging(
        log_level="INFO",
        log_format="json",
        known_secrets=[dev_api_key, gemini_key],
    )
    logger = get_logger("test_security")
    logger.info(
        "auth_check",
        api_key=dev_api_key,
        secret_obj=SecretStr("raw_secret_str_value"),
        note=(
            f"Header Bearer mytok12345 and {gemini_key} and {aws_key} "
            f"and {jwt_val} password=MyPassword123!"
        ),
        nested={"x-api-key": dev_api_key, "safe_field": "ok"},
    )

    output = capsys.readouterr().out.strip()
    assert output
    parsed = json.loads(output)
    assert parsed["event"] == "auth_check"
    assert parsed["nested"]["safe_field"] == "ok"

    # Zero leakage check across full serialized log line
    for forbidden in (
        dev_api_key,
        gemini_key,
        aws_key,
        jwt_val,
        "raw_secret_str_value",
        "mytok12345",
        "MyPassword123!",
    ):
        assert forbidden not in output


@pytest.mark.security
def test_scrub_secrets_helper_handles_nested_structures() -> None:
    payload = {
        "authorization": "Bearer abcdef123456",
        "items": ["safe", "key=sk-proj-1234567890abcdef1234567890", SecretStr("hidden")],
    }
    cleaned = scrub_secrets(payload, known_secrets=["custom_secret_token_99"])
    assert cleaned["authorization"] == "[REDACTED]"
    assert cleaned["items"][0] == "safe"
    assert "sk-proj-" not in cleaned["items"][1]
    assert cleaned["items"][2] == "[REDACTED]"
