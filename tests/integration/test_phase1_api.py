"""Minimal Phase 1 integration smoke tests for FastAPI backend, SQLite persistence, and RBAC."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest
from pydantic import SecretStr

from sentinel_ai.api import create_app
from sentinel_ai.config import Settings

ANALYST_KEY = "sai_test_analyst_key_0001"
ADMIN_KEY = "sai_test_admin_key_0001"
SAMPLE_ALERT_PATH = Path("knowledge/sample_alerts/canonical_c2.json")


@pytest.fixture
async def client(tmp_path: Path) -> AsyncIterator[httpx.AsyncClient]:
    """Build an isolated FastAPI app backed by a temporary SQLite database."""
    db_file = tmp_path / "phase1_test.db"
    api_keys = json.dumps(
        {
            ANALYST_KEY: {"principal_id": "analyst-1", "role": "soc_analyst"},
            ADMIN_KEY: {"principal_id": "admin-1", "role": "admin"},
        }
    )
    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        sentinel_env="test",
        sentinel_database_url=f"sqlite+aiosqlite:///{db_file.as_posix()}",
        sentinel_checkpointer_url=str(tmp_path / "phase1_checkpoints.db"),
        sentinel_api_keys_json=SecretStr(api_keys),
    )
    app = create_app(settings=settings)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as async_client,
    ):
        yield async_client


async def test_health_and_version_endpoints(client: httpx.AsyncClient) -> None:
    live = await client.get("/api/v1/health/live")
    assert live.status_code == 200
    assert live.json() == {"status": "ok"}
    assert "X-Request-ID" in live.headers

    ready = await client.get("/api/v1/health/ready")
    assert ready.status_code == 200
    assert ready.json() == {"status": "ready", "database": "ok"}

    version = await client.get("/api/v1/version")
    assert version.status_code == 200
    body = version.json()
    assert body["service"] == "sentinel-ai"
    assert body["api_version"] == "v1"
    assert body["deployment_mode"] == "local_lite"


async def test_api_key_auth_and_role_enforcement(client: httpx.AsyncClient) -> None:
    # Missing key -> 401 RFC 7807
    missing = await client.get("/api/v1/alerts")
    assert missing.status_code == 401
    assert missing.headers["content-type"].startswith("application/problem+json")
    assert missing.json()["error_code"] == "ERR_AUTHENTICATION"

    # Invalid key -> 401
    invalid = await client.get("/api/v1/alerts", headers={"X-API-Key": "wrong-key"})
    assert invalid.status_code == 401

    # Analyst cannot access admin-only endpoint -> 403
    forbidden = await client.get("/api/v1/admin/status", headers={"X-API-Key": ANALYST_KEY})
    assert forbidden.status_code == 403
    assert forbidden.json()["error_code"] == "ERR_AUTHORIZATION"

    # Admin can access admin-only endpoint -> 200
    allowed = await client.get("/api/v1/admin/status", headers={"X-API-Key": ADMIN_KEY})
    assert allowed.status_code == 200
    assert allowed.json()["role"] == "admin"
    assert allowed.json()["database_ready"] is True


async def test_alert_submission_persistence_and_idempotency(client: httpx.AsyncClient) -> None:
    sample_payload = json.loads(SAMPLE_ALERT_PATH.read_text(encoding="utf-8"))
    headers = {"X-API-Key": ANALYST_KEY, "Idempotency-Key": "idem-can-0001"}

    # Initial submission -> 202 Accepted with unique investigation_id
    created = await client.post("/api/v1/alerts", json=sample_payload, headers=headers)
    assert created.status_code == 202
    created_body = created.json()
    assert created_body["status"] == "queued"
    assert created_body["replayed"] is False
    assert created_body["extracted_ioc_count"] >= 1
    alert_id = created_body["alert_id"]
    investigation_id = created_body["investigation_id"]

    # Persisted alert and investigation are retrievable with status & timestamps
    fetched_alert = await client.get(
        f"/api/v1/alerts/{alert_id}",
        headers={"X-API-Key": ANALYST_KEY},
    )
    assert fetched_alert.status_code == 200
    assert fetched_alert.json()["external_alert_id"] == sample_payload["external_alert_id"]

    fetched_inv = await client.get(
        f"/api/v1/investigations/{investigation_id}",
        headers={"X-API-Key": ANALYST_KEY},
    )
    assert fetched_inv.status_code == 200
    inv_body = fetched_inv.json()
    assert inv_body["investigation_id"] == investigation_id
    assert inv_body["alert_id"] == alert_id
    assert inv_body["status"] == "queued"
    assert inv_body["updated_at"] is not None

    # Idempotent replay -> 200 OK returning the same investigation_id
    replayed = await client.post("/api/v1/alerts", json=sample_payload, headers=headers)
    assert replayed.status_code == 200
    assert replayed.headers.get("X-Idempotent-Replay") == "true"
    assert replayed.json()["investigation_id"] == investigation_id
    assert replayed.json()["replayed"] is True

    # Admin status reflects persisted counts
    admin_res = await client.get("/api/v1/admin/status", headers={"X-API-Key": ADMIN_KEY})
    assert admin_res.status_code == 200
    assert admin_res.json()["total_alerts"] == 1
    assert admin_res.json()["investigations_by_status"]["queued"] == 1


async def test_idempotency_key_conflict_returns_409(client: httpx.AsyncClient) -> None:
    sample_payload = json.loads(SAMPLE_ALERT_PATH.read_text(encoding="utf-8"))
    headers = {"X-API-Key": ANALYST_KEY, "Idempotency-Key": "idem-conflict-0001"}

    created = await client.post("/api/v1/alerts", json=sample_payload, headers=headers)
    assert created.status_code == 202

    # Reusing key with a different external_alert_id -> 409 Conflict
    diff_ext_id = {**sample_payload, "external_alert_id": "CAN-2026-9999"}
    conflict_ext = await client.post("/api/v1/alerts", json=diff_ext_id, headers=headers)
    assert conflict_ext.status_code == 409
    assert conflict_ext.headers["content-type"].startswith("application/problem+json")
    assert conflict_ext.json()["error_code"] == "ERR_IDEMPOTENCY_CONFLICT"

    # Reusing key with a different source_system -> 409 Conflict
    diff_source = {**sample_payload, "source_system": "elastic_ecs"}
    conflict_src = await client.post("/api/v1/alerts", json=diff_source, headers=headers)
    assert conflict_src.status_code == 409
    assert conflict_src.json()["error_code"] == "ERR_IDEMPOTENCY_CONFLICT"


async def test_investigation_status_filter_supports_full_domain_enum(
    client: httpx.AsyncClient,
) -> None:
    for status_value in ("failed_retryable", "cancelled"):
        res = await client.get(
            "/api/v1/investigations",
            params={"status": status_value},
            headers={"X-API-Key": ANALYST_KEY},
        )
        assert res.status_code == 200
        assert res.json() == {"items": [], "count": 0}


async def test_invalid_alert_payload_returns_rfc7807_422(client: httpx.AsyncClient) -> None:
    bad_payload = {"source_system": "canonical", "external_alert_id": "BAD-1", "payload": {}}
    res = await client.post(
        "/api/v1/alerts",
        json=bad_payload,
        headers={"X-API-Key": ANALYST_KEY},
    )
    assert res.status_code == 422
    assert res.headers["content-type"].startswith("application/problem+json")
    assert res.json()["error_code"] == "ERR_VALIDATION"
