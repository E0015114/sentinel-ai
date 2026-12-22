"""Essential Phase 2 smoke tests and critical security regressions for FastMCP servers."""

from __future__ import annotations

import json
import os
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest
from fastmcp import Client as FastMCPClient
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from pydantic import SecretStr

from sentinel_ai.config import Settings
from sentinel_ai.domain.schemas.alert import RawAlertEnvelope
from sentinel_ai.mcp_servers.common.http_client import (
    HardenedVendorHttpClient,
    VendorHttpError,
)
from sentinel_ai.mcp_servers.demo import _extract_tool_json, _resolve_sentinel_command
from sentinel_ai.mcp_servers.soc_context import SocContextService, create_soc_context_server
from sentinel_ai.mcp_servers.threat_intel import (
    VENDOR_ALLOWED_HOSTS,
    ThreatIntelService,
    create_threat_intel_server,
)
from sentinel_ai.orchestration.normalizers import default_normalizer_registry
from sentinel_ai.persistence import (
    SQLAlertRepository,
    SQLInvestigationRepository,
    create_database_manager,
    initialize_soc_database,
)
from sentinel_ai.services.alert_ingestion import AlertIngestionService

SAMPLE_ALERT_PATH = Path("knowledge/sample_alerts/canonical_c2.json")
SAMPLE_SHA1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
SAMPLE_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def _make_settings(
    *,
    db_path: Path | None = None,
    mock_fallback: bool = False,
    abusech_key: str | None = None,
    vt_key: str | None = None,
    abuseipdb_key: str | None = None,
) -> Settings:
    db_url = (
        f"sqlite+aiosqlite:///{db_path.as_posix()}"
        if db_path is not None
        else "sqlite+aiosqlite:///:memory:"
    )
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        sentinel_env="test",
        sentinel_database_url=db_url,
        sentinel_ti_mock_fallback=mock_fallback,
        abusech_auth_key=SecretStr(abusech_key) if abusech_key else None,
        virustotal_api_key=SecretStr(vt_key) if vt_key else None,
        abuseipdb_api_key=SecretStr(abuseipdb_key) if abuseipdb_key else None,
    )


async def test_mcp_servers_register_expected_domain_scoped_tools(tmp_path: Path) -> None:
    settings = _make_settings(db_path=tmp_path / "tools.db")
    ti_server = create_threat_intel_server(settings)
    soc_server = create_soc_context_server(settings)

    ti_tool_names = {tool.name for tool in await ti_server.list_tools()}
    soc_tool_names = {tool.name for tool in await soc_server.list_tools()}

    assert ti_tool_names == {
        "ti_lookup_ip",
        "ti_lookup_domain",
        "ti_lookup_url",
        "ti_lookup_hash",
        "ti_lookup_threatfox",
        "ti_lookup_urlhaus",
    }
    assert soc_tool_names == {
        "soc_search_alerts",
        "soc_get_investigation_history",
        "soc_lookup_asset",
        "soc_get_incident_context",
    }


@pytest.mark.security
async def test_threat_intel_blocks_private_and_internal_iocs_with_zero_egress() -> None:
    outbound_calls: list[str] = []

    def fail_on_egress(request: httpx.Request) -> httpx.Response:
        outbound_calls.append(str(request.url))
        raise AssertionError(f"Unexpected outbound call for private IOC: {request.url}")

    settings = _make_settings(
        abusech_key="secret_abusech_key_123456",
        vt_key="secret_vt_key_123456",
        abuseipdb_key="secret_abuseipdb_key_123456",
    )
    service = ThreatIntelService(settings, http_transport=httpx.MockTransport(fail_on_egress))

    for private_ip in ("10.10.1.10", "127.0.0.1", "169.254.169.254", "::ffff:127.0.0.1"):
        res = await service.lookup_ip(private_ip)
        assert res["ok"] is False
        assert res["error_code"] == "ERR_PRIVATE_IOC"
        assert res["provenance"]["mode"] == "validation_blocked"

    dom_res = await service.lookup_domain("dc01.corp.local")
    assert dom_res["ok"] is False
    assert dom_res["error_code"] == "ERR_PRIVATE_IOC"

    url_res = await service.lookup_url("http://127.0.0.1/admin")
    assert url_res["ok"] is False
    assert url_res["error_code"] == "ERR_PRIVATE_IOC"

    assert outbound_calls == []


@pytest.mark.security
async def test_capability_mapping_rejects_unsupported_ioc_types_without_clean_fallback() -> None:
    requested_hosts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested_hosts.append(request.url.host)
        return httpx.Response(
            200,
            json={
                "data": {
                    "attributes": {
                        "last_analysis_stats": {
                            "malicious": 0,
                            "suspicious": 0,
                            "harmless": 0,
                            "undetected": 50,
                        },
                        "tags": [],
                    }
                }
            },
        )

    settings = _make_settings(
        abusech_key="secret_abusech_key_123456",
        vt_key="secret_vt_key_123456",
    )
    service = ThreatIntelService(settings, http_transport=httpx.MockTransport(handler))

    # ThreatFox and URLhaus do not support SHA-1: must reject cleanly, never query or mark benign
    tf_res = await service.lookup_threatfox(SAMPLE_SHA1, indicator_type="sha1")
    assert tf_res["ok"] is False
    assert tf_res["error_code"] == "ERR_UNSUPPORTED_IOC_TYPE"
    assert tf_res["provenance"]["providers_unsupported"] == ["threatfox"]

    uh_res = await service.lookup_urlhaus(SAMPLE_SHA1, lookup_type="hash")
    assert uh_res["ok"] is False
    assert uh_res["error_code"] == "ERR_UNSUPPORTED_IOC_TYPE"
    assert uh_res["provenance"]["providers_unsupported"] == ["urlhaus"]
    assert requested_hosts == []

    # Composite hash lookup for SHA-1 must ONLY query VirusTotal and report skipped providers
    hash_res = await service.lookup_hash(SAMPLE_SHA1, hash_type="sha1")
    assert hash_res["ok"] is True
    assert requested_hosts == ["www.virustotal.com"]
    assert hash_res["provenance"]["providers_queried"] == ["virustotal"]
    assert set(hash_res["provenance"]["providers_unsupported"]) == {"threatfox", "urlhaus"}


async def test_mock_fallback_default_off_and_strict_non_mixing_policy() -> None:
    # 1. Default settings: mock fallback is OFF -> structured ERR_PROVIDER_UNCONFIGURED
    default_settings = _make_settings()
    assert default_settings.sentinel_ti_mock_fallback is False
    default_svc = ThreatIntelService(default_settings)
    unconfigured = await default_svc.lookup_ip("185.220.101.45")
    assert unconfigured["ok"] is False
    assert unconfigured["error_code"] == "ERR_PROVIDER_UNCONFIGURED"
    assert unconfigured["is_mock"] is False

    # 2. Explicit mock fallback ON with zero keys -> verdict="unknown", risk_score=0, is_mock=True
    mock_settings = _make_settings(mock_fallback=True)
    mock_svc = ThreatIntelService(mock_settings)
    mock_res = await mock_svc.lookup_ip("185.220.101.45")
    assert mock_res["ok"] is True
    assert mock_res["is_mock"] is True
    assert mock_res["provenance"]["mode"] == "mock"
    assert mock_res["data"]["verdict"] == "unknown"
    assert mock_res["data"]["risk_score"] == 0
    assert mock_res["data"]["is_mock"] is True
    assert all(
        hit["is_mock"] is True and hit["verdict"] == "unknown"
        for hit in mock_res["data"]["provider_hits"]
    )

    # 3. Live key + mock fallback ON -> LIVE ONLY, never mixes mock hits into live score
    def abuseipdb_only(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "api.abuseipdb.com"
        return httpx.Response(
            200,
            json={
                "data": {
                    "abuseConfidenceScore": 88,
                    "totalReports": 42,
                    "isWhitelisted": False,
                    "isp": "Example Transit",
                    "countryCode": "DE",
                }
            },
        )

    mixed_settings = _make_settings(mock_fallback=True, abuseipdb_key="secret_abuseipdb_123456")
    mixed_svc = ThreatIntelService(
        mixed_settings,
        http_transport=httpx.MockTransport(abuseipdb_only),
    )
    live_res = await mixed_svc.lookup_ip("185.220.101.45")
    assert live_res["ok"] is True
    assert live_res["is_mock"] is False
    assert live_res["provenance"]["mode"] == "live"
    assert live_res["provenance"]["providers_queried"] == ["abuseipdb"]
    assert live_res["provenance"]["providers_mocked"] == []
    assert set(live_res["provenance"]["providers_unconfigured"]) == {"virustotal", "threatfox"}
    assert live_res["data"]["verdict"] == "malicious"
    assert live_res["data"]["risk_score"] == 88
    assert all(hit["is_mock"] is False for hit in live_res["data"]["provider_hits"])


@pytest.mark.security
async def test_live_url_lookup_never_fetches_target_and_scrubs_api_keys() -> None:
    leaked_key_candidate = "abusech_secret_token_99887766"
    seen_hosts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_hosts.append(request.url.host)
        if request.url.host == "urlhaus-api.abuse.ch":
            return httpx.Response(
                200,
                json={
                    "query_status": "ok",
                    "url_status": "online",
                    "threat": "malware_download",
                    "tags": ["cobaltstrike"],
                },
            )
        if request.url.host == "threatfox-api.abuse.ch":
            # Simulate upstream failure mentioning secret to verify scrubbing
            return httpx.Response(401, json={"error": leaked_key_candidate})
        raise AssertionError(f"Unexpected host: {request.url.host}")

    settings = _make_settings(abusech_key=leaked_key_candidate)
    service = ThreatIntelService(settings, http_transport=httpx.MockTransport(handler))

    res = await service.lookup_url("https://evil-c2-stage.example.com/beacon/v1")
    assert res["ok"] is True
    assert "evil-c2-stage.example.com" not in seen_hosts
    assert set(seen_hosts).issubset(VENDOR_ALLOWED_HOSTS)
    assert res["data"]["verdict"] == "malicious"
    assert leaked_key_candidate not in json.dumps(res)


async def test_soc_context_read_only_sqlite_queries_and_shared_asset_seeding(
    tmp_path: Path,
) -> None:
    db_file = tmp_path / "phase2_soc.db"
    settings = _make_settings(db_path=db_file)

    # Use the shared Phase 1/2 bootstrap + Phase 1 alert ingestion service
    db_manager = create_database_manager(settings.sentinel_database_url)
    try:
        seeded_count = await initialize_soc_database(db_manager)
        assert seeded_count >= 4

        sample_payload = json.loads(SAMPLE_ALERT_PATH.read_text(encoding="utf-8"))
        envelope = RawAlertEnvelope.model_validate(sample_payload)
        async with db_manager.session() as session:
            ingest = AlertIngestionService(
                alert_repo=SQLAlertRepository(session),
                investigation_repo=SQLInvestigationRepository(session),
                normalizer_registry=default_normalizer_registry(),
                settings=settings,
                transaction=session,
            )
            submission = await ingest.submit_alert(envelope, actor_id="phase2-test")

        soc_service = SocContextService(settings, db_manager=db_manager)

        # 1. Asset inventory lookup
        asset_res = await soc_service.lookup_asset(hostname="dc01.corp.local")
        assert asset_res["ok"] is True
        assert asset_res["is_mock"] is False
        assert asset_res["provenance"]["mode"] == "local_db"
        assert asset_res["data"]["found"] is True
        assert asset_res["data"]["asset"]["criticality"] == "crown_jewel"

        # 2. Missing asset must return found=False (never fabricated)
        missing_asset = await soc_service.lookup_asset(hostname="nonexistent-host.corp.local")
        assert missing_asset["ok"] is True
        assert missing_asset["data"]["found"] is False
        assert missing_asset["data"]["asset"] is None

        # 3. Alert search against persisted Phase 1 alert
        alerts_res = await soc_service.search_alerts(hostname="wks-jdoe-104.corp.local")
        assert alerts_res["ok"] is True
        assert alerts_res["data"]["total_returned"] == 1
        assert alerts_res["data"]["alerts"][0]["external_alert_id"] == "CAN-2026-0001"

        # 4. Investigation history lookup
        hist_res = await soc_service.get_investigation_history(
            alert_id=str(submission.alert.alert_id)
        )
        assert hist_res["ok"] is True
        assert hist_res["data"]["total_returned"] == 1
        assert hist_res["data"]["investigations"][0]["status"] == "queued"

        # 5. Consolidated incident context (respects both hostname AND username)
        ctx_res = await soc_service.get_incident_context(
            hostname="wks-jdoe-104.corp.local",
            username="jdoe",
        )
        assert ctx_res["ok"] is True
        assert ctx_res["data"]["asset"]["asset_id"] == "asset-wks-104"
        assert len(ctx_res["data"]["related_alerts"]) == 1
        assert len(ctx_res["data"]["investigations"]) == 1

        mismatch_ctx = await soc_service.get_incident_context(
            hostname="wks-jdoe-104.corp.local",
            username="unrelated_user",
        )
        assert mismatch_ctx["ok"] is True
        assert mismatch_ctx["data"]["asset"]["asset_id"] == "asset-wks-104"
        assert mismatch_ctx["data"]["related_alerts"] == []
        assert mismatch_ctx["data"]["investigations"] == []
    finally:
        await db_manager.dispose()


async def test_streaming_size_limit_connection_reuse_and_lifecycle_shutdown(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Streaming response-size cap aborts immediately before reading remaining chunks
    chunks_yielded = 0

    class OversizedStream(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            nonlocal chunks_yielded
            for _ in range(10):
                chunks_yielded += 1
                yield b"a" * 65_536  # 64 KiB per chunk; 5th chunk exceeds 256 KiB

    def oversized_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=OversizedStream())

    http_client = HardenedVendorHttpClient(
        allowed_hosts=VENDOR_ALLOWED_HOSTS,
        max_response_bytes=262_144,
        transport=httpx.MockTransport(oversized_handler),
    )
    try:
        with pytest.raises(VendorHttpError, match="exceeded 262144 byte limit"):
            await http_client.request_json(
                "GET",
                "https://www.virustotal.com/api/v3/domains/example.com",
                provider="virustotal",
            )
        assert chunks_yielded == 5  # Aborted immediately on the chunk crossing 256 KiB
    finally:
        await http_client.aclose()

    # 2. ThreatIntelService reuses one AsyncClient across requests and closes cleanly
    def ok_vt_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "data": {
                    "attributes": {
                        "last_analysis_stats": {
                            "malicious": 0,
                            "suspicious": 0,
                            "harmless": 5,
                            "undetected": 10,
                        },
                        "tags": [],
                    }
                }
            },
        )

    ti_settings = _make_settings(vt_key="secret_vt_key_reuse_check")
    ti_svc = ThreatIntelService(ti_settings, http_transport=httpx.MockTransport(ok_vt_handler))
    await ti_svc.lookup_domain("example.com")
    first_client = ti_svc._http_client._client
    assert first_client is not None and not first_client.is_closed
    await ti_svc.lookup_domain("example.org")
    assert ti_svc._http_client._client is first_client
    await ti_svc.close()
    assert first_client.is_closed

    # 3. SOC MCP server disposes owned DB on shutdown, but preserves externally supplied DB
    from sentinel_ai.persistence.database import DatabaseManager

    disposed_ids: list[int] = []
    original_dispose = DatabaseManager.dispose

    async def tracked_dispose(self: DatabaseManager) -> None:
        disposed_ids.append(id(self))
        await original_dispose(self)

    monkeypatch.setattr(DatabaseManager, "dispose", tracked_dispose)

    ext_db_file = tmp_path / "external_lifecycle.db"
    ext_settings = _make_settings(db_path=ext_db_file)
    external_db = create_database_manager(ext_settings.sentinel_database_url)
    try:
        ext_server = create_soc_context_server(ext_settings, db_manager=external_db)
        async with FastMCPClient(ext_server) as client:
            res = await client.call_tool("soc_lookup_asset", {"hostname": "dc01.corp.local"})
            assert _extract_tool_json(res)["data"]["found"] is True
        # External DatabaseManager must NOT be disposed on server shutdown
        assert id(external_db) not in disposed_ids
        assert await external_db.check_health() is True
    finally:
        await external_db.dispose()

    disposed_ids.clear()
    owned_db_file = tmp_path / "owned_lifecycle.db"
    owned_settings = _make_settings(db_path=owned_db_file)
    owned_server = create_soc_context_server(owned_settings)
    async with FastMCPClient(owned_server) as client:
        res = await client.call_tool("soc_lookup_asset", {"hostname": "dc01.corp.local"})
        assert _extract_tool_json(res)["data"]["found"] is True
    # Owned DatabaseManager MUST be disposed on server shutdown
    assert len(disposed_ids) == 1


async def test_stdio_protocol_round_trip_smoke(tmp_path: Path) -> None:
    """Verify both independent MCP servers speak clean JSON-RPC over real STDIO."""
    db_file = tmp_path / "stdio_smoke.db"
    env = dict(os.environ)
    env["SENTINEL_DATABASE_URL"] = f"sqlite+aiosqlite:///{db_file.as_posix()}"
    env["SENTINEL_TI_MOCK_FALLBACK"] = "true"
    for key_var in ("ABUSECH_AUTH_KEY", "VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY"):
        env.pop(key_var, None)

    ti_cmd, ti_args = _resolve_sentinel_command(["mcp", "threat-intel"])
    async with (
        stdio_client(StdioServerParameters(command=ti_cmd, args=ti_args, env=env)) as (r, w),
        ClientSession(r, w) as session,
    ):
        await session.initialize()
        tools = await session.list_tools()
        assert len(tools.tools) == 6
        raw = await session.call_tool("ti_lookup_ip", {"ip": "185.220.101.45"})
        parsed = _extract_tool_json(raw)
        assert parsed["ok"] is True
        assert parsed["is_mock"] is True
        assert parsed["data"]["verdict"] == "unknown"

    soc_cmd, soc_args = _resolve_sentinel_command(["mcp", "soc-context"])
    async with (
        stdio_client(StdioServerParameters(command=soc_cmd, args=soc_args, env=env)) as (r, w),
        ClientSession(r, w) as session,
    ):
        await session.initialize()
        tools = await session.list_tools()
        assert len(tools.tools) == 4
        raw = await session.call_tool("soc_lookup_asset", {"hostname": "dc01.corp.local"})
        parsed = _extract_tool_json(raw)
        assert parsed["ok"] is True
        assert parsed["data"]["found"] is True
        assert parsed["data"]["asset"]["asset_id"] == "asset-dc-01"
