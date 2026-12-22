# SentinelAI

**SentinelAI** is an AI engineering portfolio proof-of-concept demonstrating an enterprise-grade agentic cybersecurity platform for Tier 1–2 SOC alert triage, enrichment, MITRE ATT&CK correlation, and human-approved remediation drafting.

## Current Milestone Status

- **Phase 0 (Foundation)** — Complete: typed `pydantic-settings` config, secret-safe `structlog` logging, pure domain schemas & ports, deterministic SIEM alert normalizers (`canonical`, `elastic_ecs`, `ms_sentinel`), IOC extraction/defanging, and core security guardrails.
- **Phase 1 (Backend & Persistence)** — Complete: FastAPI application factory, async SQLAlchemy 2.0 + SQLite WAL persistence behind Phase 0 repository protocols, idempotent alert ingestion service, and environment-driven `X-API-Key` RBAC authentication.
- **Phase 2 (MCP Integration)** — Complete: two independent STDIO FastMCP servers (`sentinel-threat-intel` with 6 `ti_*` tools and `sentinel-soc-context` with 4 strictly read-only `soc_*` tools), explicit IOC-to-provider capability mapping, private-IOC blocking, opt-in mock mode (`SENTINEL_TI_MOCK_FALLBACK=false` default), and shared SQLite asset-seeding bootstrap.
- **Upcoming Phases** — Not yet implemented: LangGraph orchestration & AI agents (Phase 3), Qdrant hybrid RAG (Phase 4), background workers, and Streamlit SOC Workbench.

---

## Local Setup & Run (Windows PowerShell)

### 1. Install dependencies

```powershell
uv sync
```

### 2. Initialize local `.env` with secure random API keys

```powershell
uv run sentinel init-env
```

This creates a gitignored `.env` from `.env.example` with a randomly generated `admin` API key in `SENTINEL_API_KEYS_JSON`. To test analyst vs. admin RBAC locally, add a second `soc_analyst` entry to `SENTINEL_API_KEYS_JSON` in `.env`:

```env
SENTINEL_API_KEYS_JSON={"sai_analyst_local_key":{"principal_id":"analyst-1","role":"soc_analyst"},"sai_admin_local_key":{"principal_id":"local-admin","role":"admin"}}
```

### 3. Start the FastAPI backend

```powershell
uv run uvicorn sentinel_ai.api.app:create_app --factory --host 127.0.0.1 --port 8000 --reload
```

*(If `uv` is not on your `PATH`, run `.\.venv\Scripts\uvicorn.exe sentinel_ai.api.app:create_app --factory --host 127.0.0.1 --port 8000 --reload`.)*

On startup, the application automatically creates `./data/sentinel.db` in SQLite WAL mode and initializes the `alerts` and `investigations` tables. Interactive OpenAPI docs are available at `http://127.0.0.1:8000/docs`.

---

## API Endpoints (`/api/v1`)

All protected endpoints require the `X-API-Key` header and return RFC 7807 `application/problem+json` on errors with `X-Request-ID` correlation.

| Method & Path | Access / Roles | Description |
| :--- | :--- | :--- |
| `GET /api/v1/health/live` | Public | Process liveness probe (`200 OK`). |
| `GET /api/v1/health/ready` | Public | Readiness probe checking SQLite connectivity (`200 OK` / `503`). |
| `GET /api/v1/version` | Public | Service, package, API version, environment, and deployment mode. |
| `POST /api/v1/alerts` | `siem_ingestor`, `soc_analyst`, `soc_lead`, `admin` | Validates `RawAlertEnvelope`, normalizes to `CanonicalAlert`, persists alert + queued investigation, returns unique `investigation_id` (`202 Accepted`, or `200 OK` with `X-Idempotent-Replay: true` on duplicate). |
| `GET /api/v1/alerts` | `soc_analyst`, `soc_lead`, `admin` | Lists recently persisted canonical alerts (`?limit=50`). |
| `GET /api/v1/alerts/{alert_id}` | `soc_analyst`, `soc_lead`, `admin` | Retrieves a persisted `CanonicalAlert` by UUID. |
| `GET /api/v1/investigations` | `soc_analyst`, `soc_lead`, `admin` | Lists investigations, optionally filtered by `?status=queued\|running\|awaiting_approval\|completed\|failed_retryable\|failed\|cancelled`. |
| `GET /api/v1/investigations/{investigation_id}` | `soc_analyst`, `soc_lead`, `admin` | Retrieves a persisted `InvestigationRecord` with status and UTC timestamps. |
| `GET /api/v1/admin/status` | `admin` | Returns DB readiness, total alert count, and investigation counts grouped by status. |

---

## Example Requests

### PowerShell (`Invoke-RestMethod`)

```powershell
# 1. Health & version (public)
Invoke-RestMethod http://127.0.0.1:8000/api/v1/health/ready
Invoke-RestMethod http://127.0.0.1:8000/api/v1/version

# 2. Submit a canonical sample alert
$apiKey = "<YOUR_API_KEY_FROM_DOTENV>"
$payload = Get-Content -Raw .\knowledge\sample_alerts\canonical_c2.json
$res = Invoke-RestMethod -Method Post `
  -Uri http://127.0.0.1:8000/api/v1/alerts `
  -Headers @{ "X-API-Key" = $apiKey; "Idempotency-Key" = "demo-can-0001" } `
  -ContentType "application/json" `
  -Body $payload
$res

# 3. Fetch the persisted investigation record
Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/investigations/$($res.investigation_id)" `
  -Headers @{ "X-API-Key" = $apiKey }

# 4. Admin-only status endpoint (returns 403 for soc_analyst, 200 for admin)
Invoke-RestMethod -Uri http://127.0.0.1:8000/api/v1/admin/status `
  -Headers @{ "X-API-Key" = $apiKey }
```

### `curl`

```bash
curl -s http://127.0.0.1:8000/api/v1/health/ready
curl -s http://127.0.0.1:8000/api/v1/version

curl -s -X POST http://127.0.0.1:8000/api/v1/alerts \
  -H "Content-Type: application/json" \
  -H "X-API-Key: <YOUR_API_KEY>" \
  -H "Idempotency-Key: demo-can-0001" \
  -d @knowledge/sample_alerts/canonical_c2.json

curl -s http://127.0.0.1:8000/api/v1/admin/status \
  -H "X-API-Key: <YOUR_ADMIN_API_KEY>"
```

---

## Phase 2: FastMCP Servers (STDIO)

SentinelAI exposes two logically independent FastMCP servers over **STDIO** transport (logging strictly to `stderr` so `stdout` carries clean JSON-RPC frames):

### 1. Threat Intelligence MCP Server (`sentinel-threat-intel`)

- **Tools:** `ti_lookup_ip`, `ti_lookup_domain`, `ti_lookup_url`, `ti_lookup_hash`, `ti_lookup_threatfox`, `ti_lookup_urlhaus`.
- **Providers & Optional Env Keys:** Abuse.ch ThreatFox & URLhaus (`ABUSECH_AUTH_KEY`), VirusTotal v3 (`VIRUSTOTAL_API_KEY`), AbuseIPDB v2 (`ABUSEIPDB_API_KEY`).
- **Security & Capability Rules:** Validates all IOCs via `security/ioc_validator.py`, blocks private/internal IPs and corporate domains (`ERR_PRIVATE_IOC`) before any network call, never fetches target URLs directly, enforces vendor HTTPS allowlist with redirects disabled, and routes strictly by explicit IOC-to-provider capabilities (never querying unsupported providers such as SHA-1 on ThreatFox/URLhaus).
- **Opt-In Mock Mode:** `SENTINEL_TI_MOCK_FALLBACK=false` by default (returns `ERR_PROVIDER_UNCONFIGURED` when no live key is configured). When explicitly enabled (`SENTINEL_TI_MOCK_FALLBACK=true`), mock responses always return `verdict="unknown"`, `risk_score=0`, `is_mock=true`, clear mock provenance, and are never combined with live provider results.

### 2. SOC Context MCP Server (`sentinel-soc-context`)

- **Tools (Strictly Read-Only):** `soc_search_alerts`, `soc_get_investigation_history`, `soc_lookup_asset`, `soc_get_incident_context`.
- **Persistence:** Reuses Phase 1's SQLite database (`SENTINEL_DATABASE_URL`) and shares FastAPI's single idempotent database & asset-seeding bootstrap (`knowledge/assets_seed.yml` + `knowledge/allowlists_seed.yml`). Never fabricates missing alerts, investigations, or assets.

### Launch & End-to-End STDIO Demo (PowerShell)

```powershell
# Launch Threat Intelligence MCP Server over STDIO
uv run sentinel mcp threat-intel

# Launch SOC Context MCP Server over STDIO
uv run sentinel mcp soc-context

# Run end-to-end STDIO demonstration (opt-in mock mode if no TI API keys are configured)
uv run sentinel mcp-demo --enable-mock --seed-sample-alerts

# Run end-to-end STDIO demonstration using live TI API keys from .env
uv run sentinel mcp-demo --seed-sample-alerts
```

*(If `uv` is not on your `PATH`, invoke `.\.venv\Scripts\sentinel.exe` directly.)*

---

## Verification Commands

```powershell
uv run pytest
uv run ruff check .
uv run mypy src/sentinel_ai
```

## Architecture & Design Docs

- [ARCHITECTURE_BLUEPRINT.md](./ARCHITECTURE_BLUEPRINT.md)
- [TECHNICAL_DESIGN.md](./TECHNICAL_DESIGN.md)
- [IMPLEMENTATION_ROADMAP.md](./IMPLEMENTATION_ROADMAP.md)
