# SentinelAI

**SentinelAI** is an AI engineering portfolio proof-of-concept demonstrating an enterprise-grade agentic cybersecurity platform for Tier 1–2 SOC alert triage, enrichment, MITRE ATT&CK correlation, and human-approved remediation drafting.

## Current Milestone Status

- **Phase 0 (Foundation)** — Complete: typed `pydantic-settings` config, secret-safe `structlog` logging, pure domain schemas & ports, deterministic SIEM alert normalizers (`canonical`, `elastic_ecs`, `ms_sentinel`), IOC extraction/defanging, and core security guardrails.
- **Phase 1 (Backend & Persistence)** — Complete: FastAPI application factory, async SQLAlchemy 2.0 + SQLite WAL persistence behind Phase 0 repository protocols, idempotent alert ingestion service, and environment-driven `X-API-Key` RBAC authentication.
- **Upcoming Phases** — Not yet implemented: LangGraph orchestration & agents, FastMCP servers, Qdrant hybrid RAG, background workers, and Streamlit SOC Workbench.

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
