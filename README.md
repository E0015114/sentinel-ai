# SentinelAI

**SentinelAI** is an AI engineering portfolio proof-of-concept demonstrating an enterprise-grade agentic cybersecurity platform for Tier 1–2 SOC alert triage, enrichment, MITRE ATT&CK correlation, and human-approved remediation drafting.

## Current Milestone Status

- **Phase 0 (Foundation)** — Complete: typed `pydantic-settings` config, secret-safe `structlog` logging, pure domain schemas & ports, deterministic SIEM alert normalizers (`canonical`, `elastic_ecs`, `ms_sentinel`), IOC extraction/defanging, and core security guardrails.
- **Phase 1 (Backend & Persistence)** — Complete: FastAPI application factory, async SQLAlchemy 2.0 + SQLite WAL persistence behind Phase 0 repository protocols, idempotent alert ingestion service, and environment-driven `X-API-Key` RBAC authentication.
- **Phase 2 (MCP Integration)** — Complete: two independent STDIO FastMCP servers (`sentinel-threat-intel` with 6 `ti_*` tools and `sentinel-soc-context` with 4 strictly read-only `soc_*` tools), explicit IOC-to-provider capability mapping, private-IOC blocking, opt-in mock mode (`SENTINEL_TI_MOCK_FALLBACK=false` default), and shared SQLite asset-seeding bootstrap.
- **Phase 3 (LangGraph Multi-Agent Orchestration)** — Complete: 5-stage `StateGraph` (`triage`, parallel `enrich_threat_intel` || `enrich_soc_context`, `threat_analysis`, `remediation`, and deterministic `verify_and_report`), provider-agnostic `LLMRouter`, token/wall-clock budgets, PII/secret redaction, prompt-injection framing, and single-retry citation verification.
- **Phase 4 (Enterprise Cybersecurity RAG & Knowledge Retrieval)** — Complete: local persistent Qdrant hybrid search (dense embeddings + lightweight BM25-inspired TF sparse encoder with Qdrant native `Modifier.IDF` fused via RRF) across four logical collections (`mitre_attack`, `vulnerabilities`, `playbooks_rules`, `incident_knowledge`), separated incremental/versioned ingestion pipeline (MITRE ATT&CK STIX 2.1, CISA KEV, resumable NVD CVE v2.0, Sigma rules, SOC runbooks, and explicitly labeled synthetic/demo incident cases), LangGraph Stage 3/4/5 grounding with symmetric partial-degradation handling, and offline `Recall@5` / `MRR@5` / `Exact-ID Hit@3` retrieval evaluation.
- **Upcoming Phases** — Not yet implemented: HITL approval workflows, background workers / SSE API control plane, and Streamlit SOC Workbench.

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

## Phase 4: Enterprise Cybersecurity Hybrid RAG (Qdrant)

SentinelAI keeps **exact IOC reputation lookups** (IPv4/IPv6, domains, URLs, MD5/SHA1/SHA256) strictly in the Phase 2 Threat Intelligence MCP server and uses **local persistent Qdrant** (`./data/qdrant`, zero Docker required) for hybrid cybersecurity knowledge retrieval:

- **Logical Collections:**
  - `mitre_attack` — MITRE ATT&CK Enterprise techniques & mitigations (offline STIX 2.1 seed or `--live` official STIX sync).
  - `vulnerabilities` — CISA KEV catalog + NVD CVE v2.0 records (offline seeds or `--live` resumable incremental NVD sync with overlap window & atomic watermark).
  - `playbooks_rules` — Curated SOC investigation/containment runbooks (heading-aware Markdown) and whole-file `validate_sigma_rule`-checked Sigma YAML rules.
  - `incident_knowledge` — Curated **synthetic/demo** POC reference cases (`is_synthetic=true`, `data_origin="synthetic_demo"`), clearly labeled in metadata, prompts, and reports so they are never mistaken for genuine historical organizational incidents.
- **Hybrid Retrieval & Providers:** Provider-agnostic dense embeddings (`fastembed` `BAAI/bge-small-en-v1.5` 384d default, plus `gemini`, `openai`, and `ollama`) paired with a lightweight BM25-inspired TF sparse encoder (`bm25_cyber`) + Qdrant native `Modifier.IDF` and `Fusion.RRF`. Provider/model/dimension consistency is validated against `ingestion_manifest.json` before both ingestion and retrieval.

### Ingestion, Search, Investigation & Evaluation (PowerShell)

```powershell
# 1. Ingest all offline curated seeds into ./data/qdrant (idempotent; re-running skips unchanged chunks)
uv run sentinel ingest --all

# 2. Optional live feed sync (MITRE STIX, CISA KEV, and resumable incremental NVD v2.0)
uv run sentinel ingest --sources mitre,kev,nvd --live

# 3. Direct hybrid retrieval inspection with metadata filters and provenance
uv run sentinel rag-search --collection vulnerabilities --query "CVE-2023-23397 Outlook NTLM" --is-kev

# 4. Run lightweight offline retrieval evaluation (Recall@5, MRR@5, Exact-ID@3, attribution, relevance)
uv run sentinel rag-eval --auto-ingest

# 5. Run end-to-end investigation with Qdrant hybrid RAG (pass --no-rag to disable)
uv run sentinel investigate --alert-file knowledge/sample_alerts/ms_sentinel_brute_force.json --enable-mock-ti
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
