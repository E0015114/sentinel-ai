# SentinelAI

**SentinelAI** is an agentic cybersecurity intelligence platform for Tier 1–2 SOC alert triage, IOC enrichment, MITRE ATT&CK and CVE correlation, hybrid RAG grounding, and two-gate human-approved remediation drafting. It runs locally with zero Docker required over SQLite, embedded Qdrant, FastMCP (STDIO), FastAPI, and Streamlit.

## Current Milestone Status (Phases 0–6 Complete)

- **Phase 0 — Foundation & Security Primitives (Complete):** `pydantic-settings` configuration, secret-scrubbed `structlog` logging, pure domain schemas and ports, deterministic SIEM normalizers (`canonical`, `elastic_ecs`, `ms_sentinel`), IOC extraction/defanging, SSRF/private-IOC validation, PII/secret redaction, nonce-tagged prompt-injection framing, safe Sigma YAML validation, and SHA-256 audit hash chaining.
- **Phase 1 — Backend & Persistence (Complete):** FastAPI control plane (`create_app`), async SQLAlchemy 2.0 + SQLite WAL persistence (`BEGIN IMMEDIATE` transactions), idempotent alert ingestion, RFC 7807 `ProblemDetails` error handling, and constant-time `X-API-Key` RBAC authentication.
- **Phase 2 — Domain-Scoped FastMCP Servers (Complete):** Independent STDIO FastMCP servers (`sentinel-threat-intel` with 6 `ti_*` tools and `sentinel-soc-context` with 4 strictly read-only `soc_*` tools), explicit IOC-to-provider capability routing, private-IOC blocking, hardened vendor HTTP egress, and opt-in mock mode (`SENTINEL_TI_MOCK_FALLBACK=false` default).
- **Phase 3 — LangGraph Multi-Agent Orchestration (Complete):** Hybrid deterministic + LLM `StateGraph` with parallel MCP enrichment behind an explicit join barrier, provider-agnostic `LLMRouter` (`gemini` default, plus `openai`, `anthropic`, and `ollama`), token/wall-clock budgets, and single-retry deterministic citation & Sigma verification.
- **Phase 4 — Enterprise Cybersecurity Hybrid RAG (Complete):** Local persistent Qdrant hybrid search (dense embeddings + lightweight BM25-inspired TF sparse encoder with Qdrant native `Modifier.IDF`, fused via RRF) across 4 collections (`mitre_attack`, `vulnerabilities`, `playbooks_rules`, `incident_knowledge`), incremental versioned ingestion, manifest validation, and offline retrieval benchmarks.
- **Phase 5 — Two-Gate HITL Approvals & Crash Reconciliation (Complete):** Durable LangGraph `interrupt()` / `Command(resume=...)` gates over isolated SQLite checkpointing (`./data/checkpoints.db`), Gate 1 verdict review (`approve` / `override_verdict` / `reject_as_fp`), Gate 2 inert draft remediation review (`approve` / `edit` / `reject`), severity-based RBAC, atomic CAS claiming, idempotency replay, 6-window crash reconciliation, and SHA-256 audit-chain verification.
- **Phase 6 — SOC Analyst Interface & Allowlisted SSE Streaming (Complete):** Thin, API-driven Streamlit SOC Workbench, non-blocking investigation start (`POST /start`), single-worker in-process `InvestigationEventBus`, allowlisted secret-scrubbed SSE progress stream (`Last-Event-ID` replay, subscribe-before-catchup, `seq_id` gap backfill, JSON fallback), two-mode `failed_retryable` retry, and owned-only Qdrant lifespan with graceful degradation.

> **Current Deployment Scope:** SentinelAI runs as a single-worker local application (SQLite WAL + embedded Qdrant + in-process `InvestigationEventBus`). PostgreSQL, Redis, Docker Compose, distributed workers, and multi-worker SSE pub/sub are not implemented yet and remain optional future milestones.

---

## Architecture Overview

### Nine-Node LangGraph Workflow & Two HITL Gates

1. **`triage`** — Deterministic allowlist/conflict guard + prompt-injection marker scan + fast-tier LLM triage (high-confidence benign fast path skips enrichment and remediation).
2. **`enrich_threat_intel`** — Deterministic bounded parallel `sentinel-threat-intel` MCP lookups for public IOCs only.
3. **`enrich_soc_context`** — Deterministic `sentinel-soc-context` MCP lookups (runs in parallel with Stage 2a behind an explicit LangGraph join barrier).
4. **`threat_analysis`** — Reasoning-tier LLM correlation grounded in Qdrant hybrid RAG (`mitre_attack`, `vulnerabilities`, `incident_knowledge`).
5. **`verdict_approval` (Gate 1 HITL)** — Pure `interrupt()` gate triggered on High/Critical severity, low confidence (`< 0.70`), `suspicious_needs_escalation`, conflicting/allowlist signals, `crown_jewel` asset, or prompt-injection markers (or always when `SENTINEL_HITL_POLICY=always`). Preserves original model assessment immutably on override.
6. **`remediation`** — Reasoning-tier LLM drafting inert containment/eradication steps (`requires_human_approval=True`) and Sigma/KQL rules grounded in `playbooks_rules` and `incident_knowledge`.
7. **`verify_and_report`** — Deterministic verification of IOCs, MITRE IDs, CVEs, RAG chunk IDs, Sigma YAML safety, and secret leakage with at most 1 repair pass.
8. **`remediation_approval` (Gate 2 HITL)** — Pure `interrupt()` gate for reviewing, editing (with server-side Sigma validation before claiming), approving, or rejecting inert remediation drafts. SentinelAI **never** auto-executes remediation actions.
9. **`finalize_report`** — Compiles final JSON + HTML-escaped Markdown `FinalInvestigationReport` with analyst decisions, approval status, and rejected draft digest (if rejected).

### Key Subsystems

- **FastAPI Control Plane (`/api/v1`):** Versioned REST + SSE API, constant-time `X-API-Key` RBAC (`siem_ingestor`, `soc_analyst`, `soc_lead`, `admin`), RFC 7807 `ProblemDetails` errors, `X-Request-ID` propagation, startup & graceful-shutdown reconciliation, and single-worker in-process `InvestigationEventBus`.
- **Streamlit SOC Workbench (`src/sentinel_ai/ui/`):** Thin HTTP/SSE client with zero direct DB, Qdrant, or orchestration imports. Main screens:
  - **SOC Dashboard** — KPI counts, status/severity/source filters, alert & investigation queue with Start/Retry/Open actions.
  - **Submit Alert** — Bundled sample alert selector (`GET /api/v1/alerts/samples`) and SIEM JSON upload/paste with inline RFC 7807 validation errors and idempotent replay notices.
  - **Pending Approvals Queue** — FIFO queue across Gate 1 and Gate 2 with critical-severity RBAC indicators.
  - **Investigation Workspace** — Completion-based live SSE progress monitor (with `Last-Event-ID` reconnect and `F5` URL query-param recovery), active Gate 1/Gate 2 HITL approval forms (including structured remediation draft editor), and 7 inspection tabs (*Summary & Verdict*, *MITRE & CVEs*, *IOC & SOC Context*, *Evidence & Provenance*, *RAG & Remediation*, *Approvals*, and *Audit History* with `soc_lead`/`admin` SHA-256 verification).
- **MCP Servers (STDIO):** `sentinel-threat-intel` (`ti_lookup_ip`, `ti_lookup_domain`, `ti_lookup_url`, `ti_lookup_hash`, `ti_lookup_threatfox`, `ti_lookup_urlhaus` over AbuseIPDB, VirusTotal, ThreatFox, URLhaus + opt-in mock) and `sentinel-soc-context` (`soc_search_alerts`, `soc_get_investigation_history`, `soc_lookup_asset`, `soc_get_incident_context`).
- **Qdrant Hybrid RAG (`./data/qdrant`):** 4 collections — `mitre_attack`, `vulnerabilities`, `playbooks_rules`, and `incident_knowledge` (explicitly tagged `is_synthetic=true`). Dense providers: `fastembed` (`BAAI/bge-small-en-v1.5`, 384d default), `gemini`, `openai`, `ollama`. Sparse providers: `bm25_cyber` (default) or `fastembed_bm25`.
- **LLM Providers (`llm/router.py`):** `gemini` (default: `gemini-2.5-flash` fast / `gemini-2.5-pro` reasoning), `openai`, `anthropic`, and `ollama`, with configurable fallback provider/model and per-investigation token/time budgets.
- **Persistence:** Separated SQLite WAL files — `./data/sentinel.db` (`alerts`, `investigations`, `assets`, `analyst_approvals`, `audit_events`) and `./data/checkpoints.db` (`AsyncSqliteSaver` with explicit msgpack module allowlist).

---

## FastAPI Endpoints (`/api/v1`)

All protected routes require `X-API-Key` in HTTP headers (never query params) and return RFC 7807 `application/problem+json` on errors.

| Method & Path | Roles | Purpose |
| :--- | :--- | :--- |
| `GET /api/v1/health/live`, `/health/ready`, `/version` | Public | Liveness, SQLite domain + checkpointer readiness, and service version metadata. |
| `GET /api/v1/auth/me` | All authenticated | Returns `principal_id`, `role`, and role-derived UI capability flags. |
| `POST /api/v1/alerts` | `siem_ingestor`+ | Idempotent alert normalization & queued investigation creation (`202` / `200` replay). |
| `GET /api/v1/alerts/samples` | `siem_ingestor`+ | Lists bundled sample SIEM envelopes from `knowledge/sample_alerts/`. |
| `GET /api/v1/alerts`, `GET /api/v1/alerts/{alert_id}` | `soc_analyst`+ | Lists (`?severity=&source_system=&limit=`) or fetches canonical alerts. |
| `GET /api/v1/investigations`, `/{id}` | `soc_analyst`+ | Lists (`?status=&severity=&limit=`) or fetches full `InvestigationRecord`. |
| `POST /api/v1/investigations/{id}/start` | `soc_analyst`+ | Non-blocking async start or safe `failed_retryable` retry (`202 Accepted`). |
| `POST /api/v1/investigations/{id}/run` | `soc_analyst`+ | Synchronous local-demo execution until Gate 1 pause or completion. |
| `GET /api/v1/investigations/{id}/events` | `soc_analyst`+ | Allowlisted, secret-scrubbed SSE progress stream (`Last-Event-ID` replay + DB gap backfill) or JSON batch fallback (`Accept: application/json` / `?format=json`). |
| `GET /api/v1/approvals/pending`, `/{approval_id}` | `soc_analyst`+ | FIFO pending HITL approval queue and single approval lookup. |
| `GET /api/v1/investigations/{id}/approvals` | `soc_analyst`+ | Chronological pending and resolved approvals for an investigation. |
| `POST /api/v1/investigations/{id}/approvals/verdict` | `soc_analyst`+ (`critical` override/reject: `soc_lead`/`admin`) | Gate 1 verdict decision (`approve` / `override_verdict` / `reject_as_fp`) with `Idempotency-Key` support. |
| `POST /api/v1/investigations/{id}/approvals/remediation` | `soc_analyst`+ (`critical` approve/edit: `soc_lead`/`admin`) | Gate 2 inert draft remediation decision (`approve` / `edit` / `reject`) with Sigma validation before claim. |
| `GET /api/v1/investigations/{id}/audit` | `soc_analyst`+ | Full ordered hash-chained `AuditEventRecord` history (`?after_seq=0`). |
| `GET /api/v1/admin/audit/verify/{id}` | `soc_lead`, `admin` | Recomputes SHA-256 hash chain over persisted `audit_events`. |
| `GET /api/v1/admin/status` | `admin` | Operational counts and DB readiness summary. |

---

## Setup & Launch (Windows PowerShell)

### 1. Install Dependencies

```powershell
uv sync
```

### 2. Initialize Local `.env` and Configure Roles & LLM Key

```powershell
uv run sentinel init-env
```

Edit the generated gitignored `.env` to configure:
- Your LLM provider API key (e.g., `GEMINI_API_KEY=...`, or switch `SENTINEL_LLM_PROVIDER` to `openai`, `anthropic`, or `ollama`).
- Optional multi-role keys in `SENTINEL_API_KEYS_JSON` to demonstrate RBAC locally (e.g., `soc_analyst`, `soc_lead`, `admin`, `siem_ingestor`).
- Optional `SENTINEL_TI_MOCK_FALLBACK=true` if running without live Threat Intelligence vendor keys (`ABUSECH_AUTH_KEY`, `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`).

### 3. Ingest Offline Cybersecurity RAG Knowledge (Run While API Is Stopped)

Embedded Qdrant holds an exclusive local file lock on `./data/qdrant`, so run ingestion before starting FastAPI:

```powershell
uv run sentinel ingest --all
```

### 4. Start FastAPI (Single Worker) and Streamlit

Open two PowerShell terminals in the repository root:

```powershell
# Terminal 1 — FastAPI Control Plane (MUST be single worker for in-process InvestigationEventBus;
# avoid --reload on Windows when spawning STDIO MCP subprocesses)
uv run uvicorn sentinel_ai.api.app:create_app --factory --host 127.0.0.1 --port 8000
```

```powershell
# Terminal 2 — Streamlit SOC Workbench (http://localhost:8501)
uv run streamlit run src/sentinel_ai/ui/app.py
```

*(If `uv` is not on your `PATH`, invoke `.\.venv\Scripts\uvicorn.exe`, `.\.venv\Scripts\streamlit.exe`, or `.\.venv\Scripts\sentinel.exe` directly. For single-user local demo convenience across browser refreshes, you may optionally set `$env:SENTINEL_UI_API_KEY = "<your_dev_key>"` in Terminal 2 — never use a shared env key in multi-user deployments.)*

Interactive OpenAPI docs are available at `http://127.0.0.1:8000/docs`.

---

## End-to-End SOC Demonstration Workflow

1. **Authenticate:** Open `http://localhost:8501` and sign in via the sidebar `X-API-Key` box using a `soc_analyst` key (validated via `GET /api/v1/auth/me`).
2. **Submit & Start Alert:** Navigate to **Submit Alert**, pick `canonical_c2.json` (or upload a custom `elastic_ecs` / `ms_sentinel` JSON), click **Generate Fresh ID** if re-running, and click **Submit & Start Investigation**.
3. **Monitor Live SSE Progress:** Watch completed LangGraph stages (`triage`, `enrich_threat_intel`, `enrich_soc_context`, `threat_analysis`) arrive live over `/events`. Press `F5` mid-run to verify URL query-param + `Last-Event-ID` state recovery.
4. **Gate 1 — Verdict Review:** When paused at `awaiting_approval` (Gate 1), inspect the **MITRE & CVEs**, **IOC & SOC Context**, **Evidence & Provenance**, and **RAG & Remediation** tabs, then approve or override the verdict with analyst comments.
5. **Gate 2 — Draft Remediation Review:** After Stage 4/5 drafts containment steps and Sigma rules, review or edit the inert draft (invalid Sigma YAML is rejected before locking the gate) and submit your decision.
6. **Audit Integrity & RBAC Verification:** Open the **Audit History** tab, switch to a `soc_lead` or `admin` key in the sidebar, and click **Verify SHA-256 Audit Chain Integrity** (`valid: true`). Test a `critical` alert (`ms_sentinel_brute_force.json`) to observe `soc_analyst` vs. `soc_lead` RBAC enforcement.

### Useful CLI Commands

```powershell
uv run sentinel mcp-demo --enable-mock --seed-sample-alerts
uv run sentinel rag-search --collection vulnerabilities --query "CVE-2023-23397 Outlook NTLM" --is-kev
uv run sentinel rag-eval --auto-ingest
uv run sentinel investigate --alert-file knowledge/sample_alerts/canonical_c2.json --enable-mock-ti --no-hitl
```

---

## Local Verification Results

Executed locally on Windows (Python 3.12):

- **Automated Tests (`pytest`):** **123 passed** (unit, MCP, LangGraph orchestration, Qdrant hybrid RAG, Phase 5 HITL/restart/crash-recovery/RBAC/audit, Phase 6 SSE/overflow/security, and Streamlit `AppTest` smoke tests).
- **Linter (`ruff check src tests`):** Passed (`All checks passed!`).
- **Static Type Checking (`mypy src/sentinel_ai`):** Passed (`Success: no issues found in 110 source files`, strict mode).

```powershell
uv run pytest
uv run ruff check src tests
uv run mypy src/sentinel_ai
```

## Architecture & Design Documentation

- [ARCHITECTURE_BLUEPRINT.md](./ARCHITECTURE_BLUEPRINT.md)
- [TECHNICAL_DESIGN.md](./TECHNICAL_DESIGN.md)
- [IMPLEMENTATION_ROADMAP.md](./IMPLEMENTATION_ROADMAP.md)
