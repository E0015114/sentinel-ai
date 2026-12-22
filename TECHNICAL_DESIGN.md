# SentinelAI — Technical Design Specification

**Version:** 2.0 (Synchronized with Phases 0–6 Implementation)  
**Companion Documents:** [ARCHITECTURE_BLUEPRINT.md](./ARCHITECTURE_BLUEPRINT.md), [IMPLEMENTATION_ROADMAP.md](./IMPLEMENTATION_ROADMAP.md), [README.md](./README.md)  
**Runtime:** Python 3.12+ managed via `uv` (`langgraph==1.3.5`, `langgraph-checkpoint-sqlite==3.2.0`, `fastapi`, `sqlalchemy[asyncio]`, `qdrant-client`, `fastmcp`, `streamlit`)

---

## 1. Actual Repository Layout

Dependency flow: `ui` → (HTTP/SSE) → `api` → `services` → `orchestration` / `persistence` / `rag` / `mcp_servers` → `domain` & `security`.

```text
sentinel-ai/
├── README.md
├── ARCHITECTURE_BLUEPRINT.md
├── TECHNICAL_DESIGN.md
├── IMPLEMENTATION_ROADMAP.md
├── pyproject.toml                       # uv dependencies, ruff, mypy --strict, pytest config
├── uv.lock
├── .env.example                         # Environment variable template (Local Lite defaults)
├── data/                                # Gitignored local runtime data
│   ├── sentinel.db                      # Domain SQLite DB (WAL mode)
│   ├── checkpoints.db                   # Isolated LangGraph AsyncSqliteSaver DB (WAL mode)
│   └── qdrant/                          # Embedded Qdrant local storage (single-process lock)
├── knowledge/                           # Curated local seeds & fixtures
│   ├── assets_seed.yml                  # Internal SOC asset inventory (seeded on DB init)
│   ├── allowlists_seed.yml              # Deterministic suppression rules
│   ├── mitre_attack_catalog.yml         # Local MITRE technique validation catalog
│   ├── mitre_stix_seed.json             # Offline MITRE ATT&CK STIX 2.1 seed
│   ├── cisa_kev_seed.json               # Offline CISA KEV seed
│   ├── nvd_cve_seed.json                # Offline representative high-severity CVE seed
│   ├── runbooks/                        # Curated Markdown SOC runbooks
│   ├── sigma_rules/                     # Curated Sigma YAML detection rules
│   ├── incident_knowledge/              # Explicitly labeled synthetic/demo incident cases
│   └── sample_alerts/                   # canonical_c2.json, elastic_ecs_powershell.json, ms_sentinel_brute_force.json
├── src/sentinel_ai/
│   ├── cli.py                           # CLI: init-env, mcp, mcp-demo, investigate, ingest, rag-search, rag-eval
│   ├── config/                          # settings.py, logging.py, env_init.py
│   ├── domain/
│   │   ├── exceptions.py                # Typed SentinelError hierarchy with HTTP status & error_code
│   │   ├── ports/                       # auth.py, cache.py, dispatcher.py, mcp_client.py, repositories.py, retriever.py
│   │   └── schemas/                     # alert.py, approval.py, audit.py, investigation.py, mcp.py, remediation.py
│   ├── security/                        # audit_chain.py, ioc_validator.py, mitre_validator.py, prompt_guard.py, redactor.py, sigma_validator.py
│   ├── persistence/                     # database.py, models.py, repositories.py, bootstrap.py, checkpointer.py
│   ├── llm/                             # router.py (Gemini/OpenAI/Anthropic/Ollama + fallback), budget.py
│   ├── rag/
│   │   ├── models.py, chunking.py, embeddings.py, qdrant_store.py, query_builder.py, evaluation.py
│   │   └── ingestion/                   # feed_client.py, manager.py, mitre_ingestor.py, vulnerability_ingestor.py, playbook_sigma_ingestor.py, incident_ingestor.py
│   ├── mcp_servers/
│   │   ├── common/                      # envelope.py, http_client.py
│   │   ├── threat_intel/                # server.py, service.py, providers.py, mock_provider.py
│   │   ├── soc_context/                 # server.py, service.py
│   │   └── demo.py                      # End-to-end STDIO MCP demo runner
│   ├── orchestration/
│   │   ├── graph.py, state.py, prompts.py, mcp_client.py
│   │   ├── normalizers/                 # adapters.py, ioc_extractor.py, registry.py
│   │   └── nodes/                       # triage.py, enrichment.py, threat_analysis.py, hitl_gates.py, remediation.py, verify_report.py
│   ├── services/                        # alert_ingestion.py, investigation_runner.py, approval_service.py, event_bus.py
│   ├── api/
│   │   ├── app.py, auth.py, dependencies.py, errors.py, schemas.py
│   │   └── v1/                          # health.py, auth.py, alerts.py, investigations.py, approvals.py, admin.py
│   └── ui/                              # Thin Streamlit client (zero DB/service/orchestration imports)
│       ├── app.py, api_client.py, models.py
│       └── views/                       # common.py, dashboard.py, submit_alert.py, approvals.py, investigation.py, hitl_panel.py
└── tests/
    ├── unit/                            # 11 deterministic offline unit test modules (incl. test_ui_api_client.py)
    ├── integration/                     # test_phase1_api.py .. test_phase5_hitl.py, test_phase6_api_sse.py, test_phase6_ui.py
    └── evals/                           # rag_eval_dataset.jsonl
```

---

## 2. Canonical Alert & Domain Schemas

All inbound alerts (`canonical`, `elastic_ecs`, `ms_sentinel`) are validated as `RawAlertEnvelope` (max serialized size `SENTINEL_MAX_PAYLOAD_BYTES`, default 256 KB) and normalized deterministically into `CanonicalAlert`:

- **`CanonicalAlert` (`domain/schemas/alert.py`):** `alert_id`, `source_system`, `external_alert_id`, `title`, `description`, `description_truncated`, `source_severity`, `alert_timestamp`, optional `host`, `user`, `process`, `network`, `extracted_iocs: list[ExtractedIOC]` (each tagged `scope: "public" | "internal" | "invalid"` with `defanged_value`), `extracted_cves`, `ioc_overflow_count`, and `raw_payload_hash` (SHA-256).
- **`InvestigationRecord` (`domain/schemas/investigation.py`):** Top-level persisted read model containing `investigation_id`, `alert_id`, `status` (`queued | running | awaiting_approval | completed | failed_retryable | failed | cancelled`), `verdict`, `severity`, `confidence`, `hitl_required`, `active_approval_id`, `remediation_approval_status`, `interrupt_payload`, `last_completed_stage`, `canonical_alert`, `triage_result`, `ioc_enrichments`, `cve_enrichments`, `soc_context`, `evidence_items`, `provenance`, `retrieved_knowledge`, `threat_analysis`, `remediation_plan`, `final_report`, `budget_usage`, `warnings`, `error_code`, and UTC timestamps.
- **`ApprovalRecord` (`domain/schemas/approval.py`):** Persisted Gate 1 (`verdict`) or Gate 2 (`remediation`) record with `checkpoint_interrupt_id`, `status` (`pending | resolving | resolved | cancelled`), `idempotency_key`, `proposed_payload: InterruptPayload`, `previous_state`, `updated_state`, `decision`, `analyst_id`, `analyst_role`, override fields, `edited_remediation`, `analyst_notes`, and timestamps.
- **`RemediationPlanOutput` (`domain/schemas/remediation.py`):** `containment_steps` and `eradication_recovery_steps` (`ActionStep` enforces `requires_human_approval: Literal[True] = True`), `sigma_rules: list[DetectionRuleDraft]`, `escalation_notes`, and deterministic `compute_remediation_digest(plan)` SHA-256 helper.

---

## 3. LangGraph Execution, State, Checkpointing & Retry Semantics

### 3.1 Graph & Reducers (`orchestration/graph.py`, `orchestration/state.py`)
- **9 compiled nodes:** `triage`, `enrich_threat_intel`, `enrich_soc_context`, `threat_analysis`, `verdict_approval`, `remediation`, `verify_and_report`, `remediation_approval`, `finalize_report`.
- **Parallel join barrier:** `builder.add_edge(["enrich_threat_intel", "enrich_soc_context"], "threat_analysis")` guarantees `threat_analysis` runs strictly once after both enrichment branches complete.
- **Deterministic reducers:** `_merge_ioc_enrichments`, `_merge_evidence_items`, `_merge_provenance_records`, `_merge_retrieved_chunks`, `_accumulate_budget_delta` (incremental per-node deltas), `_append_unique_str`, and `_or_bool`.
- **Non-serialized runtime (`InvestigationRuntime`):** Holds `Settings`, `StructuredLLMRunner`, MCP clients, `Redactor`, `BudgetTracker`, `MitreCatalog`, `KnowledgeRetriever`, and ephemeral reversible `RedactionMap` strictly outside checkpointed `InvestigationState`.
- **Execution streaming (`services/investigation_runner.py`):** Uses `graph.astream(graph_input, config=config, stream_mode=["updates", "values"])` (with `ainvoke` fallback for stub graphs in tests). Verified on `langgraph==1.3.5`: yields `("updates", {node_name: delta})` on **node completion** and `("values", full_state)` including `"__interrupt__"` on HITL pauses. Each completed node appends a concise, redacted `stage_completed` event to `audit_events` and publishes it to `InvestigationEventBus`.

### 3.2 Two-Gate HITL & Crash Reconciliation (`orchestration/nodes/hitl_gates.py`, `services/approval_service.py`)
- **Pure interrupt nodes:** `verdict_approval` and `remediation_approval` perform zero side effects before calling `interrupt(payload)`, ensuring LangGraph re-execution on `Command(resume=...)` never duplicates LLM calls, MCP calls, or audit writes.
- **Gate 1 pause conditions (`risk_gated`):** `severity in {"high", "critical"}`, `confidence < sentinel_hitl_confidence_threshold` (default `0.70`), `verdict == "suspicious_needs_escalation"`, non-empty `conflicting_signals` or `allowlist_conflicts`, `crown_jewel` asset (unless high-confidence FP), or `prompt_injection_detected`. (`SENTINEL_HITL_POLICY=always` always pauses.)
- **Gate 2 pause condition:** Triggers when `hitl_enabled=True` and `remediation_plan` contains containment/eradication steps or Sigma/KQL drafts.
- **Atomic claiming & validation:** `ApprovalService` validates edited Sigma YAML via `validate_sigma_rule()` *before* claiming; enforces fine-grained severity RBAC (`critical` verdict override/reject and `critical` remediation approve/edit require `soc_lead` or `admin`); atomically transitions `pending -> resolving` via `BEGIN IMMEDIATE` CAS; executes `Command(resume=...)` inside a shielded `asyncio.Task`; and commits resolution + audit atomically.
- **6-window crash reconciliation (`reconcile_inflight_approvals`):** Runs on FastAPI startup **and** during graceful shutdown (after `event_bus.shutdown()` and draining in-flight tasks, before closing SQLite handles). Reconciles `resolving` approvals (Windows A, B1, B2, B3) and stale `running` / `failed_retryable` investigations (Windows C, D) against `checkpoints.db`, with idempotency checks (`has_event_for_approval`, `has_event_since_last_start`) preventing duplicate audit events.
- **Retry semantics for `failed_retryable`:**
  - Refuses fresh retry if an unconsumed interrupt exists in `checkpoints.db`.
  - Pre-Gate-1 failure (`retry_mode="fresh_reset"`): deletes stale partial checkpoints via `AsyncSqliteSaver.adelete_thread(thread_id)` so additive reducers never double-count stale state, then starts cleanly from `START`.
  - Post-Gate-1 failure (`retry_mode="checkpoint_resume"`, Window B3): preserves the resolved Gate 1 decision and resumes directly from the saved checkpoint (`graph_input=None`).

### 3.3 Checkpointer Hardening (`persistence/checkpointer.py`)
- Uses `AsyncSqliteSaver` on `./data/checkpoints.db` (WAL mode, `busy_timeout=5000`) with `JsonPlusSerializer(allowed_msgpack_modules=ALLOWED_CHECKPOINT_MODULES)` to allowlist only SentinelAI domain Pydantic models.

---

## 4. FastAPI Endpoints, Auth/RBAC & Allowlisted SSE (`/api/v1`)

All protected routes authenticate via `X-API-Key` header using constant-time `hmac.compare_digest` (`api/auth.py`) against `SENTINEL_API_KEYS_JSON` and emit RFC 7807 `application/problem+json` (`api/errors.py`) with `X-Request-ID`.

### RBAC Matrix
- `siem_ingestor`: `POST /api/v1/alerts`, `GET /api/v1/alerts/samples`, `GET /api/v1/auth/me`, public health/version routes.
- `soc_analyst`: Alert ingestion + read alerts/investigations/approvals/audit/SSE + `/start` & `/run` + Gate 1/Gate 2 decisions (except `critical` verdict override/reject and `critical` remediation approve/edit).
- `soc_lead`: All `soc_analyst` permissions + `critical` Gate 1/Gate 2 decisions + `GET /api/v1/admin/audit/verify/{investigation_id}`.
- `admin`: All `soc_lead` permissions + `GET /api/v1/admin/status`.

### Implemented Endpoint Catalog (21 Endpoints)

| Method & Path | Roles | Contract Summary |
| :--- | :--- | :--- |
| `GET /api/v1/health/live` | Public | `HealthStatusResponse` (`status="ok"`). |
| `GET /api/v1/health/ready` | Public | `ReadinessResponse` verifying SQLite Domain DB + Checkpointer (`200` / `503`). |
| `GET /api/v1/version` | Public | `VersionResponse` (`app_version`, `api_version="v1"`, `environment`, `deployment_mode`). |
| `GET /api/v1/auth/me` | All authenticated | `AuthMeResponse` (`principal_id`, `role`, `capabilities`). |
| `POST /api/v1/alerts` | `siem_ingestor`+ | Body: `RawAlertEnvelope`; optional `Idempotency-Key`. Returns `202` (`AlertSubmissionResponse`) or `200` + `X-Idempotent-Replay: true`. |
| `GET /api/v1/alerts` | `soc_analyst`+ | `?severity=&source_system=&limit=50` -> `AlertListResponse`. |
| `GET /api/v1/alerts/samples` | `siem_ingestor`+ | `SampleAlertListResponse` loaded from `knowledge/sample_alerts/*.json`. |
| `GET /api/v1/alerts/{alert_id}` | `soc_analyst`+ | `CanonicalAlert` (`404` if missing). |
| `GET /api/v1/investigations` | `soc_analyst`+ | `?status=&severity=&limit=50` -> `InvestigationListResponse` (severity matches effective `severity` or falls back to alert `source_severity`). |
| `GET /api/v1/investigations/{id}` | `soc_analyst`+ | `InvestigationRecord` (`404` if missing). |
| `POST /api/v1/investigations/{id}/start` | `soc_analyst`+ | Async non-blocking start/retry (`202 Accepted`, `InvestigationStartResponse`; `409` if already running/non-retryable). |
| `POST /api/v1/investigations/{id}/run` | `soc_analyst`+ | Synchronous local-demo execution (`InvestigationRunResponse`). |
| `GET /api/v1/investigations/{id}/events` | `soc_analyst`+ | Dual-mode SSE (`Accept: text/event-stream`, optional `Last-Event-ID` / `?after_seq=`) or JSON batch (`Accept: application/json` / `?format=json`). Emits strictly allowlisted `InvestigationProgressEvent` objects. |
| `GET /api/v1/investigations/{id}/approvals` | `soc_analyst`+ | `ApprovalListResponse` (chronological pending + resolved). |
| `POST /api/v1/investigations/{id}/approvals/verdict` | `soc_analyst`+ (`critical` override/reject: `soc_lead`+) | Body: `VerdictApprovalRequest`; optional `Idempotency-Key` -> `ApprovalDecisionResponse`. |
| `POST /api/v1/investigations/{id}/approvals/remediation` | `soc_analyst`+ (`critical` approve/edit: `soc_lead`+) | Body: `RemediationApprovalRequest`; optional `Idempotency-Key` -> `ApprovalDecisionResponse`. |
| `GET /api/v1/investigations/{id}/audit` | `soc_analyst`+ | `?after_seq=0` -> `AuditEventListResponse` (full ordered hash-chained `AuditEventRecord`s). |
| `GET /api/v1/approvals/pending` | `soc_analyst`+ | `?gate_type=&investigation_id=&limit=50` -> FIFO `ApprovalListResponse`. |
| `GET /api/v1/approvals/{approval_id}` | `soc_analyst`+ | Single `ApprovalRecord` (`404` if missing). |
| `GET /api/v1/admin/status` | `admin` | `AdminStatusResponse` (DB ready, total alerts, investigation counts by status). |
| `GET /api/v1/admin/audit/verify/{id}` | `soc_lead`, `admin` | `AuditChainVerificationResult` (`valid`, `event_count`, `broken_at_seq`, `reason`). |

### SSE Consistency, Payload Security & Single-Worker Scope
- **Allowlisted schema (`InvestigationProgressEvent`):** Contains only `investigation_id`, `seq_id`, `event_type`, `stage_name`, `created_at`, and scalar `summary` keys from `_SSE_SUMMARY_ALLOWLIST` (every string scrubbed via `Redactor.scrub_secrets_only`). Explicitly excludes `comments`, `reason_for_pause`, `previous_state`, `updated_state`, `edited_remediation`, `checkpoint_interrupt_id`, `idempotency_key`, `approval_id`, `actor_id`, `actor_role`, `prev_hash`, and `event_hash` — full details remain strictly on the authenticated `/audit` and `/approvals` endpoints.
- **Subscribe-before-catchup & overflow backfill:** `/events` subscribes to `InvestigationEventBus` *before* querying `SQLAuditRepository.list_events(..., after_seq=resume_seq)`, deduplicates `seq_id <= last_sent_seq`, backfills from SQLite whenever `live_item.seq_id > last_sent_seq + 1` (e.g., after queue overflow), emits `: heartbeat\n\n` every 15s while active, and closes cleanly on terminal/pause events or `event_bus.shutdown()`.
- **Single-worker constraint:** `InvestigationEventBus` is strictly in-process (`--workers 1`).

---

## 5. Persistence Schema (`persistence/models.py`)

Five SQLAlchemy 2.0 ORM tables in `./data/sentinel.db` (SQLite WAL mode, initialized idempotently via `Base.metadata.create_all`; Alembic migrations and PostgreSQL are not yet implemented):

1. **`alerts`**: `alert_id` (PK), `source_system`, `external_alert_id` (`UNIQUE (source_system, external_alert_id)`), `idempotency_key` (`UNIQUE`), `raw_payload_hash`, `raw_payload_json`, `canonical_alert_json`, `source_severity`, `alert_timestamp`, `created_at`.
2. **`investigations`**: `investigation_id` (PK), `alert_id` (FK → `alerts`), `status`, `verdict`, `severity`, `confidence`, `hitl_required`, `state_snapshot_json`, `error_code`, `created_at`, `started_at`, `completed_at`, `updated_at` (indexed on `(status, updated_at)`).
3. **`assets`**: `asset_id` (PK), `hostname` (`UNIQUE`), `internal_ip`, `criticality`, `owner_team`, `tags_json`, `updated_at` (seeded idempotently from `knowledge/assets_seed.yml`).
4. **`analyst_approvals`**: `approval_id` (PK), `investigation_id` (FK → `investigations`), `gate_type`, `checkpoint_interrupt_id` (`UNIQUE`), `status`, `idempotency_key` (`UNIQUE`), `request_hash`, `proposed_payload_json`, `previous_state_json`, `updated_state_json`, `decision`, `analyst_id`, `analyst_role`, `previous_verdict`, `override_verdict`, `previous_severity`, `override_severity`, `edited_remediation_json`, `analyst_notes`, `created_at`, `decided_at`, `resolved_at`, `updated_at`, plus partial unique index `uq_approvals_one_active_per_investigation` (`status IN ('pending', 'resolving')`).
5. **`audit_events`**: `event_id` (PK), `investigation_id` (FK → `investigations`), `seq_id`, `event_type`, `stage_name`, `actor_id`, `payload_json`, `prev_hash`, `event_hash`, `created_at` (`UNIQUE (investigation_id, seq_id)`). Hash formula (`security/audit_chain.py`): SHA-256 over canonical JSON linked from `"GENESIS"`.

---

## 6. MCP Server Specifications (STDIO)

Both servers run via **FastMCP over STDIO** (logging to `stderr`, returning uniform `MCPToolEnvelope` with `ToolProvenance`) and also support `in_process` transport for tests.

### `sentinel-threat-intel` (`sentinel mcp threat-intel`)
- **Tools:** `ti_lookup_ip`, `ti_lookup_domain`, `ti_lookup_url`, `ti_lookup_hash`, `ti_lookup_threatfox`, `ti_lookup_urlhaus`.
- **Providers & Capabilities (`mcp_servers/threat_intel/providers.py`):**
  - `abuseipdb` (`ABUSEIPDB_API_KEY`): `ipv4`, `ipv6`
  - `virustotal` (`VIRUSTOTAL_API_KEY`): `ipv4`, `ipv6`, `domain`, `url`, `md5`, `sha1`, `sha256`
  - `threatfox` (`ABUSECH_AUTH_KEY`): `ipv4`, `ipv6`, `domain`, `url`, `md5`, `sha256`
  - `urlhaus` (`ABUSECH_AUTH_KEY`): `ipv4`, `ipv6`, `domain`, `url`, `md5`, `sha256`
- **Security:** Blocks private/loopback/link-local IPs and configured internal domains (`ERR_PRIVATE_IOC`); `HardenedVendorHttpClient` restricts egress to the 4 vendor hosts with `follow_redirects=False`; never fetches target URLs directly; opt-in mock mode (`SENTINEL_TI_MOCK_FALLBACK=true`) returns `verdict="unknown"`, `risk_score=0`, `is_mock=true` and never mixes with live results.

### `sentinel-soc-context` (`sentinel mcp soc-context`)
- **Tools (Strictly Read-Only):** `soc_search_alerts`, `soc_get_investigation_history`, `soc_lookup_asset`, `soc_get_incident_context`.
- **Data Sources:** Shared SQLite Domain DB (`alerts`, `investigations`, `assets` seeded from `knowledge/assets_seed.yml`) and `knowledge/allowlists_seed.yml`.

---

## 7. Hybrid Qdrant RAG (`rag/`)

- **Collections:** `mitre_attack`, `vulnerabilities`, `playbooks_rules`, `incident_knowledge` (`is_synthetic=true`, `data_origin="synthetic_demo"`).
- **Embeddings & Fusion:** Dense (`fastembed` `BAAI/bge-small-en-v1.5` 384d default, `gemini`, `openai`, `ollama`) + sparse (`bm25_cyber` default TF + Qdrant `Modifier.IDF`, or `fastembed_bm25`) fused with `Fusion.RRF`. Provider/model/dimension integrity is checked against `./data/qdrant/ingestion_manifest.json`.
- **Ingestion (`sentinel ingest`):** Deterministic UUIDv5 point IDs + `content_hash` skip-unchanged optimization; supports offline curated seeds and `--live` sync (MITRE STIX, CISA KEV, resumable incremental NVD v2.0).
- **FastAPI Lifespan Ownership:** `create_app()` lazily opens `QdrantKnowledgeRetriever` only when `knowledge_retriever is None` and `sentinel_rag_enabled=True`, catches `(KnowledgeStoreError, OSError, ValueError)` to degrade cleanly if locked/unavailable, and closes **only** retrievers it owns — including on pre-`yield` startup failures.

---

## 8. Thin Streamlit UI (`src/sentinel_ai/ui/`)

- **Zero backend imports:** Communicates strictly over HTTP/SSE through `SentinelAPIClient` (`httpx.Client` + pure-Python SSE line parser + `Last-Event-ID` exponential-backoff reconnect + JSON fallback).
- **Auth & Refresh Recovery:** Sends `X-API-Key` strictly in HTTP headers (never in URLs). Persists `view` and `investigation_id` in `st.query_params` so `F5` recovers active runs, paused HITL gates, or completed reports cleanly. Supports optional local single-user `SENTINEL_UI_API_KEY` (explicitly marked unsuitable for multi-user deployments) alongside sidebar sign-in/role switching.
- **Security:** Never uses `st.markdown(..., unsafe_allow_html=True)` (enforced by static test in `tests/integration/test_phase6_ui.py`); renders defanged IOCs and inert `st.code` Sigma/KQL blocks; mirrors backend RBAC controls (`critical` escalation gating, `soc_lead`/`admin` audit chain verify, `siem_ingestor` submit-only view) while FastAPI remains authoritative.

---

## 9. Configuration & Local Verification

Configuration loads via `pydantic-settings` (`config/settings.py`: Environment Variables > `.env` > Defaults). Note that scale-out settings slots (`SENTINEL_REDIS_URL`, `SENTINEL_CACHE_BACKEND=redis`, `SENTINEL_DISPATCHER_BACKEND=arq`, `SENTINEL_TRACING_BACKEND`) exist in `Settings` for forward compatibility, while active runtime implementations in Phases 0–6 are SQLite, embedded Qdrant, STDIO MCP, and single-worker asyncio/in-process `InvestigationEventBus`.

**Local Verification Results (Windows, Python 3.12):**
- `pytest`: **123 passed** (`tests/unit/` + `tests/integration/test_phase1_api.py` through `test_phase6_ui.py`).
- `ruff check src tests`: **All checks passed**.
- `mypy src/sentinel_ai`: **Success: no issues found in 110 source files** (strict mode).
