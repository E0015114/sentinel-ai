# SentinelAI — Implementation Roadmap

**Version:** 2.0 (Synchronized with Completed Phases 0–6)  
**Companion Documents:** [README.md](./README.md), [ARCHITECTURE_BLUEPRINT.md](./ARCHITECTURE_BLUEPRINT.md), [TECHNICAL_DESIGN.md](./TECHNICAL_DESIGN.md)  
**Delivery Model:** Vertical, independently verifiable milestones — every completed phase is backed by passing automated tests, `ruff`, and strict `mypy`.

---

## 1. Milestone Overview

```mermaid
flowchart LR
    P0["Phase 0: Foundation & Security (Complete)"]
    P1["Phase 1: FastAPI & SQLite Persistence (Complete)"]
    P2["Phase 2: STDIO FastMCP Servers (Complete)"]
    P3["Phase 3: LangGraph Orchestration (Complete)"]
    P4["Phase 4: Qdrant Hybrid RAG (Complete)"]
    P5["Phase 5: Two-Gate HITL & Audit Chain (Complete)"]
    P6["Phase 6: Streamlit UI & SSE Streaming (Complete)"]
    P7["Optional Future: Golden Evals & Tracing"]
    P8["Optional Future: Scale-Out Stack (PG/Redis/Docker)"]

    P0 --> P1 --> P2 --> P3 --> P4 --> P5 --> P6
    P6 -.-> P7
    P6 -.-> P8
```

---

## 2. Completed Milestones (Phases 0–6)

### Phase 0 — Foundation, Domain Schemas & Security Primitives — **Complete**
- `uv` Python 3.12+ project setup (`pyproject.toml`, `ruff`, `mypy --strict`, `pytest-asyncio`), `pydantic-settings` config, `sentinel init-env`, and secret-scrubbed `structlog` logging.
- Pure domain schemas (`CanonicalAlert`, `RawAlertEnvelope`, `ExtractedIOC`, `InvestigationRecord`, `ApprovalRecord`, `AuditEventRecord`, `RemediationPlanOutput`) and port protocols (`domain/ports/`).
- Deterministic SIEM normalizers (`canonical`, `elastic_ecs`, `ms_sentinel`), IOC extractor/defanger/25-IOC cap, `ioc_validator`, `redactor`, `prompt_guard`, `sigma_validator`, `mitre_validator`, and `audit_chain`.

### Phase 1 — FastAPI Control Plane, SQLite WAL Persistence & API-Key RBAC — **Complete**
- Async SQLAlchemy 2.0 + `aiosqlite` Domain DB (`./data/sentinel.db`) with SQLite WAL, `busy_timeout=5000`, `foreign_keys=ON`, and `BEGIN IMMEDIATE` write transactions (`persistence/database.py`, `models.py`, `repositories.py`, `bootstrap.py`).
- Idempotent `AlertIngestionService` (`(source_system, external_alert_id)` and `Idempotency-Key` deduplication).
- FastAPI `create_app()` factory, constant-time `X-API-Key` RBAC (`siem_ingestor`, `soc_analyst`, `soc_lead`, `admin`), RFC 7807 `ProblemDetails` error handlers, `X-Request-ID`, and initial `/api/v1` endpoints.

### Phase 2 — Domain-Scoped FastMCP Servers (STDIO) — **Complete**
- `sentinel-threat-intel` (`sentinel mcp threat-intel`): 6 `ti_*` tools with explicit IOC-to-provider capability mapping (`abuseipdb`, `virustotal`, `threatfox`, `urlhaus`), private-IOC blocking, hardened vendor HTTP egress (allowlisted hosts, no redirects), and opt-in mock mode (`SENTINEL_TI_MOCK_FALLBACK=false` default).
- `sentinel-soc-context` (`sentinel mcp soc-context`): 4 strictly read-only `soc_*` tools over SQLite alerts, investigation history, seeded assets (`knowledge/assets_seed.yml`), and `knowledge/allowlists_seed.yml`.
- End-to-end STDIO demonstration command (`sentinel mcp-demo`) and `in_process` test transport.

### Phase 3 — Hybrid LangGraph Multi-Agent Orchestration & LLM Router — **Complete**
- Hybrid `StateGraph` (`orchestration/graph.py`) with deterministic allowlist/conflict triage guard, parallel enrichment (`enrich_threat_intel` || `enrich_soc_context`) behind an explicit multi-predecessor join barrier, reasoning LLM threat analysis and remediation drafting, and deterministic single-retry evidence & Sigma verifier (`verify_and_report`).
- Provider-agnostic `LLMRouter` (`gemini` default, plus `openai`, `anthropic`, and `ollama`) with tiered Fast/Reasoning/Fallback routing and per-investigation `BudgetTracker`.
- CLI investigation runner (`sentinel investigate`).

### Phase 4 — Enterprise Cybersecurity Hybrid RAG (Qdrant) — **Complete**
- Local persistent Qdrant hybrid search (`./data/qdrant`, zero Docker) across 4 collections (`mitre_attack`, `vulnerabilities`, `playbooks_rules`, and explicitly synthetic `incident_knowledge`) using dense embeddings (`fastembed` default + `gemini`/`openai`/`ollama`) + `bm25_cyber` sparse TF + Qdrant native `Modifier.IDF` fused via RRF.
- Idempotent, versioned ingestion pipeline (`sentinel ingest`) with deterministic UUIDv5 IDs, `content_hash` skip-unchanged logic, manifest validation, offline seeds, and optional `--live` MITRE STIX / CISA KEV / resumable NVD v2.0 sync.
- Hybrid search CLI (`sentinel rag-search`) and offline retrieval evaluation (`sentinel rag-eval`).

### Phase 5 — Two-Gate HITL Approvals, Checkpointing & Hash-Chained Audit — **Complete**
- Isolated LangGraph checkpointer (`./data/checkpoints.db` via `AsyncSqliteSaver` with explicit msgpack module allowlist) and two pure `interrupt()` nodes (`verdict_approval`, `remediation_approval`) plus `finalize_report` (9-node graph total).
- `ApprovalService` with atomic CAS claiming (`pending -> resolving -> resolved`), fine-grained severity RBAC (`critical` override/reject and `critical` remediation approve/edit require `soc_lead`/`admin`), server-side Sigma YAML validation before claim, idempotency replay, shielded resume, and 6-window crash reconciliation.
- Append-only SHA-256 hash-chained `audit_events`, HITL REST endpoints (`/approvals/pending`, `/approvals/{id}`, `/investigations/{id}/approvals/{verdict,remediation}`, `/investigations/{id}/audit`), and cryptographic chain verification (`GET /api/v1/admin/audit/verify/{id}`).

### Phase 6 — Streamlit SOC Analyst Interface & Allowlisted SSE Streaming — **Complete**
- Single-worker in-process `InvestigationEventBus`, LangGraph `astream(stream_mode=["updates", "values"])` completion-event streaming, non-blocking `POST /api/v1/investigations/{id}/start`, two-mode `failed_retryable` retry (`fresh_reset` via `adelete_thread` vs. post-Gate-1 `checkpoint_resume`), graceful shutdown reconciliation, and owned-only Qdrant lifespan with graceful degradation.
- Allowlisted, secret-scrubbed SSE progress endpoint (`GET /api/v1/investigations/{id}/events`) using subscribe-before-catchup, `Last-Event-ID` replay, `seq_id` deduplication, queue-overflow DB gap backfill, and JSON batch fallback, plus `GET /api/v1/auth/me`, `GET /api/v1/alerts/samples`, and severity/source query filters.
- Thin API-driven Streamlit SOC Workbench (`src/sentinel_ai/ui/`) covering SOC Dashboard, Sample/SIEM JSON Alert Submission, Pending Approvals Queue, and Investigation Workspace (live SSE monitor with reconnect/`F5` recovery, Gate 1 & Gate 2 HITL approval/edit forms, 7 inspection tabs, and `soc_lead`/`admin` audit verification).
- Local verification passing: **123 `pytest` tests passed**, `ruff check src tests` passed, and `mypy src/sentinel_ai` passed across **110 source files**.

---

## 3. Optional Future Milestones (Not Implemented)

The milestones below are intentionally separated from completed Phases 0–6 and are not present in the current codebase:

### Optional Milestone A — Evaluation Harness, Adversarial Hardening & External Tracing
- Curated live golden-alert LLM evaluation benchmark (`pytest -m llm_eval`) measuring verdict accuracy, citation grounding, HITL trigger accuracy, and prompt-injection resistance across providers.
- Pluggable external tracing exporters (`OpenTelemetry`, `LangSmith`, `Langfuse`) with mandatory pre-export PII redaction.
- Analyst override analytics and stage-latency reporting.

### Optional Milestone B — Scale-Out Deployment & Distributed Infrastructure
- **Relational DB & Migrations:** PostgreSQL 16 backend (`sentinel` schema + `langgraph` schema via `AsyncPostgresSaver`) and Alembic schema migrations.
- **Distributed Workers & Multi-Worker SSE:** Redis-backed `TaskDispatcher` (e.g., ARQ workers), Redis Pub/Sub replacing the single-worker in-process `InvestigationEventBus`, and persistent TTL IOC cache (`SQLiteCacheBackend` / `RedisCacheBackend`) with per-provider circuit breakers.
- **Containerized Services:** Multi-stage `Dockerfile`, `docker-compose.yml`, dedicated Qdrant server/cluster, and containerized Streamable HTTP MCP services (`threat-intel-mcp`, `soc-context-mcp`) with network egress isolation.

### Optional Milestone C — Enterprise v2 Capabilities
- Write-capable `soar-response-mcp` (EDR host isolation, firewall IP block, ticketing) behind mandatory `soc_lead` approval gates and dry-run previews.
- Enterprise OIDC/SAML SSO (Entra ID / Okta) and multi-tenant isolation.
- Additional SIEM connectors (`splunk_cim`, bidirectional SIEM/EventHub/Kafka ingestion), Asset Registry CRUD API, and a React/Next.js frontend over the existing `/api/v1` REST + SSE contract.
