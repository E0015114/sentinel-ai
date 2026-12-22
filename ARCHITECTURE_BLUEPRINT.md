# SentinelAI — Architecture Blueprint

**Version:** 1.3 (Phase 1 Backend & Persistence Implemented)  
**Status:** Phase 1 Complete (FastAPI Control Plane, SQLite WAL Persistence & API-Key RBAC)  
**Target Domain:** Tier 1–2 Security Operations Center (SOC) Alert Triage, Threat Intelligence Enrichment, MITRE ATT&CK Correlation & Guided Remediation

---

## 0. Current Implementation Status (Phase 0 & Phase 1)

| Layer | Status | Implemented Modules & Key Decisions |
| :--- | :--- | :--- |
| **Config & Logging** | Implemented (Phase 0) | `config/settings.py` (`pydantic-settings`), `config/logging.py` (`structlog` with automatic secret scrubbing), `config/env_init.py` (`sentinel init-env`). |
| **Domain Contracts & Guardrails** | Implemented (Phase 0) | Pure Pydantic schemas (`RawAlertEnvelope`, `CanonicalAlert`, `InvestigationRecord`), port protocols (`AlertRepository`, `InvestigationRepository`, `AuthProvider`), deterministic SIEM normalizers (`canonical`, `elastic_ecs`, `ms_sentinel`), IOC/SSRF/PII/Sigma/audit-chain security primitives. |
| **SQLite Persistence** | Implemented (Phase 1) | `persistence/database.py` (async SQLAlchemy 2.0 + `aiosqlite`, SQLite WAL/FK/busy-timeout PRAGMAs, Windows-safe auto directory creation), `persistence/models.py` (`alerts`, `investigations`), `persistence/repositories.py` (`SQLAlertRepository`, `SQLInvestigationRepository`). |
| **Application Services** | Implemented (Phase 1) | `services/alert_ingestion.py` (`AlertIngestionService`) decouples HTTP routes from DB writes — performs idempotency checks, runs Phase 0 normalization/IOC extraction, and persists alerts with a unique `queued` investigation record. |
| **FastAPI Control Plane & RBAC** | Implemented (Phase 1) | `api/app.py` (`create_app` factory + `lifespan` + `X-Request-ID`), `api/auth.py` (`ApiKeyAuthProvider` with constant-time `hmac.compare_digest` and role enforcement), `api/errors.py` (lightweight RFC 7807 `ProblemDetails`), and `/api/v1` endpoints (`health/live`, `health/ready`, `version`, `alerts`, `investigations`, `admin/status`). |
| **Agentic Engine, MCP, RAG, UI** | Planned (Phases 2+) | LangGraph workflow execution, background dispatchers, FastMCP servers, Qdrant hybrid RAG, and Streamlit SOC Workbench are intentionally deferred to later phases. |

---

## 1. Executive Summary & Architectural Philosophy

**SentinelAI** is an agentic cybersecurity intelligence platform designed to cut Tier 1–2 SOC alert fatigue by automating alert normalization, concurrent Indicator of Compromise (IOC) enrichment, MITRE ATT&CK & vulnerability correlation, and human-approved remediation playbook/detection rule drafting.

### Core Engineering Principles
1. **Deterministic First, Agentic Where Needed**: Never spend LLM tokens on deterministic operations (JSON normalization, regex IOC extraction, vendor API fan-out, citation set verification). Reserve LLMs strictly for semantic classification, threat correlation, and playbook/rule synthesis.
2. **Untrusted-by-Default Security Posture**: Every alert payload, header, filename, and third-party threat feed string is assumed to contain attacker-controlled prompt injections or SSRF traps.
3. **Strict Boundary Abstractions (Local-First, Scale-Ready)**: Every infrastructure dependency (relational DB, checkpointer, IOC cache, task dispatcher, vector store, LLM provider, MCP transport) sits behind a typed Python interface so SentinelAI runs with **zero Docker** locally (`Local Lite`) and promotes cleanly to a horizontally scalable containerized stack (`Scale-Out`) purely via configuration.
4. **Evidence-Grounded Output**: No claim, IOC reputation, CVE ID, or MITRE ATT&CK technique ID may appear in an analyst report unless deterministically verified against retrieved investigation state.
5. **No Unsupervised Destructive Actions in v1**: All v1 MCP tools are strictly read-only. Containment playbooks and Sigma/KQL rules are drafted for human approval only.

---

## 2. System Architecture Overview

```mermaid
flowchart TD
    subgraph External["External Producers & Consumers"]
        SIEM["SIEM / EDR Webhooks (Canonical, Elastic ECS, MS Sentinel)"]
        Analyst["Tier 1–2 SOC Analyst (Streamlit Workbench)"]
    end

    subgraph Edge["API & Control Plane (FastAPI)"]
        Auth["Auth & RBAC Middleware (API Key / Role Context)"]
        Idem["Idempotency & Alert Deduplication Layer"]
        REST["Versioned REST API (/api/v1/...)"]
        SSE["SSE Event Streamer (Last-Event-ID Replay)"]
        Admin["Admin Knowledge Sync & Health Endpoints"]
        Disp["TaskDispatcher (Asyncio Pool Local / Redis ARQ Scale)"]
    end

    subgraph Engine["Orchestration & AI Engine (LangGraph + LangChain)"]
        Graph["Hybrid LangGraph StateGraph (5 Stages + Risk-Gated HITL)"]
        Guard["Security Guardrails (Untrusted Framing, PII Redactor, Budget/Timeout)"]
        Router["Tiered LLM Router (Fast Model / Reasoning Model / Fallback / Ollama)"]
        MCPClient["MCP Client Manager (Streamable HTTP + Circuit Breakers)"]
        Retriever["Hybrid KnowledgeRetriever Interface"]
    end

    subgraph MCP["Domain-Scoped FastMCP Servers (Read-Only v1)"]
        TIMCP["threat-intel-mcp (ThreatFox, URLhaus, VT, AbuseIPDB, OTX, NVD + Mock)"]
        CTXMCP["soc-context-mcp (Asset Inventory, Alert History, Allowlists)"]
    end

    subgraph Knowledge["Hybrid RAG & Ingestion"]
        Ingest["Idempotent Feed Sync Pipeline (MITRE STIX, CISA KEV, Scoped NVD, Runbooks/Sigma)"]
        Qdrant["Qdrant Hybrid Store (Dense fastembed + Native BM25 IDF + Metadata Filters)"]
    end

    subgraph Data["Separated Persistence Layer"]
        DomainDB["Domain DB (SQLAlchemy + Alembic): alerts, investigations, approvals, audit_events"]
        CkptDB["LangGraph Checkpointer: isolated SQLite file (Local) / dedicated PG schema (Prod)"]
        Cache["IOC TTL Cache: SQLite table (Local) / Redis (Prod)"]
    end

    subgraph Obs["Observability & Audit"]
        AuditLog["Append-Only Hash-Chained Audit Log"]
        Traces["Pluggable Tracing (OpenTelemetry / LangSmith / Langfuse)"]
    end

    SIEM --> Auth
    Analyst <--> Auth
    Auth --> REST
    Auth --> SSE
    Auth --> Admin
    REST --> Idem --> Disp --> Graph
    REST --> DomainDB
    SSE --> DomainDB
    Admin --> Ingest --> Qdrant

    Graph <--> Guard <--> Router
    Graph <--> MCPClient
    Graph <--> Retriever --> Qdrant
    Graph <--> CkptDB
    Graph --> AuditLog --> DomainDB
    Graph -.-> Traces

    MCPClient <--> TIMCP
    MCPClient <--> CTXMCP
    TIMCP <--> Cache
    CTXMCP <--> DomainDB
```

---

## 3. Component Architectural Decisions & Trade-Off Matrix

Every major architectural component is evaluated below across six production engineering dimensions.

### 3.1 API & Control Plane — FastAPI + SSE (`Last-Event-ID`) + TaskDispatcher

| Dimension | Decision & Rationale |
| :--- | :--- |
| **Why needed** | Decouples alert ingestion (webhooks, batch uploads, UI submissions) from long-running agentic investigations (10–60s+), enforces authentication, idempotency, schema validation, and streams real-time progress to analysts. |
| **Why selected** | **FastAPI** provides native `async/await` concurrency, strict Pydantic v2 request/response validation, OpenAPI generation, and clean dependency injection for swapping repositories and auth providers. **SSE** (Server-Sent Events) is unidirectional HTTP, firewall-friendly, and supports native reconnect replay via `Last-Event-ID`. |
| **Alternatives considered** | (1) Django + DRF (heavier synchronous defaults, weaker async SSE ergonomics); (2) WebSockets (unnecessary bidirectional state complexity for progress streaming; harder behind L7 proxies); (3) Raw FastAPI `BackgroundTasks` (rejected for execution — lacks concurrency caps, worker isolation, and crash recovery). |
| **Trade-offs** | Introducing a `TaskDispatcher` interface adds a small abstraction over `asyncio.Queue` locally, and SSE requires persisting event sequence numbers (`seq_id`) in the DB — slightly more upfront work than fire-and-forget tasks, in exchange for reliable reconnects and crash recovery. |
| **How tested** | `pytest` + `httpx.AsyncClient` ASGI tests covering validation errors, idempotency replay, RBAC denial (401/403), SSE reconnect with `Last-Event-ID`, and stale-job startup recovery. |
| **How it scales** | Stateless FastAPI replicas behind a load balancer; swap `AsyncioTaskDispatcher` → `Redis/ARQTaskDispatcher` via env var so ingestion scales independently from agent worker pods. |

### 3.2 Agent Orchestration — Hybrid LangGraph `StateGraph` (Deterministic Nodes + LLM Specialists)

| Dimension | Decision & Rationale |
| :--- | :--- |
| **Why needed** | SOC investigations combine mandatory deterministic steps (IOC parsing, parallel API enrichment, citation verification) with conditional reasoning (triage classification, MITRE correlation, playbook synthesis) and durable mid-run analyst pause/resume. |
| **Why selected** | **LangGraph** natively supports typed Pydantic/TypedDict state, explicit conditional edges, parallel fan-out, durable checkpointing (`interrupt()` / `Command(resume=...)`), and deterministic graph topology without forcing a free-form LLM supervisor loop. |
| **Alternatives considered** | (1) CrewAI / AutoGen conversational multi-agent swarms (higher non-determinism, harder to enforce strict SOC audit compliance and deterministic verification gates); (2) Single ReAct agent (tool-description prompt bloat, no model tiering, poor reliability on multi-step enrichment); (3) Pure workflow engine like Temporal/Prefect without LangGraph (strong durability, heavier local footprint and lacks native LLM state/interrupt primitives; can wrap LangGraph in v2 if needed). |
| **Trade-offs** | More explicit state/edge boilerplate than a single ReAct agent, and relies on LangGraph's checkpointer schema versioning — justified by 40–60% lower token spend, predictable latency, and audit-grade determinism. |
| **How tested** | Deterministic graph execution tests with mocked LLM + MCP clients covering every branch (fast-path FP, low-risk auto-TP, high-risk HITL interrupt & resume, analyst override to FP, verifier retry cap, timeout degradation). |
| **How it scales** | Stateless graph execution backed by PostgreSQL `AsyncPostgresSaver`; horizontal worker scaling with thread-level optimistic locking on `investigation_id`. |

### 3.3 LLM & Embedding Layer — LangChain Abstraction + Tiered Routing + Local `fastembed`

| Dimension | Decision & Rationale |
| :--- | :--- |
| **Why needed** | Different SOC steps have drastically different reasoning needs (simple triage vs. multi-evidence MITRE correlation), while enterprise SOC teams require vendor portability and optional air-gapped local execution. |
| **Why selected** | **LangChain** `BaseChatModel` with `with_structured_output()` provides strict Pydantic schema enforcement and clean provider switching (**Gemini** default, with **OpenAI**, **Anthropic**, and local **Ollama** fully supported via environment-driven config). **Tiered routing** assigns fast/low-cost models to triage and strong reasoning models to threat analysis/remediation, with automatic fallback models. **`fastembed`** runs dense (`BAAI/bge-small-en-v1.5`) and sparse (`Qdrant/bm25`) embeddings locally on CPU at \$0 API cost. |
| **Alternatives considered** | (1) Direct vendor SDKs (vendor lock-in, duplicate retry/schema glue); (2) 100% local Ollama by default (unreliable structured tool-calling on modest laptops); (3) Cloud embeddings (ongoing egress cost and dependency on external API for offline RAG queries). |
| **Trade-offs** | `fastembed` downloads small ONNX model weights (~130MB) on first local startup and trails frontier cloud embeddings slightly on subtle nuance — mitigated by hybrid BM25 + dense fusion and security-specific metadata filters. |
| **How tested** | Cross-provider structured-output contract tests (`with_structured_output` across Gemini, OpenAI, Anthropic, and Ollama adapters), timeout/fallback simulation tests, token-budget enforcement unit tests, and golden-alert accuracy evaluations. |
| **How it scales** | Drop-in swap to dedicated LLM gateway (LiteLLM / enterprise proxy), private vLLM cluster, or dedicated embedding microservice via env config without altering graph nodes. |

### 3.4 Tool Integration — Domain-Scoped FastMCP Servers over Streamable HTTP

| Dimension | Decision & Rationale |
| :--- | :--- |
| **Why needed** | Decouples agents from vendor threat-intel APIs and internal SOC data sources, enforces least-privilege read-only boundaries, validates tool arguments, and isolates credentials from the core LLM runtime. |
| **Why selected** | **FastMCP** over **Streamable HTTP** (`langchain-mcp-adapters`) gives identical transport behavior locally and in containers, avoids Windows/Linux `stdio` subprocess spawn overhead and pipe deadlocks, supports per-tool timeouts, auth tokens, and clean separation between external TI (`threat-intel-mcp`) and internal context (`soc-context-mcp`). Built-in mock/cached fallback lets local developers run realistic investigations with zero paid API keys. |
| **Alternatives considered** | (1) Plain Python `@tool` functions (tight coupling, vendor credentials live inside the LLM app process, harder least-privilege isolation for future v2 SOAR actions); (2) MCP over `stdio` per request (high spawn latency, zombie process risk on Windows, breaks under concurrent async FastAPI loads); (3) Third-party community MCP servers (inconsistent schemas, no SSRF/private-IP egress guards or offline mock fallback). |
| **Trade-offs** | Running two local HTTP MCP processes alongside FastAPI adds minor local startup coordination (solved via a single `uv run sentinel dev` launcher) in exchange for zero-refactor containerization and true credential/network isolation. |
| **How tested** | FastMCP in-memory/HTTP client contract tests validating tool schemas, SSRF/RFC1918 rejection, rate-limit/timeout handling, TTL cache hits, and mock fallback determinism. |
| **How it scales** | Deploy `threat-intel-mcp` and `soc-context-mcp` as separate Kubernetes/Docker services with independent network egress policies, rate limits, and horizontal replicas. |

### 3.5 Hybrid RAG & Threat Intelligence — Qdrant + Scoped Knowledge Corpus

| Dimension | Decision & Rationale |
| :--- | :--- |
| **Why needed** | Grounding MITRE ATT&CK mappings, CVE/KEV vulnerability prioritization, and Sigma/playbook recommendations requires both exact lexical matching (`T1059.001`, `CVE-2024-3094`, Event ID `4688`) and semantic matching of attacker behaviors. |
| **Why selected** | **Qdrant** natively supports **Hybrid Search** (dense vector + sparse BM25 with built-in server/engine IDF + Reciprocal Rank Fusion) and rich payload metadata filtering in a single engine, running embedded locally and scaling to Qdrant Server/Cluster with identical query APIs. Volatile IOCs (IPs, hashes, URLs) are strictly excluded from RAG and handled via exact-match MCP + TTL cache. |
| **Alternatives considered** | (1) PostgreSQL `pgvector` + `tsvector` (requires Docker locally, violating zero-Docker Local Lite); (2) ChromaDB + Python `rank_bm25` (requires maintaining a separate synchronized BM25 index file that breaks across replicas); (3) Neo4j GraphRAG (excessive local footprint and STIX graph ETL complexity for v1). |
| **Trade-offs** | **Critical Local Constraint**: Embedded Qdrant acquires an exclusive filesystem lock — only one OS process may open the local storage directory at a time. Therefore, in Local Lite mode, knowledge sync runs either offline via CLI when the API is stopped, or inside the FastAPI process via an admin sync endpoint. Also, full historical NVD (250k+ CVEs) is never required locally: v1 bundles the complete CISA KEV dataset + representative high-severity offline CVE fixtures, supports optional `NVD_API_KEY` incremental sync with rate limiting and circuit breakers, and resolves arbitrary exact CVEs on demand via `threat-intel-mcp`. |
| **How tested** | Ingestion idempotency tests (re-ingest produces 0 duplicates), hybrid retrieval precision/recall benchmarks (`MRR@5`, `Recall@5` on known MITRE/CVE/Sigma queries), and provenance metadata assertions. |
| **How it scales** | Switch `QDRANT_MODE=server` (`QDRANT_URL=http://qdrant:6333`) to run a dedicated Qdrant cluster with sharding, replication, and decoupled scheduled ingestion CronJobs. |

### 3.6 Persistence & Caching — Separated Domain DB, Checkpointer & IOC Cache

| Dimension | Decision & Rationale |
| :--- | :--- |
| **Why needed** | Alerts, investigation metadata, analyst approvals, hash-chained audit logs, LangGraph state checkpoints, and TTL IOC caches have distinct access patterns, migration lifecycles, and lock contention profiles. |
| **Why selected** | **SQLAlchemy 2.0 (Async) + Alembic** behind clean Repository interfaces for Domain tables (`SQLite` with WAL mode locally → `PostgreSQL` in prod); **isolated LangGraph Checkpointer** (`checkpoints.db` locally → dedicated `langgraph` Postgres schema in prod); and a **`CacheBackend` protocol** (`SQLite` TTL table locally → `Redis` in prod). |
| **Alternatives considered** | (1) Single unseparated SQLite file without WAL mode (causes `database is locked` failures under concurrent SSE + enrichment + checkpoint writes and Alembic/LangGraph migration clashes); (2) Docker Postgres + Redis mandatory locally (breaks zero-Docker Local Lite goal). |
| **Trade-offs** | Maintaining SQLite + Postgres dialect compatibility requires avoiding dialect-specific raw SQL (using SQLAlchemy Core/ORM JSON types and portable migrations), a small discipline that prevents costly rewrites at scale. |
| **How tested** | Repository integration test suite executed against SQLite in CI (and optional Postgres service container in CI/Docker profile), plus Alembic upgrade/downgrade round-trip tests and concurrent write stress tests. |
| **How it scales** | Swap connection URLs via env vars to managed PostgreSQL (read replicas + connection pooling via PgBouncer) and Redis Cluster. |

### 3.7 Analyst Workbench UI — Streamlit (v1) over Stateless/SSE FastAPI

| Dimension | Decision & Rationale |
| :--- | :--- |
| **Why needed** | Tier 1–2 analysts need a visual queue to submit/inspect alerts, monitor live investigation progress, review evidence trails, and execute HITL verdict approvals/overrides. |
| **Why selected** | **Streamlit** allows rapid Python-only UI delivery locally with zero Node.js toolchain. Crucially, Streamlit holds **zero business logic or direct DB access** — it communicates exclusively through `/api/v1/...` HTTP endpoints, using snapshot/incremental event polling (`after_seq`) to stay compatible with Streamlit's rerun lifecycle while the backend simultaneously serves standard SSE for future clients. |
| **Alternatives considered** | (1) React / Next.js SPA in v1 (stronger complex-UI ergonomics, doubles build/maintenance overhead for v1); (2) Chainlit (chat-centric model fits poorly with structured SOC alert queues, evidence tables, and formal HITL approval forms). |
| **Trade-offs** | Less polished multi-pane interactivity than a bespoke React SOC console — fully mitigated because the API-first boundary makes replacing Streamlit with React/Next.js in v2 a pure frontend swap. |
| **How tested** | Streamlit UI logic isolated into typed API client functions tested with `pytest` + mocked HTTP responses, plus Streamlit `AppTest` smoke tests for alert submission, HITL approval rendering, and XSS-safe markdown escaping. |
| **How it scales** | Multiple stateless Streamlit instances behind auth proxy, or clean drop-in replacement by a React/Next.js SPA consuming the existing `/api/v1` REST + SSE contract. |

---

## 4. Refined 5-Stage Agent Topology & Control Flow

> **Key Architectural Refinement**: The original blueprint implied 5 LLM agents. The refined architecture preserves all 5 specialist responsibilities but eliminates wasteful/fragile LLM calls in deterministic stages (**Stage 1 parsing**, **Stage 2 MCP fan-out**, and **Stage 5 citation verification**).

```mermaid
flowchart TD
    Start(["1. Alert Accepted & Persisted (Idempotent)"]) --> S1A["Stage 1a: Deterministic Normalizer & IOC Extractor (Python: Parse, Defang, Dedupe, Cap <=25 IOCs, Allowlist Check)"]
    S1A --> AllowCheck{"Matches Deterministic Suppression Rule?"}
    AllowCheck -- "Yes (0 LLM Calls)" --> S5["Stage 5: Deterministic Evidence Verifier & Report Compiler"]
    AllowCheck -- "No" --> S1B["Stage 1b: Triage Classifier Agent (Fast LLM — Untrusted Framed, Budgeted)"]

    S1B --> FastPath{"High-Confidence Benign FP (>=0.90) & Low Severity?"}
    FastPath -- "Yes" --> S5
    FastPath -- "No" --> S2["Stage 2: Deterministic Parallel IOC & Context Enrichment (Bounded asyncio.gather -> threat-intel-mcp + soc-context-mcp)"]

    S2 --> S3["Stage 3: Threat & MITRE Analyst Agent (Reasoning LLM + Hybrid Qdrant RAG: MITRE, CISA KEV, NVD)"]

    S3 --> RiskGate{"HITL Gate: High/Critical Severity OR Confidence < 0.70 OR Conflicting Evidence?"}
    RiskGate -- "Yes" --> HITL["LangGraph interrupt() — Investigation Paused (Status: awaiting_approval)"]
    HITL --> AnalystAction["Analyst Reviews Evidence & Submits Decision (Approve / Override Verdict / Add Context)"]
    AnalystAction --> PostHITL{"Confirmed Threat or Needs Playbook?"}
    PostHITL -- "Yes" --> S4["Stage 4: Remediation & Detection Engineer Agent (Reasoning LLM + Qdrant RAG: Runbooks & Sigma)"]
    PostHITL -- "No (Overridden to FP/Benign)" --> S5

    RiskGate -- "No (Auto-Path)" --> AutoTP{"Verdict = True Positive / Suspicious?"}
    AutoTP -- "Yes" --> S4
    AutoTP -- "No" --> S5

    S4 --> S5
    S5 --> VerCheck{"Deterministic Grounding Pass? (All IOCs, CVEs, MITRE IDs verified + Sigma YAML valid)"}
    VerCheck -- "Failed & retries < 1" --> Repair["Bounded Corrective Pass -> Stage 3/4 with Explicit Missing-Citation Diff"]
    Repair --> S5
    VerCheck -- "Passed (or Degraded Flagged after max retries)" --> Done(["Final Report + Tamper-Evident Audit Persisted"])
```

### Stage Responsibilities & LLM Usage Matrix

| Stage | Execution Type | Model Tier | Primary Responsibility | Guardrails & Bounds |
| :--- | :--- | :--- | :--- | :--- |
| **1a. Normalizer & IOC Extractor** | **Deterministic Python** | None | Canonicalize alert schema, extract/defang/deduplicate IOCs, separate public vs. internal/RFC1918 entities, check deterministic suppression rules. | Max 25 public IOCs enriched (prioritized by type/rarity); overflow recorded explicitly. |
| **1b. Triage Classifier** | **LLM Agent** | Fast Tier | Classify attack category, initial severity, false-positive likelihood, and investigation hypotheses. | Strict Pydantic output; timeout 20s; max 2k output tokens; fallback model on 429/5xx. |
| **2. IOC & Context Enrichment** | **Deterministic Async Fan-Out** | None | Concurrently invoke `threat-intel-mcp` (public IOCs + CVE IDs) and `soc-context-mcp` (internal assets, recent host/user alerts) with bounded concurrency (`Semaphore(5)`). | Per-tool timeout (8s); circuit breaker per upstream provider; private IPs blocked from external TI. |
| **3. Threat & MITRE Analyst** | **LLM Agent + Hybrid RAG** | Reasoning Tier | Query Qdrant hybrid RAG (MITRE ATT&CK, CISA KEV, NVD), correlate telemetry + enriched IOCs + asset criticality into verdict, severity, confidence, timeline, and cited TTPs. | Must cite exact `evidence_id` / `chunk_id` for every claim; timeout 45s; fallback model. |
| **HITL Gate** | **LangGraph `interrupt()`** | None | Pause High/Critical, low-confidence (`<0.70`), or conflicting-signal alerts for analyst review, verdict override, or extra context injection. | Durable checkpoint; RBAC-protected resume endpoint; full override audit trail. |
| **4. Remediation & Detection Engineer** | **LLM Agent + Hybrid RAG** | Reasoning Tier | Retrieve matching SOC runbooks & Sigma/KQL templates; draft prioritized containment steps and detection rules tailored to verified IOCs/TTPs. | Read-only drafts only; safe YAML validation for Sigma rules; no executable scripts run. |
| **5. Evidence Verifier & Report Compiler** | **Deterministic Python** *(+ optional fast-LLM summary repair)* | None *(Fast only on repair)* | Deterministically verify every cited IOC, CVE, and MITRE ID exists in state evidence; validate Sigma syntax; compile JSON + Markdown report; record degradation warnings if retries exhausted. | Max 1 corrective retry (`max_verification_retries = 1`) to guarantee termination & bounded cost. |

### LLM Reliability Controls
- **Per-Investigation Token & Cost Budget**: Configurable ceiling (default: `30,000` total tokens / `120s` end-to-end active compute timeout excluding HITL wait time). Exceeding budget triggers graceful degradation (compiles partial report with explicit `budget_exceeded` warning rather than crashing).
- **Retry & Fallback Chain**: Transient 429/502/503/timeout errors retry with jittered exponential backoff (max 2 attempts), then automatically fail over to a configured fallback model (e.g., secondary cloud model or local Ollama).

---

## 5. End-to-End Data Flows

### 5.1 Alert Ingestion & Idempotent Dispatch
1. SIEM or Analyst submits alert via `POST /api/v1/alerts` with optional `Idempotency-Key` header.
2. Auth middleware validates API key + role (`siem_ingestor`, `soc_analyst`, or `admin`).
3. Idempotency layer checks `(source_system, external_alert_id)` and `Idempotency-Key`. If already seen, returns existing `alert_id` + `investigation_id` (`200 OK`, `X-Idempotent-Replay: true`) without re-running LLMs.
4. Alert + initial `Investigation(status=queued)` are committed atomically to Domain DB; `TaskDispatcher` schedules graph execution and returns `202 Accepted`.

### 5.2 Live Streaming & Reconnect Recovery
1. As each LangGraph node starts/completes or calls an MCP tool, an append-only `AuditEvent` with a monotonic per-investigation `seq_id` is written to Domain DB and published to an in-process/Redis pub-sub bus.
2. Clients connect to `GET /api/v1/investigations/{id}/events` (SSE) optionally passing `Last-Event-ID: <seq_id>` (or poll `GET /api/v1/investigations/{id}/events?after_seq=<seq_id>` for Streamlit).
3. On reconnect, the server replays missed events from Domain DB in exact `seq_id` order before switching to live streaming — guaranteeing zero missed state transitions across network drops or UI reruns.

### 5.3 Human-in-the-Loop Pause & Resume
1. When Stage 3 triggers the Risk Gate, LangGraph executes `interrupt(payload)` which persists full state to the Checkpointer DB, updates `Investigation.status = awaiting_approval`, and emits an `approval_required` audit event.
2. Analyst reviews evidence, MITRE citations, and proposed verdict in Streamlit, then submits `POST /api/v1/investigations/{id}/approve` (`decision: approve | override_verdict | reject_as_fp`, optional `analyst_notes`, `override_severity`, `override_verdict`).
3. API validates analyst role (`soc_analyst` / `soc_lead`), persists an immutable `AnalystApproval` record, writes an audit event, and dispatches `graph.ainvoke(Command(resume=decision_payload), config={"configurable": {"thread_id": investigation_id}})`.

---

## 6. MCP Architecture

### Domain-Scoped Read-Only Servers (v1)

| Server | Transport | Scope & Tools | Credential & Network Boundary |
| :--- | :--- | :--- | :--- |
| **`threat-intel-mcp`** | Streamable HTTP (`:8001/mcp` local) | `lookup_ip`, `lookup_domain`, `lookup_hash`, `lookup_url_reputation`, `lookup_cve` (ThreatFox, URLhaus, VirusTotal, AbuseIPDB, OTX, NVD) | Holds external TI API keys; outbound HTTPS restricted to explicit vendor allowlist; **blocks private/RFC1918/link-local/internal domains**; **never fetches attacker URLs directly**. |
| **`soc-context-mcp`** | Streamable HTTP (`:8002/mcp` local) | `get_asset_context`, `search_recent_alerts`, `check_allowlist` | Read-only access to internal asset registry & alert history DB; zero external internet access required. |

### Resilience & Offline Fallback
- **Cache-First**: `threat-intel-mcp` checks the `IOC Cache` (SQLite TTL table locally / Redis in prod) before hitting upstream APIs, slashing rate-limit consumption and latency.
- **Deterministic Mock Fallback**: When `SENTINEL_TI_MOCK_FALLBACK=true` and vendor API keys are unset (or in `offline` mode), `threat-intel-mcp` returns deterministic, realistic fixture intelligence clearly tagged `source="mock_fixture"` and `is_mock=true` so reports never confuse simulated data with live telemetry.
- **Per-Provider Circuit Breaker**: Consecutive upstream failures (e.g., 5 errors in 60s) open a per-provider breaker for 120s so a single degraded vendor (e.g., VirusTotal 429) never stalls investigations.

---

## 7. Hybrid RAG & Threat Intelligence Architecture

### Strict Knowledge Separation
- **Outside RAG (Exact Match)**: IPs, domains, URLs, MD5/SHA1/SHA256 hashes, and exact real-time CVE lookups → handled via `threat-intel-mcp` + TTL Cache.
- **Inside Qdrant Hybrid RAG (Semantic + Exact Identifier)**:
  1. `mitre_attack` — Official MITRE ATT&CK Enterprise STIX 2.1 bundle (tactics, techniques, sub-techniques, mitigations, threat groups).
  2. `vulnerabilities` — Complete CISA KEV catalog + bundled representative high-severity offline CVE fixtures (no live `NVD_API_KEY` required in Local Lite) + optional incremental NVD v2.0 sync when `NVD_API_KEY` is configured (cache-first, rate-limited, circuit-broken).
  3. `playbooks_rules` — Curated SOC triage/containment runbooks + Sigma/KQL detection rule templates.

### Hybrid Retrieval Pipeline
1. **Dense Vector**: `fastembed` (`BAAI/bge-small-en-v1.5`, 384 dims, cosine similarity) for behavioral/semantic intent.
2. **Sparse Vector**: Qdrant native BM25 (`Qdrant/bm25` with `Modifier.IDF`) for exact technical identifiers (`T1059.001`, `CVE-2024-3094`, `lsass.exe`, `EventID 4688`, `Mimikatz`).
3. **Fusion & Filtering**: Qdrant server-side **Reciprocal Rank Fusion (RRF)** combined with strict metadata payload filters (`collection`, `tactic`, `platform`, `is_kev`, `min_cvss`, `source`).
4. **Provenance & Idempotent Ingestion**: Every chunk stores `chunk_id`, `source`, `external_id`, `source_version`, `published_at`, `ingested_at`, `source_url`, and `content_hash`. Upserts use deterministic UUIDv5 point IDs derived from `(source, external_id, chunk_index)` so repeated syncs never create duplicates.

---

## 8. Security Architecture & Threat Boundaries

```mermaid
flowchart LR
    Untrusted["Zone 0: Untrusted Zone (Attacker Payloads in SIEM Alerts & External TI Strings)"]
    Edge["Zone 1: Authenticated API Edge (RBAC, Schema Validation, Rate Limit, Idempotency)"]
    Core["Zone 2: SentinelAI Core (Deterministic Sanitizer, PII Redactor, Prompt Isolation, Budget/Verifier)"]
    Internal["Zone 3: Internal Data & MCP (soc-context-mcp, Domain DB, Qdrant, Encrypted Redaction Map)"]
    ExtLLM["Zone 4: External Cloud LLMs (Redacted Prompts Only)"]
    ExtTI["Zone 5: External TI Vendors (Allowlisted Public IOCs Only via threat-intel-mcp)"]

    Untrusted -->|"Schema + Size Limits"| Edge
    Edge -->|"RBAC Verified"| Core
    Core <-->|"Scoped Auth Token"| Internal
    Core -->|"PII/Secrets Scrubbed + Delimited Data"| ExtLLM
    Core -->|"Public Validated IOCs Only (No RFC1918/URL Fetch)"| ExtTI
```

### Mandatory Security Controls
1. **Prompt Injection Defense (Defense-in-Depth)**:
   - Untrusted alert fields and external TI notes are serialized into `<untrusted_alert_data>` / `<untrusted_ti_data>` XML-delimited data blocks with explicit system instructions forbidding instruction execution from data blocks.
   - Deterministic normalization, IOC extraction, MCP routing, and citation verification never pass control flow directly to untrusted strings.
   - Golden adversarial prompt-injection test suite runs in CI on every prompt/model change.
2. **PII & Internal Secret Redaction**:
   - Deterministic + regex/NER redaction middleware scrubs internal emails, usernames, internal hostnames, RFC1918 IPs, JWTs, API keys, AWS/GCP credentials, and passwords into stable placeholders (`[INTERNAL_IP_1]`, `[SECRET_REDACTED_1]`) *before* any outbound cloud LLM call.
   - Public attacker IOCs remain unredacted for reasoning; reversible mapping for internal entities stays strictly in local memory/DB (never sent to external LLM providers or external tracing SaaS unless explicitly allowed).
3. **SSRF, Malicious URL & Internal Leakage Prevention**:
   - `threat-intel-mcp` validates every IOC with `ipaddress` / `tldextract` / strict URL parser before outbound calls.
   - Rejects loopback (`127.0.0.0/8`), RFC1918 (`10/8`, `172.16/12`, `192.168/16`), link-local/cloud metadata (`169.254.0.0/16`), and configurable internal corporate domains (`*.corp.local`) from ever being sent to public TI APIs.
   - **Zero active HTTP fetching** of attacker-supplied URLs or arbitrary redirects; `httpx` clients enforce `follow_redirects=False` and an explicit vendor hostname allowlist.
4. **MCP Tool Authorization & Least Privilege**:
   - MCP servers require a shared bearer token (`X-MCP-Auth-Token`) between SentinelAI Core and MCP endpoints; v1 exposes read-only tools exclusively.
5. **No Untrusted Code/Script Execution**:
   - Generated Sigma/KQL rules and remediation commands are strictly inert text outputs; YAML validation uses `yaml.safe_load` only; Streamlit renders all alert/LLM fields safely with HTML disabled (`unsafe_allow_html=False`).
6. **Tamper-Evident Audit Integrity**:
   - `audit_events` is append-only with per-investigation SHA-256 hash chaining (`event_hash = sha256(prev_hash + canonical_event_json)`), allowing offline integrity verification.
7. **Secrets Management**:
   - Loaded solely via environment variables / secret files (`pydantic-settings` `SecretStr`); automatically masked in structured logs, exception tracebacks, and audit payloads.

---

## 9. Deployment Architectures (Dual-Mode)

### 9.1 Local Lite Mode (Zero Docker Required)
- **Single-command dev startup**: `uv run sentinel dev` orchestrates:
  - `threat-intel-mcp` (`127.0.0.1:8001/mcp`)
  - `soc-context-mcp` (`127.0.0.1:8002/mcp`)
  - FastAPI backend (`127.0.0.1:8000`) with Embedded Qdrant (`./data/qdrant`), Domain SQLite (`./data/sentinel.db`, WAL mode), Checkpointer SQLite (`./data/checkpoints.db`, WAL mode), and `AsyncioTaskDispatcher`
  - Streamlit SOC Workbench (`127.0.0.1:8501`)
- **Offline Knowledge Sync**: `uv run sentinel ingest --all` (when API is stopped) or `POST /api/v1/admin/knowledge/sync` (while API is running, sharing the single embedded Qdrant handle).

### 9.2 Production / Scale-Out Mode (Docker Compose → Kubernetes / Cloud)
- **Services**:
  - `sentinel-api` (stateless FastAPI replicas behind reverse proxy / TLS termination)
  - `sentinel-worker` (ARQ / Redis workers executing LangGraph investigations)
  - `threat-intel-mcp` (containerized FastMCP with egress firewall restricted to TI vendor domains)
  - `soc-context-mcp` (containerized FastMCP on private internal network only)
  - `postgres` (PostgreSQL 16: `sentinel` schema for Domain DB + `langgraph` schema for `AsyncPostgresSaver`)
  - `redis` (IOC TTL cache + ARQ job queue + SSE cross-replica pub/sub)
  - `qdrant` (dedicated Qdrant server/cluster + scheduled CronJob for MITRE/KEV/NVD sync)
  - `sentinel-ui` (Streamlit container or v2 React/Next.js SPA)
  - Optional: self-hosted `langfuse` or OpenTelemetry Collector.

---

## 10. Explicit v1 vs. v2 Scope Boundary

| Capability | v1 (Current Scope) | v2 (Explicitly Deferred) |
| :--- | :--- | :--- |
| **Use Cases** | Alert triage, IOC enrichment, MITRE/CVE correlation, investigation report, human-approved draft playbooks & Sigma/KQL | Active SOAR containment MCP (EDR isolate, firewall block), phishing MIME/attachment detonation, raw SIEM log query generation |
| **Ingestion** | REST API + SIEM webhook JSON (`canonical`, `elastic_ecs`, `ms_sentinel`) + sample/uploaded alerts + idempotency | **Splunk CIM normalizer adapter**, native Kafka/EventHub streaming, bidirectional Splunk/Sentinel/Elastic connectors |
| **Asset Registry** | Version-controlled `knowledge/assets_seed.yml` loaded at DB init + CLI import/reload command | **Asset Registry CRUD API** and live CMDB/EDR asset sync |
| **Knowledge Base** | MITRE ATT&CK STIX, complete CISA KEV, bundled high-severity CVE fixtures + optional `NVD_API_KEY` incremental sync, curated runbooks & Sigma templates | Curated Closed-Incident Memory (with human vetting against RAG poisoning), GraphRAG STIX traversal |
| **Auth & Tenancy** | Single-tenant `X-API-Key` RBAC (`siem_ingestor`, `soc_analyst`, `soc_lead`, `admin`) enforced identically in Local Lite (random key in local `.env`) and Scale-Out | Multi-tenant isolation, OIDC/SAML SSO (Okta/Entra ID), per-tenant encryption keys |
| **UI** | Streamlit SOC Workbench over `/api/v1` | React / Next.js enterprise SOC console |

---

## 11. Confirmed Architectural Decisions Log

All previously open architectural decisions have been formally confirmed and locked for v1:

| # | Decision Area | Confirmed v1 Decision | Deferred to v2 |
| :--- | :--- | :--- | :--- |
| **1** | **Primary Cloud LLM Provider** | **Gemini** is the default primary cloud provider (`SENTINEL_LLM_PROVIDER=gemini`, env-driven model tiers). **OpenAI** and **Anthropic** remain fully supported via the LangChain provider abstraction, and **Ollama** remains available as an optional local provider. Structured-output contract tests must cover all supported providers. | Custom fine-tuned SOC models / enterprise LLM gateway routing policies |
| **2** | **SIEM Normalizer Adapters** | v1 supports **Canonical SentinelAI JSON** (`canonical`), **Elastic ECS** (`elastic_ecs`), and **Microsoft Sentinel** (`ms_sentinel`). Every adapter produces the exact same `CanonicalAlert` Pydantic schema. | **Splunk CIM** (`splunk_cim`) normalizer adapter and bidirectional SIEM connectors |
| **3** | **Asset Registry** | Stored in version-controlled `knowledge/assets_seed.yml`, loaded into the Domain DB during initialization, and updated via a **CLI import/reload** command (`sentinel assets import`). | **Asset Registry CRUD API** endpoints and live CMDB integrations |
| **4** | **NVD Synchronization** | v1 includes the **complete CISA KEV** dataset plus **bundled representative high-severity CVE fixtures** for offline development. Supports optional `NVD_API_KEY` for incremental NVD v2.0 sync using cache-first lookups, rate limiting, and circuit breakers. A live `NVD_API_KEY` is **never mandatory** for Local Lite mode. | Full historical NVD mirror automation & vendor-specific advisory scrapers |
| **5** | **Local Lite Authentication** | **`X-API-Key` authentication and identical RBAC enforcement** are enabled in both Local Lite and Scale-Out modes. Initial setup generates a cryptographically secure random development API key stored in the gitignored local `.env` file. Real secrets/keys are never committed. | OIDC/SAML SSO (Okta/Entra ID) and multi-tenant key management |
