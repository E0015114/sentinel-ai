# SentinelAI — Architecture Blueprint

**Version:** 2.0 (Synchronized with Phases 0–6 Implementation)  
**Status:** Phases 0–6 Complete (Local Single-Worker End-to-End Platform)  
**Target Domain:** Tier 1–2 Security Operations Center (SOC) Alert Triage, IOC Enrichment, MITRE ATT&CK Correlation & Human-Approved Remediation Drafting

---

## 1. Implementation Status (Code-Verified)

| Layer | Status | Implemented Modules & Actual Runtime Behaviour |
| :--- | :---: | :--- |
| **Config, Logging & Security Primitives** | **Implemented (Phase 0)** | `config/settings.py` (`pydantic-settings`), `config/logging.py` (secret-scrubbed `structlog`), `config/env_init.py`; `security/` (`ioc_validator`, `redactor`, `prompt_guard`, `sigma_validator`, `mitre_validator`, `audit_chain`); deterministic normalizers (`canonical`, `elastic_ecs`, `ms_sentinel`) and IOC extractor/defanger. |
| **SQLite Persistence & Checkpointer** | **Implemented (Phases 1 & 5)** | `persistence/database.py` (async SQLAlchemy 2.0 + `aiosqlite`, SQLite WAL/FK/busy-timeout PRAGMAs, `BEGIN IMMEDIATE` write transactions), `persistence/models.py` (`alerts`, `investigations`, `assets`, `analyst_approvals`, `audit_events`), `persistence/repositories.py`, `persistence/bootstrap.py`, and isolated `persistence/checkpointer.py` (`AsyncSqliteSaver` on `./data/checkpoints.db` with explicit msgpack allowlist). |
| **FastMCP Servers (STDIO)** | **Implemented (Phase 2)** | `mcp_servers/threat_intel/` (6 `ti_*` tools over AbuseIPDB, VirusTotal, ThreatFox, URLhaus + opt-in mock) and `mcp_servers/soc_context/` (4 read-only `soc_*` tools over SQLite + seed allowlists). Runs over **STDIO** (and `in_process` for offline tests). |
| **LangGraph Orchestration & LLM Router** | **Implemented (Phases 3 & 5)** | `orchestration/graph.py` (9-node `StateGraph` with parallel join barrier, deterministic verifier retry cap, and two pure HITL `interrupt()` gates), `llm/router.py` (`gemini` default, `openai`, `anthropic`, `ollama` + fallback), `llm/budget.py`, `services/investigation_runner.py` (`graph.astream(..., stream_mode=["updates", "values"])`). |
| **Hybrid Qdrant RAG** | **Implemented (Phase 4)** | `rag/qdrant_store.py`, `rag/embeddings.py` (`fastembed` default + `gemini`/`openai`/`ollama` dense; `bm25_cyber` + Qdrant native IDF sparse; RRF fusion), `rag/ingestion/` (MITRE STIX, CISA KEV, resumable NVD v2.0, Sigma/runbooks, synthetic/demo incidents), `rag/evaluation.py`. |
| **Two-Gate HITL & Crash Recovery** | **Implemented (Phase 5)** | `services/approval_service.py`: atomic CAS claiming, severity RBAC (`critical` requires `soc_lead`/`admin`), Sigma validation before claim, idempotency replay, shielded resume, 6-window crash reconciliation, and SHA-256 audit verification. |
| **FastAPI Control Plane, SSE & Streamlit UI** | **Implemented (Phases 1, 5 & 6)** | `api/app.py` (owned-only RAG lifespan, startup & graceful-shutdown reconciliation), `api/v1/` (21 routes including `/auth/me`, async `/start`, allowlisted `/events` SSE + JSON fallback, `/alerts/samples`, `/approvals/*`, `/audit`), single-worker `services/event_bus.py`, and thin API-driven `ui/` Streamlit SOC Workbench. |
| **Scale-Out Infrastructure** | **Future / Not Implemented** | PostgreSQL, Alembic migrations, Redis/ARQ distributed workers, multi-worker SSE pub/sub, Streamable HTTP MCP deployment, Qdrant server cluster, Docker Compose/Kubernetes, and external tracing exporters (`otel`/`langsmith`/`langfuse`). |

---

## 2. Executive Summary & Core Engineering Principles

**SentinelAI** automates Tier 1–2 SOC alert triage, public IOC enrichment, internal asset correlation, MITRE ATT&CK/CVE grounding, and inert remediation drafting while preserving strict human control.

1. **Deterministic First, Agentic Where Needed:** Alert parsing, IOC extraction/defanging, allowlist conflict checks, MCP tool fan-out, Sigma YAML parsing, and citation verification execute in deterministic Python; LLMs are reserved strictly for semantic triage, threat correlation, and playbook/rule drafting.
2. **Untrusted-by-Default Security Posture:** All alert fields and external TI strings are treated as adversarial — wrapped in randomized-nonce XML delimiters, scrubbed of internal PII/secrets prior to cloud LLM calls, and rendered strictly without raw HTML in Streamlit.
3. **Strict Boundary Separation:** Streamlit communicates exclusively with FastAPI over HTTP/SSE (`X-API-Key` header auth); FastAPI delegates all business logic to services; services interact with persistence and retrieval via typed interfaces (`domain/ports/`).
4. **Evidence-Grounded Output:** Stage 5 deterministically verifies every cited IOC, MITRE technique ID, CVE ID, and RAG chunk ID against collected investigation state, stripping ungrounded claims with an explicit degradation warning if a single repair pass fails.
5. **Draft-Only Remediation:** Every v1 MCP tool is read-only. Containment steps (`requires_human_approval=True`) and Sigma/KQL rules are inert drafts and are never auto-executed.

---

## 3. Current Implemented Architecture & Data Flow

```mermaid
flowchart TD
    subgraph Client["Analyst & Ingestion Clients"]
        SIEM["SIEM / JSON Alert Producers"]
        UI["Streamlit SOC Workbench (src/sentinel_ai/ui — Thin HTTP/SSE Client)"]
    end

    subgraph Edge["FastAPI Control Plane — Single Worker (src/sentinel_ai/api)"]
        Auth["X-API-Key Auth & RBAC (siem_ingestor | soc_analyst | soc_lead | admin)"]
        Routes["/api/v1 REST Endpoints + Allowlisted SSE /events"]
        Bus["InvestigationEventBus (In-Process asyncio.Queue, Single Worker)"]
        Auth --> Routes
        Routes <--> Bus
    end

    subgraph Services["Application Services (src/sentinel_ai/services)"]
        IngestSvc["AlertIngestionService (Idempotent Normalize + Queue)"]
        RunnerSvc["InvestigationRunnerService (LangGraph astream + Shielded Tasks)"]
        ApprovalSvc["ApprovalService (Two-Gate HITL + CAS + 6-Window Reconciliation)"]
    end

    subgraph Engine["Orchestration, Guardrails & Models"]
        Graph["9-Node LangGraph StateGraph (with Gate 1 & Gate 2 interrupt())"]
        Sec["Security Guardrails (Redactor, PromptGuard, IOC/MITRE/Sigma Validators)"]
        LLM["LLMRouter (Gemini Default | OpenAI | Anthropic | Ollama + BudgetTracker)"]
        MCPClient["InvestigationMCPContext (STDIO / in_process)"]
        Graph <--> Sec <--> LLM
        Graph <--> MCPClient
    end

    subgraph MCP["FastMCP Servers (STDIO, Read-Only)"]
        TIMCP["sentinel-threat-intel (6 ti_* tools: AbuseIPDB, VT, ThreatFox, URLhaus, Opt-In Mock)"]
        SOCMCP["sentinel-soc-context (4 soc_* tools: Alerts, History, Assets, Allowlists)"]
    end

    subgraph Storage["Local Persistence & Embedded RAG"]
        DomainDB["Domain SQLite WAL (./data/sentinel.db): alerts, investigations, assets, analyst_approvals, audit_events"]
        CkptDB["Checkpointer SQLite WAL (./data/checkpoints.db): AsyncSqliteSaver"]
        Qdrant["Embedded Qdrant (./data/qdrant): mitre_attack, vulnerabilities, playbooks_rules, incident_knowledge"]
    end

    SIEM -->|"X-API-Key"| Auth
    UI -->|"X-API-Key (REST + SSE Last-Event-ID)"| Auth
    Routes --> IngestSvc
    Routes --> RunnerSvc
    Routes --> ApprovalSvc

    IngestSvc --> DomainDB
    RunnerSvc --> Graph
    RunnerSvc -->|"BEGIN IMMEDIATE + publish"| Bus
    RunnerSvc --> DomainDB
    ApprovalSvc --> RunnerSvc
    ApprovalSvc --> DomainDB
    ApprovalSvc -->|"publish"| Bus

    Graph <--> CkptDB
    Graph <--> Qdrant
    MCPClient <--> TIMCP
    MCPClient <--> SOCMCP
    SOCMCP --> DomainDB
```

---

## 4. Nine-Node Hybrid LangGraph Topology

```mermaid
flowchart TD
    Start(["POST /alerts -> POST /start (or /run)"]) --> Triage["1. triage (Deterministic Allowlist/Conflict Guard + Fast LLM)"]
    Triage -->|"fast_path_close"| Verify["7. verify_and_report (Deterministic Citation & Sigma Verifier)"]
    Triage -->|"standard / deep"| TI["2. enrich_threat_intel (STDIO MCP, Public IOCs)"]
    Triage -->|"standard / deep"| SOC["3. enrich_soc_context (STDIO MCP, Assets & History)"]

    TI --> Analysis["4. threat_analysis (Explicit Join Barrier + Reasoning LLM + RAG)"]
    SOC --> Analysis

    Analysis --> Gate1["5. verdict_approval (Gate 1 HITL interrupt())"]
    Gate1 -->|"reject_as_fp or low benign/FP"| Verify
    Gate1 -->|"confirmed / escalated"| Rem["6. remediation (Reasoning LLM + Playbook/Sigma RAG)"]
    Rem --> Verify

    Verify -->|"ungrounded & retries < 1"| Analysis
    Verify -->|"invalid sigma & retries < 1"| Rem
    Verify -->|"HITL enabled & drafts exist"| Gate2["8. remediation_approval (Gate 2 HITL interrupt())"]
    Verify -->|"no drafts or HITL disabled"| EndNode(["END: FinalInvestigationReport"])
    Gate2 --> Final["9. finalize_report (Compile Final JSON + Escaped Markdown)"] --> EndNode
```

### Node Responsibilities

| Node | Execution Type | Purpose |
| :--- | :--- | :--- |
| **`triage`** | Deterministic + Fast LLM | Runs allowlist and high-risk conflict rules, scans for prompt-injection markers, and classifies category/scope/hypotheses. |
| **`enrich_threat_intel`** | Deterministic Async | Bounded parallel (`Semaphore(5)`) lookups for `scope == "public"` IOCs via `sentinel-threat-intel`, preserving `EvidenceProvenance`. |
| **`enrich_soc_context`** | Deterministic Async | Queries internal asset criticality, recent host/user alerts, and allowlist hits via `sentinel-soc-context`. |
| **`threat_analysis`** | Reasoning LLM + RAG | Waits for both parallel enrichment branches, queries `mitre_attack`, `vulnerabilities`, and `incident_knowledge`, and emits structured `ThreatAnalysisOutput`. |
| **`verdict_approval`** | Pure HITL Gate 1 | Side-effect-free `interrupt()` gate before remediation; preserves immutable `threat_analysis` and sets `effective_verdict`/`effective_severity`. |
| **`remediation`** | Reasoning LLM + RAG | Queries `playbooks_rules` and `incident_knowledge` to draft inert containment/eradication steps (`requires_human_approval=True`) and Sigma/KQL rules. |
| **`verify_and_report`** | Deterministic Python | Checks IOC, MITRE, CVE, and RAG chunk citations + Sigma YAML validity + secret-leak checks; permits at most 1 repair retry before degrading cleanly. |
| **`remediation_approval`** | Pure HITL Gate 2 | Side-effect-free `interrupt()` gate allowing analysts to approve, edit (validated server-side), or reject drafts (preserving rejected draft digest). |
| **`finalize_report`** | Deterministic Python | Produces final `FinalInvestigationReport` (JSON + HTML-escaped Markdown) reflecting both HITL gate decisions. |

---

## 5. Key Component Boundaries & Current Operational Constraints

### 5.1 Single-Worker Event Bus & Live SSE Streaming
- `InvestigationEventBus` (`services/event_bus.py`) uses in-process bounded `asyncio.Queue` instances inside a **single FastAPI/Uvicorn worker** (`--workers 1`).
- **Known Limitation:** Running multiple FastAPI workers (`--workers > 1`) splits in-process queues across OS processes so live pushes do not cross workers. Multi-worker pub/sub (e.g., Redis) is intentionally deferred to future Scale-Out work.
- **Authoritative DB & Allowlisted Payloads:** Every SSE event corresponds to a committed `audit_events.seq_id` and is projected through `InvestigationProgressEvent` (strict scalar allowlist + secret scrubbing; excludes analyst comments, `reason_for_pause`, full `previous_state`/`updated_state`, approval IDs, and hash links). Clients subscribe before DB catch-up and backfill sequence gaps from SQLite if a subscriber queue overflows.

### 5.2 Persistence Separation, Retry & Graceful Shutdown
- **Domain DB (`./data/sentinel.db`):** SQLite WAL (`PRAGMA journal_mode=WAL`, `busy_timeout=5000`, `foreign_keys=ON`) with explicit `BEGIN IMMEDIATE` transactions for write + hash-chained audit atomicity.
- **Checkpointer DB (`./data/checkpoints.db`):** Strictly isolated SQLite file managed by LangGraph `AsyncSqliteSaver` with explicit `ALLOWED_CHECKPOINT_MODULES` msgpack deserialization allowlist.
- **Retry Semantics (`failed_retryable`):** Pre-Gate-1 failures reset stale partial checkpoints via `adelete_thread` before starting fresh; post-Gate-1 failures (Window B3) resume directly from the saved checkpoint (`graph_input=None`) to preserve the analyst's verdict decision.
- **Startup & Graceful Shutdown Recovery:** FastAPI lifespan runs `ApprovalService.reconcile_inflight_approvals()` on startup and during graceful shutdown (after `event_bus.shutdown()` and draining in-flight tasks, before closing SQLite handles) so interrupted runs never remain permanently marked `running`.

### 5.3 Embedded Qdrant Lifecycle & Lock Constraint
- Embedded Qdrant (`./data/qdrant`) holds an exclusive OS file lock per directory. In `create_app()` lifespan, FastAPI lazily creates a `QdrantKnowledgeRetriever` when `sentinel_rag_enabled=True` and none is injected, catches `(KnowledgeStoreError, OSError, ValueError)` to degrade RAG cleanly without failing startup, and closes **only** retrievers it owns (including on pre-`yield` startup failures).
- Operators run `uv run sentinel ingest --all` while FastAPI is stopped in embedded mode.

### 5.4 Security Architecture Summary
- **Authentication & RBAC:** Constant-time `X-API-Key` validation against `SENTINEL_API_KEYS_JSON` (`siem_ingestor`, `soc_analyst`, `soc_lead`, `admin`). `SENTINEL_UI_API_KEY` is strictly an optional local single-user demo convenience and is not suitable for multi-user deployments.
- **Prompt Injection & PII Redaction:** Untrusted inputs are wrapped in randomized-nonce XML tags; secrets are permanently scrubbed (`[SECRET_REDACTED]`); internal hosts/IPs/emails use an ephemeral in-memory `RedactionMap` never persisted to LangGraph state.
- **SSRF / Internal Leakage Prevention:** Private/loopback/link-local IPs and configured internal domains are blocked before external TI calls; vendor HTTP calls enforce a hardcoded host allowlist with redirects disabled; attacker URLs are never fetched directly.
- **XSS & Rule Safety:** Sigma rules are parsed strictly with `yaml.safe_load`; Streamlit never calls `st.markdown(..., unsafe_allow_html=True)`.
- **Tamper-Evident Audit Chain:** Per-investigation append-only SHA-256 hash chain verifiable via `GET /api/v1/admin/audit/verify/{id}`.

---

## 6. Current Implementation vs. Future Production-Scale Enhancements

| Dimension | Implemented Now (Phases 0–6) | Future Optional Enhancements (Not Implemented) |
| :--- | :--- | :--- |
| **Database & Migrations** | SQLite WAL (`./data/sentinel.db`) via `Base.metadata.create_all` | PostgreSQL 16 + Alembic migrations + connection pooling |
| **Checkpointer** | Isolated SQLite (`./data/checkpoints.db`) via `AsyncSqliteSaver` | PostgreSQL `AsyncPostgresSaver` in dedicated `langgraph` schema |
| **Execution & Event Bus** | Single-worker FastAPI shielded `asyncio.Task` + in-process `InvestigationEventBus` | Distributed Redis/ARQ workers + Redis Pub/Sub cross-replica SSE |
| **IOC Cache** | `CacheBackend` port defined (`domain/ports/cache.py`); live/mock TI calls directly | Persistent SQLite/Redis TTL `ioc_cache` + per-provider circuit breakers |
| **MCP Transport** | Local STDIO (`sentinel mcp ...`) + `in_process` test transport | Containerized Streamable HTTP MCP services with bearer auth & network egress isolation |
| **Vector Store** | Local embedded Qdrant (`./data/qdrant`, single-process lock) | Qdrant server/cluster + scheduled ingestion jobs |
| **Deployment** | Local Windows/macOS/Linux via `uv run uvicorn` + `uv run streamlit` | Docker Compose / Kubernetes multi-replica deployment |
| **Auth, SIEM & Response** | `X-API-Key` RBAC, 3 SIEM adapters (`canonical`, `elastic_ecs`, `ms_sentinel`), read-only MCP + inert drafts | OIDC/SAML SSO, multi-tenancy, Splunk CIM, Asset CRUD API, write-capable SOAR MCP, React/Next.js UI, external tracing (`otel`/`langsmith`/`langfuse`) |
