"""SentinelAI CLI entrypoint (Phase 0 init-env, Phase 2 MCP, Phase 3 LangGraph, Phase 4 RAG)."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path
from uuid import UUID

from sentinel_ai.config.env_init import init_local_env
from sentinel_ai.config.logging import configure_logging
from sentinel_ai.config.settings import load_settings


def main(argv: list[str] | None = None) -> int:
    """Run SentinelAI CLI commands."""
    parser = argparse.ArgumentParser(
        prog="sentinel",
        description="SentinelAI Agentic Cybersecurity Intelligence Platform CLI",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    init_parser = subparsers.add_parser(
        "init-env",
        help="Generate local .env with secure random development X-API-Key and MCP token.",
    )
    init_parser.add_argument("--env-file", type=Path, default=Path(".env"))
    init_parser.add_argument("--example-file", type=Path, default=Path(".env.example"))
    init_parser.add_argument("--force", action="store_true", help="Overwrite existing .env")

    mcp_parser = subparsers.add_parser(
        "mcp",
        help="Launch an independent SentinelAI FastMCP server over STDIO transport.",
    )
    mcp_parser.add_argument(
        "server",
        choices=("threat-intel", "soc-context"),
        help="Which independent MCP server to start over STDIO.",
    )

    demo_parser = subparsers.add_parser(
        "mcp-demo",
        help="Run end-to-end STDIO MCP demonstration across Threat Intel and SOC Context servers.",
    )
    demo_parser.add_argument(
        "--enable-mock",
        action="store_true",
        help="Opt into mock Threat Intelligence responses when no live API keys are configured.",
    )
    demo_parser.add_argument(
        "--seed-sample-alerts",
        action="store_true",
        help="Idempotently ingest knowledge/sample_alerts/*.json into SQLite before running.",
    )

    investigate_parser = subparsers.add_parser(
        "investigate",
        help="Run the Phase 3 LangGraph multi-agent investigation workflow on an alert.",
    )
    target_group = investigate_parser.add_mutually_exclusive_group(required=True)
    target_group.add_argument(
        "--alert-file",
        type=Path,
        help="Path to a raw SIEM alert JSON file (e.g. knowledge/sample_alerts/canonical_c2.json).",
    )
    target_group.add_argument(
        "--investigation-id",
        type=str,
        help="Existing persisted investigation UUID to execute.",
    )
    investigate_parser.add_argument(
        "--enable-mock-ti",
        action="store_true",
        help=(
            "Opt into deterministic mock Threat Intelligence mode when no live TI keys "
            "are configured."
        ),
    )
    investigate_parser.add_argument(
        "--mcp-transport",
        choices=("stdio", "in_process"),
        default="stdio",
        help="MCP transport mode for Phase 2 servers (default: stdio).",
    )
    investigate_parser.add_argument(
        "--internal-report",
        action="store_true",
        help=(
            "Generate a protected internal SOC report restoring reversible internal hostnames/IPs "
            "(secrets remain permanently redacted)."
        ),
    )
    investigate_parser.add_argument(
        "--output-format",
        choices=("markdown", "json", "both"),
        default="markdown",
        help="Report output format printed to stdout (default: markdown).",
    )
    investigate_parser.add_argument(
        "--save-report",
        type=Path,
        default=None,
        help="Optional file path to save the rendered investigation report.",
    )
    investigate_parser.add_argument(
        "--no-rag",
        action="store_true",
        help="Disable Phase 4 Qdrant hybrid RAG retrieval for this investigation.",
    )
    investigate_parser.add_argument(
        "--no-hitl",
        action="store_true",
        help="Disable Phase 5 HITL approval pauses for single-shot non-interactive CLI runs.",
    )

    ingest_parser = subparsers.add_parser(
        "ingest",
        help="Ingest cybersecurity knowledge sources into local persistent Qdrant RAG collections.",
    )
    ingest_parser.add_argument(
        "--all",
        action="store_true",
        help="Ingest all sources (mitre, kev, nvd, sigma, runbooks, incidents).",
    )
    ingest_parser.add_argument(
        "--sources",
        type=str,
        default=None,
        help="Comma-separated source list: mitre,kev,nvd,sigma,runbooks,incidents.",
    )
    ingest_parser.add_argument(
        "--live",
        action="store_true",
        help="Fetch live MITRE STIX / CISA KEV / incremental NVD v2.0 feeds over HTTPS.",
    )
    ingest_parser.add_argument(
        "--force",
        action="store_true",
        help="Re-embed and upsert chunks even when content_hash and version are unchanged.",
    )
    ingest_parser.add_argument(
        "--recreate",
        action="store_true",
        help="Drop and recreate target Qdrant collections (required after changing embedders).",
    )
    ingest_parser.add_argument("--stix-file", type=Path, default=None)
    ingest_parser.add_argument("--kev-file", type=Path, default=None)
    ingest_parser.add_argument("--nvd-file", type=Path, default=None)
    ingest_parser.add_argument("--sigma-dir", type=Path, default=None)
    ingest_parser.add_argument("--runbooks-dir", type=Path, default=None)
    ingest_parser.add_argument("--incidents-dir", type=Path, default=None)
    ingest_parser.add_argument("--nvd-days", type=int, default=7)
    ingest_parser.add_argument("--nvd-overlap-minutes", type=int, default=None)
    ingest_parser.add_argument("--nvd-max-results", type=int, default=None)
    ingest_parser.add_argument(
        "--cve-ids",
        type=str,
        default=None,
        help="Optional comma-separated CVE IDs for targeted live NVD fetch.",
    )

    search_parser = subparsers.add_parser(
        "rag-search",
        help="Run a read-only hybrid search against a Qdrant cybersecurity knowledge collection.",
    )
    search_parser.add_argument(
        "--collection",
        choices=("mitre_attack", "vulnerabilities", "playbooks_rules", "incident_knowledge"),
        required=True,
    )
    search_parser.add_argument("--query", type=str, required=True)
    search_parser.add_argument("--top-k", type=int, default=5)
    search_parser.add_argument("--source", type=str, default=None)
    search_parser.add_argument("--document-type", type=str, default=None)
    search_parser.add_argument("--external-id", action="append", default=[])
    search_parser.add_argument("--tactic", action="append", default=[])
    search_parser.add_argument("--platform", action="append", default=[])
    search_parser.add_argument("--mitre", action="append", default=[])
    search_parser.add_argument("--category", type=str, default=None)
    search_parser.add_argument("--is-kev", action="store_true", default=False)
    search_parser.add_argument("--min-cvss", type=float, default=None)

    eval_parser = subparsers.add_parser(
        "rag-eval",
        help=(
            "Run lightweight offline cybersecurity RAG evaluation "
            "(Recall@5, MRR@5, Exact-ID@3, attribution, relevance)."
        ),
    )
    eval_parser.add_argument(
        "--dataset",
        type=Path,
        default=Path("tests/evals/rag_eval_dataset.jsonl"),
        help="Path to JSONL RAG evaluation dataset.",
    )
    eval_parser.add_argument("--top-k", type=int, default=5)
    eval_parser.add_argument(
        "--auto-ingest",
        action="store_true",
        help="Automatically ingest offline seeds first if any Qdrant collection is empty.",
    )
    eval_parser.add_argument("--min-recall", type=float, default=0.85)
    eval_parser.add_argument("--min-mrr-at-5", type=float, default=0.75)
    eval_parser.add_argument("--min-exact-id-hit-at-3", type=float, default=0.95)
    eval_parser.add_argument("--min-relevance", type=float, default=0.90)

    args = parser.parse_args(argv)

    if args.command == "init-env":
        result = init_local_env(
            env_path=args.env_file,
            example_path=args.example_file,
            force=args.force,
        )
        if result.created:
            print(
                f"Created {result.env_path} with fresh random development credentials. "
                "Do not commit .env to version control."
            )
        else:
            print(f"{result.env_path} already exists; use --force to regenerate.")
        return 0

    if args.command == "mcp":
        if args.server == "threat-intel":
            from sentinel_ai.mcp_servers.threat_intel.server import run_threat_intel_stdio

            run_threat_intel_stdio()
            return 0
        if args.server == "soc-context":
            from sentinel_ai.mcp_servers.soc_context.server import run_soc_context_stdio

            run_soc_context_stdio()
            return 0

    if args.command == "mcp-demo":
        from sentinel_ai.mcp_servers.demo import run_mcp_demo

        return asyncio.run(
            run_mcp_demo(
                enable_mock=bool(args.enable_mock),
                seed_sample_alerts=bool(args.seed_sample_alerts),
            )
        )

    if args.command == "investigate":
        return asyncio.run(_run_investigate_command(args))

    if args.command == "ingest":
        return _run_ingest_command(args)

    if args.command == "rag-search":
        return asyncio.run(_run_rag_search_command(args))

    if args.command == "rag-eval":
        return asyncio.run(_run_rag_eval_command(args))

    return 1


async def _run_investigate_command(args: argparse.Namespace) -> int:
    from sentinel_ai.rag.qdrant_store import QdrantKnowledgeRetriever, create_knowledge_retriever
    from sentinel_ai.services.investigation_runner import InvestigationRunnerService

    settings = load_settings()
    if args.enable_mock_ti:
        settings = settings.model_copy(update={"sentinel_ti_mock_fallback": True})

    # Route structured logs to stderr so stdout contains clean Markdown/JSON report output
    configure_logging(
        log_level=settings.sentinel_log_level,
        log_format=settings.sentinel_log_format,
        known_secrets=settings.iter_secret_values(),
        stream=sys.stderr,
    )

    retriever: QdrantKnowledgeRetriever | None = None
    if settings.sentinel_rag_enabled and not bool(args.no_rag):
        retriever = create_knowledge_retriever(settings)

    runner = InvestigationRunnerService(
        settings,
        hitl_enabled=False if bool(args.no_hitl) else settings.sentinel_hitl_enabled,
        mcp_transport=args.mcp_transport,
        knowledge_retriever=retriever,
    )
    try:
        if args.alert_file is not None:
            outcome = await runner.run_for_alert_file(
                args.alert_file,
                actor_id="cli",
                restore_internal_entities=bool(args.internal_report),
            )
        else:
            outcome = await runner.run_for_investigation_id(
                UUID(args.investigation_id),
                restore_internal_entities=bool(args.internal_report),
            )
    finally:
        await runner.close()
        if retriever is not None:
            retriever.close()

    if outcome.pending_approval is not None:
        paused_summary = {
            "status": outcome.record.status,
            "investigation_id": str(outcome.record.investigation_id),
            "pending_approval": outcome.pending_approval.model_dump(mode="json"),
        }
        print(json.dumps(paused_summary, indent=2))
        return 0

    if outcome.report is None:
        print("Investigation completed without a final report.", file=sys.stderr)
        return 1

    rendered_parts: list[str] = []
    if args.output_format in {"markdown", "both"}:
        rendered_parts.append(outcome.report.markdown_report.rstrip())
    if args.output_format in {"json", "both"}:
        report_json = json.dumps(outcome.report.model_dump(mode="json"), indent=2)
        rendered_parts.append(report_json)

    output_text = "\n\n".join(rendered_parts) + "\n"
    if args.save_report is not None:
        args.save_report.parent.mkdir(parents=True, exist_ok=True)
        args.save_report.write_text(output_text, encoding="utf-8")
        print(f"Saved investigation report to {args.save_report}", file=sys.stderr)

    print(output_text)
    return 0


def _run_ingest_command(args: argparse.Namespace) -> int:
    from typing import cast

    from sentinel_ai.rag.ingestion.manager import (
        ALL_INGESTION_SOURCES,
        IngestionManager,
        IngestionOptions,
        IngestionSourceName,
    )
    from sentinel_ai.rag.qdrant_store import QdrantKnowledgeStore

    settings = load_settings()
    configure_logging(
        log_level=settings.sentinel_log_level,
        log_format=settings.sentinel_log_format,
        known_secrets=settings.iter_secret_values(),
        stream=sys.stderr,
    )

    if args.sources:
        requested = tuple(
            part.strip().lower() for part in str(args.sources).split(",") if part.strip()
        )
        invalid = [s for s in requested if s not in ALL_INGESTION_SOURCES]
        if invalid:
            print(
                f"Invalid ingestion source(s): {', '.join(invalid)}. "
                f"Allowed: {', '.join(ALL_INGESTION_SOURCES)}",
                file=sys.stderr,
            )
            return 2
        sources = cast(tuple[IngestionSourceName, ...], requested)
    else:
        sources = ALL_INGESTION_SOURCES

    cve_ids = (
        tuple(c.strip().upper() for c in str(args.cve_ids).split(",") if c.strip())
        if args.cve_ids
        else ()
    )

    options = IngestionOptions(
        sources=sources,
        live=bool(args.live),
        force=bool(args.force),
        recreate=bool(args.recreate),
        stix_file=args.stix_file,
        kev_file=args.kev_file,
        nvd_file=args.nvd_file,
        sigma_dir=args.sigma_dir,
        runbooks_dir=args.runbooks_dir,
        incidents_dir=args.incidents_dir,
        nvd_days=int(args.nvd_days),
        nvd_overlap_minutes=args.nvd_overlap_minutes,
        nvd_max_results=args.nvd_max_results,
        cve_ids=cve_ids,
    )

    with QdrantKnowledgeStore(settings) as store:
        manager = IngestionManager(store, settings=settings)
        summary = manager.run(options)
        manifest = store.load_manifest()

    print(json.dumps(summary.model_dump(mode="json"), indent=2))
    has_errors = any(bool(s.errors) for s in summary.stats)
    live_nvd_incomplete = (
        options.live
        and "nvd" in sources
        and manifest is not None
        and manifest.nvd_sync.last_attempt_status in {"failed", "interrupted", "truncated"}
    )
    return 1 if (has_errors or live_nvd_incomplete) else 0


async def _run_rag_search_command(args: argparse.Namespace) -> int:
    from sentinel_ai.domain.ports.retriever import MetadataFilter
    from sentinel_ai.rag.qdrant_store import create_knowledge_retriever

    settings = load_settings()
    configure_logging(
        log_level=settings.sentinel_log_level,
        log_format=settings.sentinel_log_format,
        known_secrets=settings.iter_secret_values(),
        stream=sys.stderr,
    )

    flt = MetadataFilter(
        source=args.source,
        document_type=args.document_type,
        external_ids=list(args.external_id or []),
        tactics=list(args.tactic or []),
        platforms=list(args.platform or []),
        mitre_techniques=list(args.mitre or []),
        category=args.category,
        is_kev=True if args.is_kev else None,
        min_cvss=args.min_cvss,
    )
    has_filters = any(
        (
            flt.source,
            flt.document_type,
            flt.external_ids,
            flt.tactics,
            flt.platforms,
            flt.mitre_techniques,
            flt.category,
            flt.is_kev is not None,
            flt.min_cvss is not None,
        )
    )

    with create_knowledge_retriever(settings) as retriever:
        chunks = await retriever.hybrid_search(
            collection=args.collection,
            query_text=args.query,
            filters=flt if has_filters else None,
            top_k=int(args.top_k),
        )

    print(json.dumps([c.model_dump(mode="json") for c in chunks], indent=2))
    return 0


async def _run_rag_eval_command(args: argparse.Namespace) -> int:
    from sentinel_ai.rag.evaluation import evaluate_retrieval
    from sentinel_ai.rag.ingestion.manager import IngestionManager, IngestionOptions
    from sentinel_ai.rag.models import ALL_KNOWLEDGE_COLLECTIONS
    from sentinel_ai.rag.qdrant_store import QdrantKnowledgeRetriever, QdrantKnowledgeStore

    settings = load_settings()
    configure_logging(
        log_level=settings.sentinel_log_level,
        log_format=settings.sentinel_log_format,
        known_secrets=settings.iter_secret_values(),
        stream=sys.stderr,
    )

    with QdrantKnowledgeStore(settings) as store:
        if args.auto_ingest and any(
            store.count_points(col) == 0 for col in ALL_KNOWLEDGE_COLLECTIONS
        ):
            auto_summary = IngestionManager(store, settings=settings).run(IngestionOptions())
            if any(bool(s.errors) for s in auto_summary.stats):
                print(
                    "Auto-ingestion reported errors; aborting rag-eval:\n"
                    + json.dumps(auto_summary.model_dump(mode="json"), indent=2),
                    file=sys.stderr,
                )
                return 1
        retriever = QdrantKnowledgeRetriever(store, owns_store=False)
        report = await evaluate_retrieval(
            retriever,
            dataset_path=args.dataset,
            top_k=int(args.top_k),
        )

    print(json.dumps(report.model_dump(mode="json"), indent=2))
    passed = (
        report.recall_at_5 >= float(args.min_recall)
        and report.mrr_at_5 >= float(args.min_mrr_at_5)
        and report.exact_id_hit_rate_at_3 >= float(args.min_exact_id_hit_at_3)
        and report.relevance_pass_rate >= float(args.min_relevance)
        and report.attribution_pass_rate >= 1.0
    )
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
