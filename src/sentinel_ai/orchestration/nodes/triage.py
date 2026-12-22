"""Stage 1 Triage node: deterministic allowlist/conflict guard + optional Fast-LLM triage."""

from __future__ import annotations

import ntpath
import re
from collections.abc import Awaitable, Callable

from sentinel_ai.config.logging import get_logger
from sentinel_ai.domain.exceptions import LLMBudgetExceededError, LLMProviderUnavailableError
from sentinel_ai.domain.schemas.alert import CanonicalAlert
from sentinel_ai.domain.schemas.investigation import (
    AllowlistConflict,
    EvidenceItem,
    InvestigationPlan,
    InvestigationScope,
    InvestigationSeverity,
    TriageOutput,
)
from sentinel_ai.domain.schemas.mcp import AllowlistMatch
from sentinel_ai.orchestration.prompts import build_triage_prompts
from sentinel_ai.orchestration.state import InvestigationRuntime, InvestigationState
from sentinel_ai.persistence.bootstrap import (
    AllowlistRules,
    evaluate_allowlist,
    load_allowlist_rules,
)
from sentinel_ai.security.prompt_guard import detect_prompt_injection

logger = get_logger(__name__)

# Deterministic privileged account rules (exact built-ins + explicit admin prefixes)
_PRIVILEGED_EXACT_USERNAMES: frozenset[str] = frozenset(
    {
        "administrator",
        "root",
        "system",
        "nt authority\\system",
        "krbtgt",
        "domain admin",
    }
)
_PRIVILEGED_PREFIX_RE = re.compile(r"^(?:da_|adm_|admin_|secadmin)[a-z0-9._-]*$", re.IGNORECASE)

# Concrete structural command-line rules (no vague keyword-only checks)
_SUSPICIOUS_CMDLINE_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "cmdline_powershell_encoded_or_hidden",
        "PowerShell executed with encoded command payload or hidden window style flags.",
        re.compile(
            r"(?i)\b(?:powershell|pwsh)(?:\.exe)?\b.*"
            r"(?:\s-(?:e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{6,}"
            r"|\s-(?:w|windowstyle)\s+hidden\b)"
        ),
    ),
    (
        "cmdline_download_cradle",
        "Command line contains a remote download-and-execute cradle pattern.",
        re.compile(
            r"(?i)(?:\b(?:invoke-webrequest|iwr|invoke-expression|iex)\b.*https?://"
            r"|\b(?:downloadstring|downloadfile)\s*\("
            r"|\bbitsadmin(?:\.exe)?\s+/transfer\b"
            r"|\bcertutil(?:\.exe)?\s+-urlcache\b"
            r"|\b(?:curl|wget)\s+https?://\S+\s*\|\s*(?:sh|bash|pwsh|powershell)\b)"
        ),
    ),
    (
        "cmdline_credential_dumping_tool",
        "Command line invokes known credential-harvesting or LSASS dumping syntax.",
        re.compile(
            r"(?i)(?:\brubeus(?:\.exe)?\s+(?:kerberoast|asreproast|dump|ptt|asktgt)\b"
            r"|\bmimikatz(?:\.exe)?\b.*\b(?:sekurlsa|lsadump)\b"
            r"|\bprocdump(?:\.exe)?\b.*\blsass\b"
            r"|\bcomsvcs\.dll[, ]+minidump\b"
            r"|\bntdsutil(?:\.exe)?\b.*\bifm\b)"
        ),
    ),
)

# Explicit suspicious (parent_basename, child_basename) process lineage pairs
_OFFICE_PARENTS: frozenset[str] = frozenset(
    {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "acrord32.exe", "msaccess.exe"}
)
_SCRIPT_SHELL_CHILDREN: frozenset[str] = frozenset(
    {
        "powershell.exe",
        "pwsh.exe",
        "pwsh",
        "cmd.exe",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
        "rundll32.exe",
        "regsvr32.exe",
    }
)
_WEB_SERVER_PARENTS: frozenset[str] = frozenset(
    {"w3wp.exe", "httpd", "nginx", "apache2", "tomcat", "java.exe"}
)
_INTERACTIVE_SHELL_CHILDREN: frozenset[str] = frozenset(
    {"cmd.exe", "powershell.exe", "pwsh.exe", "pwsh", "sh", "bash"}
)


def _basename(proc_name: str | None) -> str:
    if not proc_name:
        return ""
    cleaned = proc_name.strip().replace("/", "\\")
    return ntpath.basename(cleaned).lower()


def _is_ioc_allowlisted(value: str, rules: AllowlistRules) -> bool:
    normalized = value.strip().lower().rstrip(".")
    if normalized in rules.benign_ips:
        return True
    for benign_domain in rules.benign_domains:
        if normalized == benign_domain or normalized.endswith(f".{benign_domain}"):
            return True
    return False


def detect_allowlist_conflicts(
    alert: CanonicalAlert,
    *,
    allowlist_rules: AllowlistRules,
    prompt_injection_rules: list[str],
) -> list[AllowlistConflict]:
    """Deterministically detect concrete high-risk indicators that override allowlist closure."""
    conflicts: list[AllowlistConflict] = []

    if alert.source_severity in {"high", "critical"}:
        conflicts.append(
            AllowlistConflict(
                rule_id="high_source_severity",
                reason=f"Source SIEM severity is '{alert.source_severity}'.",
                field_source="source_severity",
            )
        )

    if prompt_injection_rules:
        conflicts.append(
            AllowlistConflict(
                rule_id="prompt_injection_detected",
                reason=(
                    "Untrusted alert fields matched prompt-injection telemetry rules: "
                    + ", ".join(sorted(set(prompt_injection_rules)))
                ),
                field_source="alert_text",
            )
        )

    if alert.user is not None:
        username_clean = (alert.user.username or "").strip().lower()
        if alert.user.is_privileged is True:
            conflicts.append(
                AllowlistConflict(
                    rule_id="privileged_account_flag",
                    reason=(
                        "Alert involves an account explicitly flagged as privileged "
                        "(is_privileged=true)."
                    ),
                    field_source="user.is_privileged",
                )
            )
        elif username_clean in _PRIVILEGED_EXACT_USERNAMES or (
            username_clean and _PRIVILEGED_PREFIX_RE.match(username_clean)
        ):
            conflicts.append(
                AllowlistConflict(
                    rule_id="privileged_account_principal",
                    reason=(
                        "Alert involves a privileged built-in or administrative account pattern."
                    ),
                    field_source="user.username",
                )
            )

    if alert.process is not None:
        cmdline = alert.process.command_line or ""
        for rule_id, reason, pattern in _SUSPICIOUS_CMDLINE_RULES:
            if cmdline and pattern.search(cmdline):
                conflicts.append(
                    AllowlistConflict(
                        rule_id=rule_id,
                        reason=reason,
                        field_source="process.command_line",
                    )
                )

        parent = _basename(alert.process.parent_name)
        child = _basename(alert.process.name)
        if parent in _OFFICE_PARENTS and child in _SCRIPT_SHELL_CHILDREN:
            conflicts.append(
                AllowlistConflict(
                    rule_id="suspicious_parent_child_office_shell",
                    reason=(
                        f"Office/document parent process '{parent}' spawned script/shell "
                        f"child process '{child}'."
                    ),
                    field_source="process.parent_name->process.name",
                )
            )
        elif parent in _WEB_SERVER_PARENTS and child in _INTERACTIVE_SHELL_CHILDREN:
            conflicts.append(
                AllowlistConflict(
                    rule_id="suspicious_parent_child_web_shell",
                    reason=(
                        f"Web/application server parent '{parent}' spawned shell child '{child}'."
                    ),
                    field_source="process.parent_name->process.name",
                )
            )

    unallowlisted_public = [
        ioc
        for ioc in alert.extracted_iocs
        if ioc.scope == "public" and not _is_ioc_allowlisted(ioc.value, allowlist_rules)
    ]
    if unallowlisted_public:
        sample_ids = ", ".join(sorted(ioc.ioc_id for ioc in unallowlisted_public)[:5])
        conflicts.append(
            AllowlistConflict(
                rule_id="unallowlisted_public_ioc",
                reason=(
                    f"Alert contains {len(unallowlisted_public)} public IOC(s) not covered "
                    f"by allowlists ({sample_ids})."
                ),
                field_source="extracted_iocs",
            )
        )

    return conflicts


def _map_source_severity(source_severity: str) -> InvestigationSeverity:
    if source_severity in {"low", "medium", "high", "critical"}:
        return source_severity  # type: ignore[return-value]
    return "medium"


def _build_alert_evidence_items(
    alert: CanonicalAlert,
    runtime: InvestigationRuntime,
) -> list[EvidenceItem]:
    """Create deterministically keyed, secret-scrubbed EvidenceItems from CanonicalAlert."""
    items: list[EvidenceItem] = []

    def _redact(text: str) -> str:
        return str(
            runtime.redactor.redact_text(text, redaction_map=runtime.redaction_map).redacted
        )

    summary_text = _redact(
        f"Alert '{alert.title}' (source={alert.source_system}, "
        f"external_id={alert.external_alert_id}, "
        f"source_severity={alert.source_severity}): {alert.description[:600]}"
    )
    items.append(
        EvidenceItem(
            evidence_id="ev_alert_summary",
            category="alert",
            source=f"alert:{alert.source_system}",
            summary=summary_text,
            observed_at=alert.alert_timestamp,
        )
    )

    if alert.host is not None:
        host_parts = []
        if alert.host.hostname:
            host_parts.append(f"hostname={alert.host.hostname}")
        if alert.host.internal_ips:
            host_parts.append(f"internal_ips={','.join(alert.host.internal_ips)}")
        if alert.host.os_family:
            host_parts.append(f"os={alert.host.os_family}")
        if host_parts:
            items.append(
                EvidenceItem(
                    evidence_id="ev_alert_host",
                    category="alert",
                    source=f"alert:{alert.source_system}",
                    summary=_redact("Host telemetry: " + "; ".join(host_parts)),
                    observed_at=alert.alert_timestamp,
                )
            )

    if alert.user is not None and (alert.user.username or alert.user.email):
        user_parts = []
        if alert.user.username:
            user_parts.append(f"username={alert.user.username}")
        if alert.user.email:
            user_parts.append(f"email={alert.user.email}")
        if alert.user.is_privileged is not None:
            user_parts.append(f"is_privileged={alert.user.is_privileged}")
        items.append(
            EvidenceItem(
                evidence_id="ev_alert_user",
                category="alert",
                source=f"alert:{alert.source_system}",
                summary=_redact("User telemetry: " + "; ".join(user_parts)),
                observed_at=alert.alert_timestamp,
            )
        )

    if alert.process is not None and (
        alert.process.name or alert.process.command_line or alert.process.parent_name
    ):
        proc_parts = []
        if alert.process.parent_name:
            proc_parts.append(f"parent={alert.process.parent_name}")
        if alert.process.name:
            proc_parts.append(f"process={alert.process.name}")
        if alert.process.pid is not None:
            proc_parts.append(f"pid={alert.process.pid}")
        if alert.process.command_line:
            proc_parts.append(f"cmdline={alert.process.command_line[:400]}")
        if alert.process.sha256:
            proc_parts.append(f"sha256={alert.process.sha256}")
        items.append(
            EvidenceItem(
                evidence_id="ev_alert_process",
                category="alert",
                source=f"alert:{alert.source_system}",
                summary=_redact("Process telemetry: " + "; ".join(proc_parts)),
                observed_at=alert.alert_timestamp,
            )
        )

    if alert.network is not None and any(
        (alert.network.src_ip, alert.network.dst_ip, alert.network.domain, alert.network.url)
    ):
        net_parts = []
        if alert.network.src_ip:
            net_parts.append(f"src_ip={alert.network.src_ip}")
        if alert.network.dst_ip:
            net_parts.append(f"dst_ip={alert.network.dst_ip}")
        if alert.network.dst_port is not None:
            net_parts.append(f"dst_port={alert.network.dst_port}")
        if alert.network.domain:
            net_parts.append(f"domain={alert.network.domain}")
        if alert.network.url:
            net_parts.append(f"url={alert.network.url}")
        items.append(
            EvidenceItem(
                evidence_id="ev_alert_network",
                category="alert",
                source=f"alert:{alert.source_system}",
                summary=_redact("Network telemetry: " + "; ".join(net_parts)),
                observed_at=alert.alert_timestamp,
            )
        )

    if alert.extracted_cves:
        items.append(
            EvidenceItem(
                evidence_id="ev_alert_cves",
                category="alert",
                source=f"alert:{alert.source_system}",
                summary=(
                    "CVE identifier(s) referenced in alert metadata (unenriched; CVE/KEV "
                    "correlation deferred to Phase 4): "
                    + ", ".join(sorted(set(alert.extracted_cves)))
                ),
                observed_at=alert.alert_timestamp,
            )
        )

    return items


def make_triage_node(
    runtime: InvestigationRuntime,
) -> Callable[[InvestigationState], Awaitable[InvestigationState]]:
    """Build the Stage 1 Triage node closure bound to InvestigationRuntime."""

    async def triage_node(state: InvestigationState) -> InvestigationState:
        alert = state["canonical_alert"]
        logger.info(
            "stage_started",
            stage="triage",
            source_system=alert.source_system,
            external_alert_id=alert.external_alert_id,
        )

        # 1. Prompt-injection telemetry scan (never blocks triage)
        untrusted_chunks = [alert.title, alert.description]
        if alert.process and alert.process.command_line:
            untrusted_chunks.append(alert.process.command_line)
        if alert.network and alert.network.user_agent:
            untrusted_chunks.append(alert.network.user_agent)
        scan = detect_prompt_injection("\n".join(untrusted_chunks))
        injection_rules = list(scan.matched_rules)
        warnings: list[str] = []
        if scan.detected:
            logger.warning(
                "injection_attempt_detected",
                stage="triage",
                risk_level=scan.risk_level,
                matched_rules=injection_rules,
            )
            warnings.append(
                "Prompt-injection telemetry triggered in untrusted alert fields "
                f"(risk={scan.risk_level}, rules={', '.join(injection_rules)})."
            )

        # 2. Build secret-scrubbed alert evidence items
        evidence_items = _build_alert_evidence_items(alert, runtime)

        # 3. Deterministic allowlist & high-risk conflict evaluation
        allowlist_rules = load_allowlist_rules(runtime.allowlists_path)
        candidate_iocs = [ioc.value for ioc in alert.extracted_iocs]
        if alert.host:
            candidate_iocs.extend(alert.host.internal_ips)
            if alert.host.hostname:
                candidate_iocs.append(alert.host.hostname)
        matches = evaluate_allowlist(
            allowlist_rules,
            iocs=candidate_iocs,
            alert_titles=[alert.title],
        )
        allowlist_match: AllowlistMatch | None = matches[0] if matches else None
        allowlist_conflicts = detect_allowlist_conflicts(
            alert,
            allowlist_rules=allowlist_rules,
            prompt_injection_rules=injection_rules,
        )

        if allowlist_match is not None:
            evidence_items.append(
                EvidenceItem(
                    evidence_id="ev_allowlist_match",
                    category="allowlist",
                    source="allowlists_seed.yml",
                    summary=(
                        f"Matched allowlist rule '{allowlist_match.rule_name}': "
                        f"{allowlist_match.reason or 'allowlisted'}."
                    ),
                )
            )

        # Deterministic safe allowlist fast-path close (ZERO LLM calls, ZERO conflicts)
        if allowlist_match is not None and not allowlist_conflicts:
            rationale = (
                f"Deterministic allowlist match ({allowlist_match.rule_name}: "
                f"{allowlist_match.reason}) with zero conflicting high-risk indicators."
            )
            triage_output = TriageOutput(
                alert_category="benign_activity",
                initial_severity="low",
                false_positive_likelihood=0.98,
                fast_path_close=True,
                investigation_scope="fast_path_close",
                target_ioc_ids=[],
                enrichment_steps=[],
                investigation_hypotheses=[
                    "Alert matches an authorized deterministic allowlist rule with no "
                    "high-risk conflicts."
                ],
                rationale=rationale[:500],
            )
            plan = InvestigationPlan(
                scope="fast_path_close",
                target_ioc_ids=[],
                soc_lookup_targets=[],
                enrichment_steps=[],
                rationale=rationale[:500],
            )
            logger.info(
                "stage_completed",
                stage="triage",
                fast_path_close=True,
                allowlist_rule=allowlist_match.rule_name,
                llm_calls=0,
            )
            return {
                "status": "running",
                "allowlist_match": allowlist_match,
                "allowlist_conflicts": [],
                "prompt_injection_detected": scan.detected,
                "prompt_injection_rules": injection_rules,
                "triage_result": triage_output,
                "investigation_plan": plan,
                "evidence_items": evidence_items,
                "warnings": warnings,
            }

        if allowlist_match is not None and allowlist_conflicts:
            conflict_summary = "; ".join(
                f"{c.rule_id} ({c.reason})" for c in allowlist_conflicts
            )
            warnings.append(
                f"Allowlist rule '{allowlist_match.rule_name}' matched, but automatic "
                f"fast-path closure was blocked due to conflicting high-risk indicators: "
                f"{conflict_summary}"
            )
            for conflict in allowlist_conflicts:
                evidence_items.append(
                    EvidenceItem(
                        evidence_id=f"ev_allowlist_conflict_{conflict.rule_id}",
                        category="allowlist",
                        source="deterministic_conflict_guard",
                        summary=(
                            f"Allowlist conflict [{conflict.rule_id}] on {conflict.field_source}: "
                            f"{conflict.reason}"
                        ),
                    )
                )

        # 4. Scope eligible public IOCs (sorted, capped) & SOC lookup anchors
        max_iocs = runtime.settings.sentinel_max_iocs_per_alert
        public_iocs = sorted(
            (ioc for ioc in alert.extracted_iocs if ioc.scope == "public"),
            key=lambda item: item.ioc_id,
        )[:max_iocs]
        valid_public_ioc_ids = [ioc.ioc_id for ioc in public_iocs]

        soc_targets: list[str] = []
        if alert.host and alert.host.hostname:
            soc_targets.append("host_asset_and_history")
        if alert.user and alert.user.username:
            soc_targets.append("user_alert_history")
        if valid_public_ioc_ids:
            soc_targets.append("ioc_related_alerts")
        if not soc_targets:
            soc_targets.append("alert_id_context")

        # 5. Stage 1b: Fast LLM triage reasoning
        sys_prompt, usr_prompt = build_triage_prompts(
            alert=alert,
            redactor=runtime.redactor,
            redaction_map=runtime.redaction_map,
            allowlist_match=allowlist_match,
            allowlist_conflicts=allowlist_conflicts,
            prompt_injection_detected=scan.detected,
        )

        budget_delta = None
        try:
            call_res = await runtime.llm_runner.invoke_structured(
                tier="fast",
                schema=TriageOutput,
                system_prompt=sys_prompt,
                user_prompt=usr_prompt,
                stage="triage",
                budget_tracker=runtime.budget_tracker,
            )
            triage_output = call_res.parsed
            budget_delta = call_res.usage_delta
            if call_res.used_fallback:
                warnings.append(
                    f"Triage used fallback LLM ({call_res.provider}/{call_res.model})."
                )
        except (LLMProviderUnavailableError, LLMBudgetExceededError) as exc:
            warnings.append(
                f"Fast-LLM triage degraded ({exc.error_code}); continuing with deterministic "
                "investigation plan."
            )
            triage_output = TriageOutput(
                alert_category="other",
                initial_severity=_map_source_severity(alert.source_severity),
                false_positive_likelihood=0.25,
                fast_path_close=False,
                investigation_scope="standard",
                target_ioc_ids=valid_public_ioc_ids,
                enrichment_steps=[
                    "Enrich public IOCs via sentinel-threat-intel MCP",
                    "Query internal asset and alert history via sentinel-soc-context MCP",
                ],
                investigation_hypotheses=[
                    "LLM triage unavailable; full deterministic enrichment required to "
                    "assess alert."
                ],
                rationale="Deterministic fallback triage plan after Fast-LLM unavailability.",
            )

        # 6. Deterministic guard over fast_path_close & target IOCs
        safe_fast_path = (
            triage_output.fast_path_close
            and triage_output.false_positive_likelihood >= 0.90
            and triage_output.initial_severity == "low"
            and not allowlist_conflicts
        )
        if triage_output.fast_path_close and not safe_fast_path:
            warnings.append(
                "Fast-path closure requested by triage LLM was overridden by deterministic "
                "high-risk safety guard; proceeding with parallel enrichment."
            )

        valid_id_set = set(valid_public_ioc_ids)
        chosen_ioc_ids = sorted(
            {ioc_id for ioc_id in triage_output.target_ioc_ids if ioc_id in valid_id_set}
        )
        if not safe_fast_path and not chosen_ioc_ids and valid_public_ioc_ids:
            chosen_ioc_ids = list(valid_public_ioc_ids)

        effective_scope: InvestigationScope = (
            "fast_path_close"
            if safe_fast_path
            else ("deep" if triage_output.initial_severity in {"high", "critical"} else "standard")
        )
        enrichment_steps = list(triage_output.enrichment_steps)
        if not safe_fast_path and not enrichment_steps:
            if chosen_ioc_ids:
                enrichment_steps.append(
                    f"Enrich {len(chosen_ioc_ids)} public IOC(s) via sentinel-threat-intel MCP"
                )
            enrichment_steps.append(
                "Gather internal SOC asset and alert history via sentinel-soc-context MCP"
            )

        triage_output = triage_output.model_copy(
            update={
                "fast_path_close": safe_fast_path,
                "investigation_scope": effective_scope,
                "target_ioc_ids": [] if safe_fast_path else chosen_ioc_ids,
                "enrichment_steps": [] if safe_fast_path else enrichment_steps,
            }
        )
        plan = InvestigationPlan(
            scope=effective_scope,
            target_ioc_ids=list(triage_output.target_ioc_ids),
            soc_lookup_targets=[] if safe_fast_path else soc_targets,
            enrichment_steps=list(triage_output.enrichment_steps),
            rationale=triage_output.rationale,
        )

        logger.info(
            "stage_completed",
            stage="triage",
            fast_path_close=safe_fast_path,
            scope=effective_scope,
            target_ioc_count=len(plan.target_ioc_ids),
            allowlist_conflicts=len(allowlist_conflicts),
        )

        update: InvestigationState = {
            "status": "running",
            "allowlist_match": allowlist_match,
            "allowlist_conflicts": allowlist_conflicts,
            "prompt_injection_detected": scan.detected,
            "prompt_injection_rules": injection_rules,
            "triage_result": triage_output,
            "investigation_plan": plan,
            "evidence_items": evidence_items,
            "warnings": warnings,
        }
        if budget_delta is not None:
            # Strict incremental delta for THIS node only
            update["budget_usage"] = budget_delta
        return update

    return triage_node
