"""v1 SIEM alert normalizer adapters (Canonical, Elastic ECS, Microsoft Sentinel).

Splunk CIM adapter is explicitly deferred to v2 per confirmed architectural decisions.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any, Protocol, runtime_checkable

from sentinel_ai.domain.exceptions import DomainValidationError
from sentinel_ai.domain.schemas.alert import (
    CanonicalAlert,
    HostEntity,
    NetworkEntity,
    ProcessEntity,
    RawAlertEnvelope,
    SeverityLevel,
    SourceSystem,
    UserEntity,
)
from sentinel_ai.orchestration.normalizers.ioc_extractor import extract_iocs_and_cves
from sentinel_ai.security.ioc_validator import DEFAULT_INTERNAL_DOMAINS, classify_ip

MAX_TITLE_LEN = 300
MAX_DESCRIPTION_LEN = 8000

_SEVERITY_MAP: dict[str, SeverityLevel] = {
    "informational": "informational",
    "info": "informational",
    "low": "low",
    "medium": "medium",
    "med": "medium",
    "moderate": "medium",
    "high": "high",
    "critical": "critical",
    "crit": "critical",
    "severe": "critical",
}


def compute_payload_hash(payload: dict[str, Any]) -> str:
    """Compute canonical SHA-256 hash of raw alert JSON for deduplication."""
    canonical = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _normalize_severity(raw: Any) -> SeverityLevel:
    if isinstance(raw, int):
        if raw >= 80:
            return "critical"
        if raw >= 60:
            return "high"
        if raw >= 40:
            return "medium"
        if raw >= 20:
            return "low"
        return "informational"
    if isinstance(raw, str):
        return _SEVERITY_MAP.get(raw.strip().lower(), "unknown")
    return "unknown"


def _parse_timestamp(raw: Any, fallback: datetime) -> datetime:
    if isinstance(raw, datetime):
        return raw.astimezone(UTC) if raw.tzinfo else raw.replace(tzinfo=UTC)
    if isinstance(raw, str) and raw.strip():
        candidate = raw.strip().replace("Z", "+00:00")
        try:
            parsed = datetime.fromisoformat(candidate)
            return parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)
        except ValueError:
            pass
    return fallback.astimezone(UTC) if fallback.tzinfo else fallback.replace(tzinfo=UTC)


def _truncate_text(text: str, limit: int) -> tuple[str, bool]:
    if len(text) <= limit:
        return text, False
    return text[:limit], True


def _safe_int(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_str(value: Any) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _as_str_list(value: Any) -> list[str]:
    if isinstance(value, str) and value.strip():
        return [value.strip()]
    if isinstance(value, list):
        return [str(v).strip() for v in value if isinstance(v, str) and v.strip()]
    return []


@runtime_checkable
class AlertNormalizerAdapter(Protocol):
    """Protocol implemented by every v1 SIEM payload normalizer."""

    source_system: SourceSystem

    def normalize(
        self,
        envelope: RawAlertEnvelope,
        *,
        internal_domains: tuple[str, ...] = DEFAULT_INTERNAL_DOMAINS,
        max_public_iocs: int = 25,
    ) -> CanonicalAlert:
        """Transform a RawAlertEnvelope into a validated CanonicalAlert."""
        ...


class CanonicalAlertAdapter:
    """Adapter for native SentinelAI canonical JSON alert payloads."""

    source_system: SourceSystem = "canonical"

    def normalize(
        self,
        envelope: RawAlertEnvelope,
        *,
        internal_domains: tuple[str, ...] = DEFAULT_INTERNAL_DOMAINS,
        max_public_iocs: int = 25,
    ) -> CanonicalAlert:
        payload = envelope.payload
        title_raw = _as_str(payload.get("title"))
        if not title_raw:
            raise DomainValidationError("Canonical alert payload requires a non-empty 'title'")
        title, _ = _truncate_text(title_raw, MAX_TITLE_LEN)
        description, truncated = _truncate_text(
            _as_str(payload.get("description")) or "",
            MAX_DESCRIPTION_LEN,
        )

        host_raw = _as_dict(payload.get("host"))
        host = (
            HostEntity(
                hostname=_as_str(host_raw.get("hostname")),
                internal_ips=_as_str_list(host_raw.get("internal_ips")),
                os_family=_as_str(host_raw.get("os_family")),
                asset_id=_as_str(host_raw.get("asset_id")),
            )
            if host_raw
            else None
        )

        user_raw = _as_dict(payload.get("user"))
        user = (
            UserEntity(
                username=_as_str(user_raw.get("username")),
                email=_as_str(user_raw.get("email")),
                domain=_as_str(user_raw.get("domain")),
                is_privileged=(
                    user_raw["is_privileged"]
                    if isinstance(user_raw.get("is_privileged"), bool)
                    else None
                ),
            )
            if user_raw
            else None
        )

        proc_raw = _as_dict(payload.get("process"))
        process = (
            ProcessEntity(
                name=_as_str(proc_raw.get("name")),
                command_line=_as_str(proc_raw.get("command_line")),
                parent_name=_as_str(proc_raw.get("parent_name")),
                pid=_safe_int(proc_raw.get("pid")),
                sha256=_as_str(proc_raw.get("sha256")),
            )
            if proc_raw
            else None
        )

        net_raw = _as_dict(payload.get("network"))
        network = (
            NetworkEntity(
                src_ip=_as_str(net_raw.get("src_ip")),
                dst_ip=_as_str(net_raw.get("dst_ip")),
                dst_port=_safe_int(net_raw.get("dst_port")),
                protocol=_as_str(net_raw.get("protocol")),
                url=_as_str(net_raw.get("url")),
                domain=_as_str(net_raw.get("domain")),
                user_agent=_as_str(net_raw.get("user_agent")),
            )
            if net_raw
            else None
        )

        extracted = extract_iocs_and_cves(
            payload,
            internal_domains=internal_domains,
            max_public_iocs=max_public_iocs,
        )

        return CanonicalAlert(
            source_system=self.source_system,
            external_alert_id=envelope.external_alert_id,
            title=title,
            description=description,
            description_truncated=truncated,
            source_severity=_normalize_severity(payload.get("severity")),
            alert_timestamp=_parse_timestamp(payload.get("timestamp"), envelope.received_at),
            host=host,
            user=user,
            process=process,
            network=network,
            extracted_iocs=extracted.iocs,
            extracted_cves=extracted.cves,
            ioc_overflow_count=extracted.ioc_overflow_count,
            raw_payload_hash=compute_payload_hash(payload),
        )


class ElasticECSAdapter:
    """Adapter for Elastic Common Schema (ECS) security alert payloads."""

    source_system: SourceSystem = "elastic_ecs"

    def normalize(
        self,
        envelope: RawAlertEnvelope,
        *,
        internal_domains: tuple[str, ...] = DEFAULT_INTERNAL_DOMAINS,
        max_public_iocs: int = 25,
    ) -> CanonicalAlert:
        payload = envelope.payload
        rule = _as_dict(payload.get("rule"))
        event = _as_dict(payload.get("event"))

        title_raw = (
            _as_str(rule.get("name"))
            or _as_str(payload.get("signal.rule.name"))
            or _as_str(event.get("reason"))
            or _as_str(payload.get("message"))
        )
        if not title_raw:
            raise DomainValidationError("Elastic ECS alert payload requires rule.name or message")
        title, _ = _truncate_text(title_raw, MAX_TITLE_LEN)
        description, truncated = _truncate_text(
            _as_str(rule.get("description")) or _as_str(payload.get("message")) or "",
            MAX_DESCRIPTION_LEN,
        )

        severity = _normalize_severity(
            rule.get("severity") or event.get("severity") or payload.get("kibana.alert.severity")
        )
        timestamp = _parse_timestamp(
            payload.get("@timestamp") or event.get("created"),
            envelope.received_at,
        )

        host_raw = _as_dict(payload.get("host"))
        host_os = _as_dict(host_raw.get("os"))
        host_ips = [ip for ip in _as_str_list(host_raw.get("ip")) if classify_ip(ip) == "internal"]
        host = (
            HostEntity(
                hostname=_as_str(host_raw.get("name") or host_raw.get("hostname")),
                internal_ips=host_ips,
                os_family=_as_str(host_os.get("family") or host_os.get("platform")),
                asset_id=_as_str(host_raw.get("id")),
            )
            if host_raw
            else None
        )

        user_raw = _as_dict(payload.get("user"))
        user = (
            UserEntity(
                username=_as_str(user_raw.get("name")),
                email=_as_str(user_raw.get("email")),
                domain=_as_str(user_raw.get("domain")),
            )
            if user_raw
            else None
        )

        proc_raw = _as_dict(payload.get("process"))
        proc_parent = _as_dict(proc_raw.get("parent"))
        proc_hash = _as_dict(proc_raw.get("hash"))
        process = (
            ProcessEntity(
                name=_as_str(proc_raw.get("name")),
                command_line=_as_str(proc_raw.get("command_line")),
                parent_name=_as_str(proc_parent.get("name")),
                pid=_safe_int(proc_raw.get("pid")),
                sha256=_as_str(proc_hash.get("sha256")),
            )
            if proc_raw
            else None
        )

        src = _as_dict(payload.get("source"))
        dst = _as_dict(payload.get("destination"))
        url_obj = _as_dict(payload.get("url"))
        ua_obj = _as_dict(payload.get("user_agent"))
        net_obj = _as_dict(payload.get("network"))
        has_net = any((src, dst, url_obj, ua_obj, net_obj))
        network = (
            NetworkEntity(
                src_ip=_as_str(src.get("ip")),
                dst_ip=_as_str(dst.get("ip")),
                dst_port=_safe_int(dst.get("port")),
                protocol=_as_str(net_obj.get("transport") or net_obj.get("protocol")),
                url=_as_str(url_obj.get("full") or url_obj.get("original")),
                domain=_as_str(dst.get("domain") or url_obj.get("domain")),
                user_agent=_as_str(ua_obj.get("original")),
            )
            if has_net
            else None
        )

        extracted = extract_iocs_and_cves(
            payload,
            internal_domains=internal_domains,
            max_public_iocs=max_public_iocs,
        )

        return CanonicalAlert(
            source_system=self.source_system,
            external_alert_id=envelope.external_alert_id,
            title=title,
            description=description,
            description_truncated=truncated,
            source_severity=severity,
            alert_timestamp=timestamp,
            host=host,
            user=user,
            process=process,
            network=network,
            extracted_iocs=extracted.iocs,
            extracted_cves=extracted.cves,
            ioc_overflow_count=extracted.ioc_overflow_count,
            raw_payload_hash=compute_payload_hash(payload),
        )


class MicrosoftSentinelAdapter:
    """Adapter for Microsoft Sentinel alert/incident JSON payloads."""

    source_system: SourceSystem = "ms_sentinel"

    def normalize(
        self,
        envelope: RawAlertEnvelope,
        *,
        internal_domains: tuple[str, ...] = DEFAULT_INTERNAL_DOMAINS,
        max_public_iocs: int = 25,
    ) -> CanonicalAlert:
        payload = envelope.payload
        props = _as_dict(payload.get("properties")) or payload

        title_raw = _as_str(props.get("AlertDisplayName") or props.get("title"))
        if not title_raw:
            raise DomainValidationError(
                "Microsoft Sentinel payload requires 'AlertDisplayName' or 'title'"
            )
        title, _ = _truncate_text(title_raw, MAX_TITLE_LEN)
        description, truncated = _truncate_text(
            _as_str(props.get("Description") or props.get("description")) or "",
            MAX_DESCRIPTION_LEN,
        )

        severity = _normalize_severity(props.get("Severity") or props.get("severity"))
        timestamp = _parse_timestamp(
            props.get("TimeGenerated") or props.get("StartTimeUtc") or props.get("createdTimeUtc"),
            envelope.received_at,
        )

        entities_raw = props.get("Entities")
        entities: list[dict[str, Any]] = (
            [e for e in entities_raw if isinstance(e, dict)]
            if isinstance(entities_raw, list)
            else []
        )

        host: HostEntity | None = None
        user: UserEntity | None = None
        process: ProcessEntity | None = None
        internal_ips: list[str] = []
        public_ips: list[str] = []
        observed_url: str | None = None

        for ent in entities:
            ent_type = (_as_str(ent.get("Type") or ent.get("kind")) or "").lower()
            if ent_type == "host" and host is None:
                hostname = _as_str(ent.get("HostName") or ent.get("DnsDomain"))
                host = HostEntity(
                    hostname=hostname,
                    os_family=_as_str(ent.get("OSFamily")),
                    asset_id=_as_str(ent.get("AzureID") or ent.get("NetBiosName")),
                )
            elif ent_type == "account" and user is None:
                uname = _as_str(ent.get("Name"))
                upn = _as_str(ent.get("UPNSuffix"))
                email = f"{uname}@{upn}" if uname and upn else _as_str(ent.get("Email"))
                user = UserEntity(
                    username=uname,
                    email=email,
                    domain=_as_str(ent.get("NTDomain")) or upn,
                )
            elif ent_type == "process" and process is None:
                img = _as_dict(ent.get("ImageFile"))
                process = ProcessEntity(
                    name=_as_str(img.get("Name") or ent.get("ProcessName")),
                    command_line=_as_str(ent.get("CommandLine")),
                    pid=_safe_int(ent.get("ProcessId")),
                )
            elif ent_type == "ip":
                addr = _as_str(ent.get("Address"))
                if addr:
                    ip_scope = classify_ip(addr)
                    if ip_scope == "internal":
                        internal_ips.append(addr)
                    elif ip_scope == "public":
                        public_ips.append(addr)
            elif ent_type == "url" and observed_url is None:
                observed_url = _as_str(ent.get("Url"))

        if host is not None and internal_ips:
            host = host.model_copy(update={"internal_ips": internal_ips})
        elif host is None and internal_ips:
            host = HostEntity(internal_ips=internal_ips)

        network: NetworkEntity | None = None
        if internal_ips or public_ips or observed_url:
            network = NetworkEntity(
                src_ip=internal_ips[0] if internal_ips else None,
                dst_ip=public_ips[0] if public_ips else None,
                url=observed_url,
            )

        extracted = extract_iocs_and_cves(
            payload,
            internal_domains=internal_domains,
            max_public_iocs=max_public_iocs,
        )

        return CanonicalAlert(
            source_system=self.source_system,
            external_alert_id=envelope.external_alert_id,
            title=title,
            description=description,
            description_truncated=truncated,
            source_severity=severity,
            alert_timestamp=timestamp,
            host=host,
            user=user,
            process=process,
            network=network,
            extracted_iocs=extracted.iocs,
            extracted_cves=extracted.cves,
            ioc_overflow_count=extracted.ioc_overflow_count,
            raw_payload_hash=compute_payload_hash(payload),
        )
