"""Ingestors for Prowler v5 OCSF v1.3.0 and native CloudScanner JSON outputs."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Literal, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, field_validator

SeverityLevel = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
StatusValue = Literal["FAIL", "PASS", "MANUAL"]

_SEVERITY_STR_MAP: Dict[str, SeverityLevel] = {
    "CRITICAL": "CRITICAL",
    "FATAL": "CRITICAL",
    "HIGH": "HIGH",
    "MEDIUM": "MEDIUM",
    "MODERATE": "MEDIUM",
    "LOW": "LOW",
    "INFO": "INFO",
    "INFORMATIONAL": "INFO",
    "UNKNOWN": "INFO",
    "OTHER": "INFO",
}

_SEVERITY_ID_MAP: Dict[int, SeverityLevel] = {
    0: "INFO",
    1: "INFO",
    2: "LOW",
    3: "MEDIUM",
    4: "HIGH",
    5: "CRITICAL",
    6: "CRITICAL",
    99: "INFO",
}

_STATUS_STR_MAP: Dict[str, StatusValue] = {
    "FAIL": "FAIL",
    "FAILED": "FAIL",
    "NEW": "FAIL",
    "OPEN": "FAIL",
    "IN_PROGRESS": "FAIL",
    "IN PROGRESS": "FAIL",
    "PASS": "PASS",
    "PASSED": "PASS",
    "RESOLVED": "PASS",
    "CLOSED": "PASS",
    "OK": "PASS",
    "MANUAL": "MANUAL",
    "WARNING": "MANUAL",
    "WARN": "MANUAL",
    "SKIPPED": "MANUAL",
    "SUPPRESSED": "MANUAL",
    "NOT_APPLICABLE": "MANUAL",
    "NOT APPLICABLE": "MANUAL",
    "OTHER": "MANUAL",
    "UNKNOWN": "MANUAL",
}

_PROVIDER_ALIASES: Dict[str, str] = {
    "aws": "aws",
    "amazon": "aws",
    "amazon web services": "aws",
    "azure": "azure",
    "microsoft azure": "azure",
    "gcp": "gcp",
    "google": "gcp",
    "google cloud": "gcp",
    "google cloud platform": "gcp",
    "linux": "linux",
    "vps": "linux",
    "ubuntu": "linux",
    "debian": "linux",
}


class UnifiedFinding(BaseModel):
    """Normalized finding schema shared across ingestors, engines, and reporting."""

    model_config = ConfigDict(extra="ignore", str_strip_whitespace=True)

    finding_id: str = Field(..., min_length=1)
    provider: str = Field(..., min_length=1)
    check_id: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    severity: SeverityLevel = "INFO"
    status: StatusValue = "FAIL"
    resource_id: str = Field(..., min_length=1)
    resource_arn: Optional[str] = None
    region: Optional[str] = None
    account_id: Optional[str] = None
    compliance_tags: List[str] = Field(default_factory=list)
    remediation_text: str = ""
    source_tool: str = "prowler_ocsf"
    raw_metadata: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("provider", mode="before")
    @classmethod
    def _normalize_provider(cls, value: Any) -> str:
        raw = str(value or "unknown").strip().lower()
        return _PROVIDER_ALIASES.get(raw, raw or "unknown")

    @field_validator("severity", mode="before")
    @classmethod
    def _normalize_severity(cls, value: Any) -> SeverityLevel:
        if isinstance(value, bool):
            return "INFO"
        if isinstance(value, int):
            return _SEVERITY_ID_MAP.get(value, "INFO")
        raw = str(value or "INFO").strip().upper()
        if raw.isdigit():
            return _SEVERITY_ID_MAP.get(int(raw), "INFO")
        return _SEVERITY_STR_MAP.get(raw, "INFO")

    @field_validator("status", mode="before")
    @classmethod
    def _normalize_status(cls, value: Any) -> StatusValue:
        raw = str(value or "FAIL").strip().upper()
        return _STATUS_STR_MAP.get(raw, "MANUAL")

    @field_validator("compliance_tags", mode="before")
    @classmethod
    def _normalize_compliance_tags(cls, value: Any) -> List[str]:
        if not value:
            return []
        if isinstance(value, str):
            items = [value]
        elif isinstance(value, Iterable):
            items = [str(item).strip() for item in value if str(item).strip()]
        else:
            return []
        return sorted(set(items))


def _looks_like_resource_path(value: Optional[str]) -> bool:
    if not value:
        return False
    return (
        value.startswith("arn:")
        or value.startswith("/subscriptions/")
        or value.startswith("projects/")
        or value.startswith("//")
    )


def _stable_finding_id(prefix: str, *parts: Optional[str]) -> str:
    joined = "|".join(str(p or "") for p in parts)
    digest = hashlib.sha256(joined.encode("utf-8")).hexdigest()[:12]
    return f"{prefix}-{digest}"


def _extract_check_id(record: Dict[str, Any]) -> str:
    metadata = record.get("metadata") or {}
    unmapped = record.get("unmapped") or {}
    finding_info = record.get("finding_info") or {}

    if metadata.get("event_code"):
        return str(metadata["event_code"]).strip()
    if unmapped.get("check_id"):
        return str(unmapped["check_id"]).strip()

    types = finding_info.get("types") or []
    if isinstance(types, list):
        for candidate in types:
            text = str(candidate or "").strip()
            if text and text.lower() not in {"detection", "software and configuration checks"}:
                return text

    uid = str(finding_info.get("uid") or "").strip()
    if uid.startswith("prowler-"):
        segments = uid.split("-")
        if len(segments) >= 3 and segments[2]:
            return segments[2]
    return uid or "unknown_check"


def _extract_resource_details(record: Dict[str, Any], fallback_id: str) -> tuple[str, Optional[str], Optional[str]]:
    resources = record.get("resources") or []
    res = resources[0] if isinstance(resources, list) and resources and isinstance(resources[0], dict) else {}

    uid = str(res.get("uid") or "").strip()
    name = str(res.get("name") or "").strip()
    res_region = res.get("region")
    data_meta = (res.get("data") or {}).get("metadata") or {}
    explicit_arn = res.get("arn") or data_meta.get("arn")

    resource_arn: Optional[str] = None
    if explicit_arn:
        resource_arn = str(explicit_arn).strip()
    elif _looks_like_resource_path(uid):
        resource_arn = uid

    resource_id = name or uid or fallback_id or "unknown-resource"
    region = str(res_region).strip() if res_region else None
    return resource_id, resource_arn, region


def _extract_compliance_tags(record: Dict[str, Any]) -> List[str]:
    tags: List[str] = []
    unmapped = record.get("unmapped") or {}
    sources = [unmapped.get("compliance"), record.get("compliance")]

    for src in sources:
        if isinstance(src, dict):
            for framework, controls in src.items():
                fw = str(framework).strip()
                if not fw:
                    continue
                if isinstance(controls, list) and controls:
                    for ctrl in controls:
                        ctrl_str = str(ctrl).strip()
                        if ctrl_str:
                            tags.append(f"{fw}:{ctrl_str}")
                else:
                    tags.append(fw)
        elif isinstance(src, list):
            for entry in src:
                entry_str = str(entry).strip()
                if entry_str:
                    tags.append(entry_str)

    return sorted(set(tags))


def _extract_remediation_text(record: Dict[str, Any]) -> str:
    remediation = record.get("remediation")
    unmapped = record.get("unmapped") or {}
    parts: List[str] = []

    if isinstance(remediation, dict):
        desc = str(remediation.get("desc") or "").strip()
        if desc:
            parts.append(desc)
        refs = remediation.get("references") or []
        if isinstance(refs, list):
            clean_refs = [str(r).strip() for r in refs if str(r).strip()]
            if clean_refs:
                parts.append("References: " + ", ".join(clean_refs))
    elif isinstance(remediation, str) and remediation.strip():
        parts.append(remediation.strip())

    if not parts and unmapped.get("remediation"):
        parts.append(str(unmapped["remediation"]).strip())
    if not parts and record.get("risk_details"):
        parts.append(str(record["risk_details"]).strip())

    return " | ".join(parts)


def _extract_source_tool(record: Dict[str, Any]) -> str:
    metadata = record.get("metadata") or {}
    product = metadata.get("product") or {}
    product_name = str(product.get("name") or product.get("uid") or "").strip().lower()
    if not product_name or "prowler" in product_name:
        return "prowler_ocsf"
    return f"{product_name.replace(' ', '_')}_ocsf"


def parse_prowler_ocsf_record(record: Dict[str, Any]) -> UnifiedFinding:
    """Parse one OCSF v1.3.0 Detection Finding dictionary into a UnifiedFinding."""
    if not isinstance(record, dict):
        raise ValueError(f"Expected OCSF record dict, got {type(record).__name__}")

    finding_info = record.get("finding_info") or {}
    cloud = record.get("cloud") or {}
    account = cloud.get("account") or cloud.get("project") or {}

    check_id = _extract_check_id(record)
    provider = cloud.get("provider") or (record.get("unmapped") or {}).get("provider") or "unknown"
    raw_uid = str(finding_info.get("uid") or "").strip()

    resource_id, resource_arn, res_region = _extract_resource_details(record, fallback_id=raw_uid)
    region = res_region or (str(cloud["region"]).strip() if cloud.get("region") else None)
    account_id = account.get("uid") or account.get("name")
    account_id_str = str(account_id).strip() if account_id else None

    title = str(
        finding_info.get("title")
        or finding_info.get("desc")
        or record.get("message")
        or check_id
    ).strip()

    severity_raw = record.get("severity")
    if severity_raw is None or severity_raw == "":
        severity_raw = record.get("severity_id", "INFO")

    status_raw = record.get("status_code") or record.get("status") or "FAIL"
    finding_id = raw_uid or _stable_finding_id("ocsf", str(provider).lower(), check_id, resource_arn or resource_id, region)

    return UnifiedFinding(
        finding_id=finding_id,
        provider=provider,
        check_id=check_id,
        title=title,
        severity=severity_raw,
        status=status_raw,
        resource_id=resource_id,
        resource_arn=resource_arn,
        region=region,
        account_id=account_id_str,
        compliance_tags=_extract_compliance_tags(record),
        remediation_text=_extract_remediation_text(record),
        source_tool=_extract_source_tool(record),
        raw_metadata=dict(record),
    )


def parse_native_finding(record: Dict[str, Any]) -> UnifiedFinding:
    """Parse one native CloudScanner finding dictionary into a UnifiedFinding."""
    if not isinstance(record, dict):
        raise ValueError(f"Expected native finding dict, got {type(record).__name__}")

    provider = str(record.get("cloud") or record.get("provider") or "unknown")
    check_id = str(record.get("rule_id") or record.get("check_id") or "UNKNOWN_RULE")
    resource_raw = str(record.get("resource") or record.get("resource_id") or "unknown-resource")
    resource_arn = record.get("resource_arn")
    if not resource_arn and _looks_like_resource_path(resource_raw):
        resource_arn = resource_raw

    title = str(record.get("message") or record.get("title") or check_id)
    finding_id = str(
        record.get("finding_id")
        or _stable_finding_id("native", provider.lower(), check_id, resource_arn or resource_raw, record.get("region"))
    )

    return UnifiedFinding(
        finding_id=finding_id,
        provider=provider,
        check_id=check_id,
        title=title,
        severity=record.get("severity", "LOW"),
        status=record.get("status", "FAIL"),
        resource_id=resource_raw,
        resource_arn=str(resource_arn).strip() if resource_arn else None,
        region=str(record["region"]).strip() if record.get("region") else None,
        account_id=str(record["account_id"]).strip() if record.get("account_id") else None,
        compliance_tags=record.get("compliance_tags") or [],
        remediation_text=str(record.get("remediation") or record.get("remediation_text") or ""),
        source_tool=str(record.get("source_tool") or "cloud_misconfig_detector"),
        raw_metadata=dict(record),
    )


def _decode_json_or_jsonl(raw_text: str) -> List[Dict[str, Any]]:
    text = raw_text.strip()
    if not text:
        return []
    try:
        loaded = json.loads(text)
    except json.JSONDecodeError:
        records: List[Dict[str, Any]] = []
        for idx, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            item = json.loads(stripped)
            if not isinstance(item, dict):
                raise ValueError(f"JSONL line {idx} must be a JSON object, got {type(item).__name__}")
            records.append(item)
        return records

    if isinstance(loaded, list):
        return loaded
    if isinstance(loaded, dict):
        if isinstance(loaded.get("findings"), list):
            return loaded["findings"]
        return [loaded]
    raise ValueError(f"Expected JSON object or array, got {type(loaded).__name__}")


def _coerce_records(payload: Union[str, List[Dict[str, Any]], Dict[str, Any]]) -> List[Dict[str, Any]]:
    if isinstance(payload, str):
        return _decode_json_or_jsonl(payload)
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        if isinstance(payload.get("findings"), list):
            return payload["findings"]
        return [payload]
    raise ValueError(f"Unsupported payload type: {type(payload).__name__}")


def _is_ocsf_record(record: Dict[str, Any]) -> bool:
    if record.get("class_uid") == 2004:
        return True
    if "finding_info" in record or ("metadata" in record and "resources" in record):
        return True
    return False


def _is_unified_record(record: Dict[str, Any]) -> bool:
    return {"finding_id", "provider", "check_id", "resource_id", "status", "severity"}.issubset(record.keys())


def parse_prowler_ocsf(payload: Union[str, List[Dict[str, Any]], Dict[str, Any]]) -> List[UnifiedFinding]:
    """Parse Prowler v5 json-ocsf (array or JSONL) into UnifiedFinding objects."""
    return [parse_prowler_ocsf_record(item) for item in _coerce_records(payload)]


def parse_native_findings(payload: Union[str, List[Dict[str, Any]], Dict[str, Any]]) -> List[UnifiedFinding]:
    """Parse native CloudScanner JSON output into UnifiedFinding objects."""
    return [parse_native_finding(item) for item in _coerce_records(payload)]


def ingest_findings(payload: Union[str, List[Any], Dict[str, Any]]) -> List[UnifiedFinding]:
    """Auto-detect OCSF, native CloudScanner, or UnifiedFinding records and normalize them."""
    if isinstance(payload, list) and all(isinstance(item, UnifiedFinding) for item in payload):
        return list(payload)

    records = _coerce_records(payload)
    findings: List[UnifiedFinding] = []
    for item in records:
        if isinstance(item, UnifiedFinding):
            findings.append(item)
        elif not isinstance(item, dict):
            raise ValueError(f"Expected dict or UnifiedFinding, got {type(item).__name__}")
        elif _is_unified_record(item):
            findings.append(UnifiedFinding.model_validate(item))
        elif _is_ocsf_record(item):
            findings.append(parse_prowler_ocsf_record(item))
        else:
            findings.append(parse_native_finding(item))
    return findings


def ingest_file(path: Union[str, Path]) -> List[UnifiedFinding]:
    """Load and normalize findings from a JSON or JSONL file."""
    file_path = Path(path)
    raw_text = file_path.read_text(encoding="utf-8")
    return ingest_findings(raw_text)
