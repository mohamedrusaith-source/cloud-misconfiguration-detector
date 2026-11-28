"""Baseline-vs-retest finding differ with expiring mutelist support."""

from __future__ import annotations

from datetime import date, datetime, timezone
from fnmatch import fnmatchcase
import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Literal, Optional, Tuple, Union

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, field_validator
import yaml

from src.engine.deduplicator import deduplicate_findings, total_risk_score
from src.ingestors.prowler_ocsf import SeverityLevel, UnifiedFinding, ingest_findings

DiffStatus = Literal["FIXED", "STILL_OPEN", "REGRESSED", "MUTED", "EXPIRED_MUTE"]


class MuteRule(BaseModel):
    """Rule suppressing a known finding until an optional expiry date."""

    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    check_id: str = Field(..., min_length=1)
    resource_pattern: str = Field(
        default="*",
        validation_alias=AliasChoices("resource_pattern", "resource", "pattern"),
    )
    provider: Optional[str] = None
    expiry_date: Optional[date] = Field(
        default=None,
        validation_alias=AliasChoices("expiry_date", "expires_at", "expiry"),
    )
    justification: str = ""

    @field_validator("provider", mode="before")
    @classmethod
    def _normalize_provider(cls, value: Any) -> Optional[str]:
        if value is None or str(value).strip() == "":
            return None
        return str(value).strip().lower()

    @field_validator("expiry_date", mode="before")
    @classmethod
    def _parse_date(cls, value: Any) -> Optional[date]:
        if value is None or value == "":
            return None
        if isinstance(value, datetime):
            return value.date()
        if isinstance(value, date):
            return value
        return date.fromisoformat(str(value).strip())


class DiffEntry(BaseModel):
    """Single classified finding comparison entry."""

    classification: DiffStatus
    finding_key: str
    provider: str
    check_id: str
    title: str
    severity: SeverityLevel
    resource_id: str
    resource_arn: Optional[str] = None
    region: Optional[str] = None
    justification: Optional[str] = None
    expiry_date: Optional[date] = None


class DiffSummary(BaseModel):
    """Executive metrics for baseline-vs-retest comparison."""

    baseline_fail_count: int
    retest_fail_count: int
    fixed_count: int
    still_open_count: int
    regressed_count: int
    muted_count: int
    expired_mute_count: int
    fix_rate_pct: float
    baseline_risk_score: float
    retest_risk_score: float
    risk_score_delta: float
    as_of_date: date


class DiffResult(BaseModel):
    """Full diff result containing summary metrics and classified entries."""

    summary: DiffSummary
    fixed: List[DiffEntry] = Field(default_factory=list)
    still_open: List[DiffEntry] = Field(default_factory=list)
    regressed: List[DiffEntry] = Field(default_factory=list)
    muted: List[DiffEntry] = Field(default_factory=list)
    expired_mute: List[DiffEntry] = Field(default_factory=list)

    def to_json(self, indent: int = 2) -> str:
        return self.model_dump_json(indent=indent)

    def write_json(self, path: Union[str, Path], indent: int = 2) -> Path:
        out_path = Path(path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(self.to_json(indent=indent), encoding="utf-8")
        return out_path

    def format_terminal_summary(self) -> str:
        s = self.summary
        lines = [
            "=== Baseline vs Retest Security Diff ===",
            f"As-of Date          : {s.as_of_date.isoformat()}",
            f"Baseline FAILs      : {s.baseline_fail_count}",
            f"Retest FAILs        : {s.retest_fail_count}",
            f"Fixed               : {s.fixed_count} ({s.fix_rate_pct:.2f}% fix rate)",
            f"Still Open          : {s.still_open_count}",
            f"Regressed           : {s.regressed_count}",
            f"Muted (active)      : {s.muted_count}",
            f"Expired Mutes       : {s.expired_mute_count}",
            f"Baseline Risk Score : {s.baseline_risk_score:.2f}",
            f"Retest Risk Score   : {s.retest_risk_score:.2f}",
            f"Risk Score Delta    : {s.risk_score_delta:+.2f}",
        ]
        return "\n".join(lines)


def _finding_identity(finding: UnifiedFinding) -> str:
    resource_key = finding.resource_arn or finding.resource_id
    return f"{finding.provider}|{finding.check_id}|{resource_key}"


def _dedupe_fail_map(findings: Iterable[Any]) -> Dict[str, UnifiedFinding]:
    normalized = ingest_findings(list(findings))
    fail_map: Dict[str, UnifiedFinding] = {}
    for finding in normalized:
        if finding.status != "FAIL":
            continue
        key = _finding_identity(finding)
        if key not in fail_map:
            fail_map[key] = finding
    return fail_map


def load_mutelist(source: Union[str, Path, List[Dict[str, Any]], Dict[str, Any], None]) -> List[MuteRule]:
    """Load mutelist rules from a YAML path, parsed dict/list, or None."""
    if source is None:
        return []
    if isinstance(source, (str, Path)):
        raw_text = Path(source).read_text(encoding="utf-8")
        loaded = yaml.safe_load(raw_text)
    else:
        loaded = source

    if loaded is None:
        return []
    if isinstance(loaded, dict):
        items = loaded.get("mutes") if "mutes" in loaded else loaded.get("mutelist", [])
    elif isinstance(loaded, list):
        items = loaded
    else:
        raise ValueError(f"Invalid mutelist payload type: {type(loaded).__name__}")

    return [MuteRule.model_validate(item) for item in (items or [])]


def _rule_matches_finding(rule: MuteRule, finding: UnifiedFinding) -> bool:
    if rule.provider and rule.provider != finding.provider:
        return False
    if not fnmatchcase(finding.check_id, rule.check_id):
        return False
    candidates = [finding.resource_id]
    if finding.resource_arn:
        candidates.append(finding.resource_arn)
    return any(fnmatchcase(cand, rule.resource_pattern) for cand in candidates)


def _match_mute_state(
    finding: UnifiedFinding,
    rules: List[MuteRule],
    as_of: date,
) -> Tuple[Optional[str], Optional[MuteRule]]:
    active_match: Optional[MuteRule] = None
    expired_match: Optional[MuteRule] = None

    for rule in rules:
        if not _rule_matches_finding(rule, finding):
            continue
        if rule.expiry_date is not None and rule.expiry_date < as_of:
            if expired_match is None:
                expired_match = rule
        else:
            active_match = rule
            break

    if active_match is not None:
        return "MUTED", active_match
    if expired_match is not None:
        return "EXPIRED_MUTE", expired_match
    return None, None


def _to_entry(
    classification: DiffStatus,
    key: str,
    finding: UnifiedFinding,
    rule: Optional[MuteRule] = None,
) -> DiffEntry:
    return DiffEntry(
        classification=classification,
        finding_key=key,
        provider=finding.provider,
        check_id=finding.check_id,
        title=finding.title,
        severity=finding.severity,
        resource_id=finding.resource_id,
        resource_arn=finding.resource_arn,
        region=finding.region,
        justification=rule.justification if rule else None,
        expiry_date=rule.expiry_date if rule else None,
    )


def diff_findings(
    baseline: Iterable[Any],
    retest: Iterable[Any],
    mutelist: Union[str, Path, List[Union[MuteRule, Dict[str, Any]]], Dict[str, Any], None] = None,
    as_of: Optional[date] = None,
) -> DiffResult:
    """
    Compare baseline vs retest findings with optional expiring mutelist.
    Classifies findings into FIXED, STILL_OPEN, REGRESSED, MUTED, and EXPIRED_MUTE.
    """
    ref_date = as_of or datetime.now(timezone.utc).date()

    if isinstance(mutelist, list) and all(isinstance(r, MuteRule) for r in mutelist):
        rules = list(mutelist)
    else:
        rules = load_mutelist(mutelist)

    baseline_fails = _dedupe_fail_map(baseline)
    retest_fails = _dedupe_fail_map(retest)

    fixed: List[DiffEntry] = []
    still_open: List[DiffEntry] = []
    regressed: List[DiffEntry] = []
    muted: List[DiffEntry] = []
    expired_mute: List[DiffEntry] = []
    unmuted_retest_fails: List[UnifiedFinding] = []

    for key in sorted(baseline_fails):
        if key not in retest_fails:
            fixed.append(_to_entry("FIXED", key, baseline_fails[key]))

    for key in sorted(retest_fails):
        finding = retest_fails[key]
        mute_state, matched_rule = _match_mute_state(finding, rules, ref_date)
        if mute_state == "MUTED":
            muted.append(_to_entry("MUTED", key, finding, matched_rule))
            continue

        unmuted_retest_fails.append(finding)
        if mute_state == "EXPIRED_MUTE":
            expired_mute.append(_to_entry("EXPIRED_MUTE", key, finding, matched_rule))
        elif key in baseline_fails:
            still_open.append(_to_entry("STILL_OPEN", key, finding))
        else:
            regressed.append(_to_entry("REGRESSED", key, finding))

    baseline_count = len(baseline_fails)
    fix_rate_pct = round((len(fixed) / baseline_count) * 100.0, 2) if baseline_count > 0 else 0.0

    baseline_score = total_risk_score(deduplicate_findings(baseline_fails.values()))
    retest_score = total_risk_score(deduplicate_findings(unmuted_retest_fails))
    risk_delta = round(retest_score - baseline_score, 2)

    summary = DiffSummary(
        baseline_fail_count=baseline_count,
        retest_fail_count=len(retest_fails),
        fixed_count=len(fixed),
        still_open_count=len(still_open),
        regressed_count=len(regressed),
        muted_count=len(muted),
        expired_mute_count=len(expired_mute),
        fix_rate_pct=fix_rate_pct,
        baseline_risk_score=baseline_score,
        retest_risk_score=retest_score,
        risk_score_delta=risk_delta,
        as_of_date=ref_date,
    )

    return DiffResult(
        summary=summary,
        fixed=fixed,
        still_open=still_open,
        regressed=regressed,
        muted=muted,
        expired_mute=expired_mute,
    )
