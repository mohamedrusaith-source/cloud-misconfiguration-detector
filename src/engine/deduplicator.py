"""Root-cause deduplication engine collapsing FAIL findings into FindingCluster objects."""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, Iterable, List, Optional, Tuple

from pydantic import BaseModel, ConfigDict, Field

from src.ingestors.prowler_ocsf import SeverityLevel, UnifiedFinding, ingest_findings

SEVERITY_RANK: Dict[SeverityLevel, int] = {
    "CRITICAL": 5,
    "HIGH": 4,
    "MEDIUM": 3,
    "LOW": 2,
    "INFO": 1,
}

_SEVERITY_BASE_WEIGHT: Dict[SeverityLevel, float] = {
    "CRITICAL": 60.0,
    "HIGH": 40.0,
    "MEDIUM": 22.0,
    "LOW": 10.0,
    "INFO": 2.0,
}

_EXPOSURE_KEYWORDS: Tuple[str, ...] = (
    "public",
    "0.0.0.0",
    "::/0",
    "internet",
    "world",
    "allusers",
    "allauthenticatedusers",
    "unrestricted",
    "exposed",
    "bypass",
    "open_to_world",
    "ingress",
    "ssh",
    "rdp",
)


class FindingCluster(BaseModel):
    """Deduplicated group of FAIL findings sharing a (provider, check_id) root cause."""

    model_config = ConfigDict(extra="ignore")

    cluster_id: str
    provider: str
    check_id: str
    title: str
    severity: SeverityLevel
    affected_count: int
    affected_resources: List[str] = Field(default_factory=list)
    regions: List[str] = Field(default_factory=list)
    risk_score: float
    compliance_tags: List[str] = Field(default_factory=list)
    remediation_text: str = ""
    account_ids: List[str] = Field(default_factory=list)
    resource_entries: List[Dict[str, Optional[str]]] = Field(default_factory=list)


def _has_internet_exposure_signal(*texts: str) -> bool:
    combined = " ".join(t for t in texts if t).lower()
    return any(kw in combined for kw in _EXPOSURE_KEYWORDS)


def compute_risk_score(
    severity: SeverityLevel,
    affected_count: int,
    check_id: str = "",
    title: str = "",
    remediation_text: str = "",
) -> float:
    """
    Compute a deterministic risk score in [0, 100] combining:
    - Severity base weight
    - Blast radius bonus proportional to affected_count (capped at 25.0)
    - Internet-exposure keyword bonus (+15.0)
    """
    base = _SEVERITY_BASE_WEIGHT.get(severity, 2.0)
    blast_bonus = min(25.0, float(max(0, affected_count)) * 2.5)
    exposure_bonus = 15.0 if _has_internet_exposure_signal(check_id, title, remediation_text) else 0.0
    return round(min(100.0, base + blast_bonus + exposure_bonus), 2)


def _cluster_sort_key(cluster: FindingCluster) -> Tuple[float, int, int, str, str]:
    return (
        -cluster.risk_score,
        -SEVERITY_RANK.get(cluster.severity, 0),
        -cluster.affected_count,
        cluster.provider,
        cluster.check_id,
    )


def deduplicate_findings(findings: Iterable[Any]) -> List[FindingCluster]:
    """
    Collapse multi-region / multi-resource FAIL findings by (provider, check_id)
    into deterministically sorted FindingCluster objects.
    PASS and MANUAL findings are excluded.
    """
    normalized = ingest_findings(list(findings))
    grouped: Dict[Tuple[str, str], List[UnifiedFinding]] = defaultdict(list)

    for finding in normalized:
        if finding.status != "FAIL":
            continue
        grouped[(finding.provider, finding.check_id)].append(finding)

    clusters: List[FindingCluster] = []
    for (provider, check_id), group in sorted(grouped.items()):
        highest_sev: SeverityLevel = max(
            (f.severity for f in group),
            key=lambda sev: SEVERITY_RANK.get(sev, 0),
        )
        title = sorted({f.title for f in group if f.title})[0] if group else check_id
        remediation_texts = sorted({f.remediation_text for f in group if f.remediation_text})
        remediation = remediation_texts[0] if remediation_texts else ""

        resource_keys = set()
        resource_entry_map: Dict[str, Dict[str, Optional[str]]] = {}
        regions = set()
        accounts = set()
        compliance_tags = set()

        for f in group:
            res_key = f.resource_arn or f.resource_id
            resource_keys.add(res_key)
            if res_key not in resource_entry_map:
                resource_entry_map[res_key] = {
                    "resource_id": f.resource_id,
                    "resource_arn": f.resource_arn,
                    "region": f.region,
                    "account_id": f.account_id,
                }
            if f.region:
                regions.add(f.region)
            if f.account_id:
                accounts.add(f.account_id)
            compliance_tags.update(f.compliance_tags)

        affected_resources = sorted(resource_keys)
        affected_count = len(affected_resources)
        sorted_entries = [resource_entry_map[k] for k in affected_resources]

        score = compute_risk_score(
            severity=highest_sev,
            affected_count=affected_count,
            check_id=check_id,
            title=title,
            remediation_text=remediation,
        )

        clusters.append(
            FindingCluster(
                cluster_id=f"{provider}:{check_id}",
                provider=provider,
                check_id=check_id,
                title=title,
                severity=highest_sev,
                affected_count=affected_count,
                affected_resources=affected_resources,
                regions=sorted(regions),
                risk_score=score,
                compliance_tags=sorted(compliance_tags),
                remediation_text=remediation,
                account_ids=sorted(accounts),
                resource_entries=sorted_entries,
            )
        )

    clusters.sort(key=_cluster_sort_key)
    return clusters


def top_critical_fixes(clusters: Iterable[FindingCluster], limit: int = 10) -> List[FindingCluster]:
    """Return top N FindingCluster items ordered deterministically by risk and severity."""
    if limit <= 0:
        return []
    ordered = sorted(clusters, key=_cluster_sort_key)
    return ordered[:limit]


def total_risk_score(clusters: Iterable[FindingCluster]) -> float:
    """Sum risk scores across clusters for executive baseline/retest comparison."""
    return round(sum(c.risk_score for c in clusters), 2)
