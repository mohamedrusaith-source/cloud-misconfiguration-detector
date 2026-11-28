"""Analysis engines for deduplication and baseline-vs-retest diffing."""

from src.engine.deduplicator import (
    FindingCluster,
    SEVERITY_RANK,
    compute_risk_score,
    deduplicate_findings,
    top_critical_fixes,
    total_risk_score,
)

__all__ = [
    "FindingCluster",
    "SEVERITY_RANK",
    "compute_risk_score",
    "deduplicate_findings",
    "top_critical_fixes",
    "total_risk_score",
]
