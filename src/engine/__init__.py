"""Analysis engines for deduplication and baseline-vs-retest diffing."""

from src.engine.deduplicator import (
    FindingCluster,
    SEVERITY_RANK,
    compute_risk_score,
    deduplicate_findings,
    top_critical_fixes,
    total_risk_score,
)
from src.engine.differ import (
    DiffEntry,
    DiffResult,
    DiffSummary,
    MuteRule,
    diff_findings,
    load_mutelist,
)

__all__ = [
    "DiffEntry",
    "DiffResult",
    "DiffSummary",
    "FindingCluster",
    "MuteRule",
    "SEVERITY_RANK",
    "compute_risk_score",
    "deduplicate_findings",
    "diff_findings",
    "load_mutelist",
    "top_critical_fixes",
    "total_risk_score",
]
