from pathlib import Path

from src.engine.deduplicator import (
    FindingCluster,
    compute_risk_score,
    deduplicate_findings,
    top_critical_fixes,
    total_risk_score,
)
from src.ingestors.prowler_ocsf import UnifiedFinding, ingest_file

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


def _make_finding(
    finding_id: str,
    provider: str = "aws",
    check_id: str = "s3_bucket_public_access",
    title: str = "Ensure S3 buckets do not allow public access",
    severity: str = "CRITICAL",
    status: str = "FAIL",
    resource_id: str = "bucket-1",
    resource_arn: str | None = None,
    region: str | None = "us-east-1",
    compliance_tags: list[str] | None = None,
) -> UnifiedFinding:
    return UnifiedFinding(
        finding_id=finding_id,
        provider=provider,
        check_id=check_id,
        title=title,
        severity=severity,
        status=status,
        resource_id=resource_id,
        resource_arn=resource_arn,
        region=region,
        compliance_tags=compliance_tags or [],
    )


def test_deduplicate_collapses_multi_region_and_ignores_pass_manual():
    findings = [
        _make_finding(
            "f1",
            check_id="ec2_ssh_open",
            title="Security group allows 0.0.0.0/0 on SSH port 22",
            severity="HIGH",
            resource_id="sg-2",
            resource_arn="arn:aws:ec2:us-west-2:111:security-group/sg-2",
            region="us-west-2",
            compliance_tags=["CIS-1.5:5.2"],
        ),
        _make_finding(
            "f2",
            check_id="ec2_ssh_open",
            title="Security group allows 0.0.0.0/0 on SSH port 22",
            severity="HIGH",
            resource_id="sg-1",
            resource_arn="arn:aws:ec2:us-east-1:111:security-group/sg-1",
            region="us-east-1",
            compliance_tags=["ISO27001:A.13.1"],
        ),
        # Duplicate resource in same cluster should be deduplicated in affected_resources
        _make_finding(
            "f3",
            check_id="ec2_ssh_open",
            title="Security group allows 0.0.0.0/0 on SSH port 22",
            severity="HIGH",
            resource_id="sg-1",
            resource_arn="arn:aws:ec2:us-east-1:111:security-group/sg-1",
            region="us-east-1",
        ),
        # PASS and MANUAL findings must not enter FAIL clusters
        _make_finding("f4", check_id="s3_encryption", status="PASS", resource_id="bkt-ok"),
        _make_finding("f5", check_id="iam_support", status="MANUAL", resource_id="acct-1"),
    ]

    clusters = deduplicate_findings(findings)
    assert len(clusters) == 1
    cluster = clusters[0]
    assert isinstance(cluster, FindingCluster)
    assert cluster.cluster_id == "aws:ec2_ssh_open"
    assert cluster.affected_count == 2
    assert cluster.affected_resources == [
        "arn:aws:ec2:us-east-1:111:security-group/sg-1",
        "arn:aws:ec2:us-west-2:111:security-group/sg-2",
    ]
    assert cluster.regions == ["us-east-1", "us-west-2"]
    assert cluster.compliance_tags == ["CIS-1.5:5.2", "ISO27001:A.13.1"]
    # HIGH (40) + 2*2.5 (5) + exposure (15) = 60.0
    assert cluster.risk_score == 60.0


def test_top_critical_fixes_deterministic_ordering_and_limit():
    findings = [
        _make_finding("a1", provider="gcp", check_id="gcp_check_low", title="Minor label missing", severity="LOW", resource_id="res-1"),
        _make_finding("a2", provider="aws", check_id="aws_s3_public", title="Public S3 bucket", severity="CRITICAL", resource_id="b1"),
        _make_finding("a3", provider="azure", check_id="az_https", title="HTTPS disabled on storage", severity="MEDIUM", resource_id="st1"),
        _make_finding("a4", provider="aws", check_id="aws_iam_key", title="Old access key", severity="HIGH", resource_id="u1"),
    ]
    clusters = deduplicate_findings(findings)
    top2 = top_critical_fixes(clusters, limit=2)
    assert [c.check_id for c in top2] == ["aws_s3_public", "aws_iam_key"]
    assert top_critical_fixes(clusters, limit=0) == []

    # Tie-breaker determinism when two clusters have equal risk_score
    tied = [
        _make_finding("t1", provider="gcp", check_id="z_check", title="Generic issue", severity="MEDIUM", resource_id="r1"),
        _make_finding("t2", provider="aws", check_id="a_check", title="Generic issue", severity="MEDIUM", resource_id="r2"),
    ]
    tied_clusters = deduplicate_findings(tied)
    assert [c.cluster_id for c in top_critical_fixes(tied_clusters, limit=10)] == [
        "aws:a_check",
        "gcp:z_check",
    ]


def test_deduplicate_fixture_and_risk_score_helpers():
    findings = ingest_file(FIXTURES_DIR / "sample_prowler_ocsf.json")
    clusters = deduplicate_findings(findings)
    # Fixture has 4 FAIL, 1 PASS, 1 MANUAL -> 4 clusters
    assert len(clusters) == 4
    assert clusters[0].check_id == "s3_bucket_public_access"
    assert total_risk_score(clusters) > 0

    low_no_exposure = compute_risk_score("LOW", 1, "check_tags", "Missing resource tag")
    high_exposed = compute_risk_score("HIGH", 3, "open_sg", "Security group allows 0.0.0.0/0")
    assert high_exposed > low_no_exposure
