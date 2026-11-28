from datetime import date
import json

from src.engine.differ import diff_findings, load_mutelist
from src.ingestors.prowler_ocsf import UnifiedFinding


def _f(fid: str, check_id: str, res: str, sev: str = "HIGH", status: str = "FAIL", provider: str = "aws"):
    return UnifiedFinding(
        finding_id=fid,
        provider=provider,
        check_id=check_id,
        title=f"Issue {check_id}",
        severity=sev,
        status=status,
        resource_id=res,
        region="us-east-1",
    )


def test_diff_classifies_fixed_still_open_and_regressed():
    baseline = [
        _f("b1", "s3_bucket_public_access", "bucket-a", sev="CRITICAL"),
        _f("b2", "ec2_ssh_open", "sg-1", sev="HIGH"),
        _f("b3", "s3_encryption", "bucket-ok", sev="MEDIUM", status="PASS"),
    ]
    retest = [
        _f("r1", "s3_bucket_public_access", "bucket-a", sev="CRITICAL", status="PASS"),
        _f("r2", "ec2_ssh_open", "sg-1", sev="HIGH", status="FAIL"),
        _f("r3", "ebs_encryption", "vol-9", sev="MEDIUM", status="FAIL"),
    ]

    result = diff_findings(baseline, retest, as_of=date(2026, 11, 28))
    assert result.summary.baseline_fail_count == 2
    assert result.summary.retest_fail_count == 2
    assert result.summary.fixed_count == 1
    assert result.summary.still_open_count == 1
    assert result.summary.regressed_count == 1
    assert result.summary.muted_count == 0
    assert result.summary.expired_mute_count == 0
    assert result.summary.fix_rate_pct == 50.0
    assert result.summary.risk_score_delta < 0

    assert result.fixed[0].resource_id == "bucket-a"
    assert result.still_open[0].resource_id == "sg-1"
    assert result.regressed[0].resource_id == "vol-9"

    summary_text = result.format_terminal_summary()
    assert "Fixed               : 1 (50.00% fix rate)" in summary_text
    parsed_json = json.loads(result.to_json())
    assert parsed_json["summary"]["fixed_count"] == 1


def test_diff_mutelist_handles_active_and_expired_mutes(tmp_path):
    mutelist_yaml = tmp_path / "mutelist.yaml"
    mutelist_yaml.write_text(
        """
mutes:
  - check_id: "ec2_ssh_open"
    resource_pattern: "sg-bastion-*"
    provider: "aws"
    expiry_date: "2026-12-31"
    justification: "Temporary jump host exception"
  - check_id: "storage_https"
    resource_pattern: "stlegacy*"
    provider: "azure"
    expiry_date: "2026-10-01"
    justification: "Legacy migration window ended"
""",
        encoding="utf-8",
    )

    baseline = [
        _f("b1", "ec2_ssh_open", "sg-bastion-1", sev="HIGH", provider="aws"),
        _f("b2", "storage_https", "stlegacy01", sev="MEDIUM", provider="azure"),
    ]
    retest = [
        _f("r1", "ec2_ssh_open", "sg-bastion-1", sev="HIGH", provider="aws"),
        _f("r2", "storage_https", "stlegacy01", sev="MEDIUM", provider="azure"),
    ]

    result = diff_findings(baseline, retest, mutelist=mutelist_yaml, as_of=date(2026, 11, 28))
    assert result.summary.muted_count == 1
    assert result.summary.expired_mute_count == 1
    assert result.summary.still_open_count == 0
    assert result.muted[0].justification == "Temporary jump host exception"
    assert result.expired_mute[0].resource_id == "stlegacy01"
    # Muted finding removed from active risk score, expired mute remains active risk
    assert result.summary.risk_score_delta < 0

    out_json = tmp_path / "diff.json"
    result.write_json(out_json)
    assert out_json.is_file()


def test_load_mutelist_supports_empty_and_boundary_expiry():
    assert load_mutelist(None) == []
    rules = load_mutelist([{"check_id": "AWS-*", "resource": "*", "expiry": "2026-11-28", "justification": "Today ok"}])
    assert len(rules) == 1

    # Expiry equal to as_of is still active (valid through expiry date)
    res = diff_findings(
        [_f("b1", "AWS-S3-001", "bkt-1")],
        [_f("r1", "AWS-S3-001", "bkt-1")],
        mutelist=rules,
        as_of=date(2026, 11, 28),
    )
    assert res.summary.muted_count == 1
    assert res.summary.expired_mute_count == 0
