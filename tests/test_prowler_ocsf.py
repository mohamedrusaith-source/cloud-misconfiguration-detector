import json
from pathlib import Path
import pytest

from src.ingestors.prowler_ocsf import (
    UnifiedFinding,
    ingest_file,
    ingest_findings,
    parse_native_findings,
    parse_prowler_ocsf,
    parse_prowler_ocsf_record,
)

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


def test_parse_prowler_ocsf_fixture_multi_cloud_and_statuses():
    findings = ingest_file(FIXTURES_DIR / "sample_prowler_ocsf.json")
    assert len(findings) == 6
    assert all(isinstance(f, UnifiedFinding) for f in findings)

    s3_fail = findings[0]
    assert s3_fail.provider == "aws"
    assert s3_fail.check_id == "s3_bucket_public_access"
    assert s3_fail.severity == "CRITICAL"
    assert s3_fail.status == "FAIL"
    assert s3_fail.resource_id == "acme-prod-data"
    assert s3_fail.resource_arn == "arn:aws:s3:::acme-prod-data"
    assert s3_fail.region == "us-east-1"
    assert s3_fail.account_id == "111122223333"
    assert s3_fail.compliance_tags == ["CIS-1.5:2.1.5", "SOC2:CC6.1"]
    assert "Block Public Access" in s3_fail.remediation_text
    assert s3_fail.source_tool == "prowler_ocsf"

    s3_pass = findings[1]
    assert s3_pass.status == "PASS"
    assert s3_pass.severity == "MEDIUM"

    azure_fail = findings[3]
    assert azure_fail.provider == "azure"
    assert azure_fail.resource_id == "stacmeprod"
    assert azure_fail.resource_arn.startswith("/subscriptions/")
    assert azure_fail.region == "eastus"

    gcp_fail = findings[4]
    assert gcp_fail.provider == "gcp"
    assert gcp_fail.account_id == "acme-gcp-prod"
    assert gcp_fail.region is None

    manual_minimal = findings[5]
    assert manual_minimal.provider == "aws"
    assert manual_minimal.severity == "INFO"
    assert manual_minimal.status == "MANUAL"
    assert manual_minimal.resource_arn is None
    assert manual_minimal.remediation_text == ""
    assert manual_minimal.compliance_tags == []


def test_parse_prowler_ocsf_jsonl_format(tmp_path):
    raw_records = json.loads((FIXTURES_DIR / "sample_prowler_ocsf.json").read_text(encoding="utf-8"))
    jsonl_path = tmp_path / "prowler_output.ocsf.jsonl"
    jsonl_path.write_text("\n".join(json.dumps(rec) for rec in raw_records) + "\n", encoding="utf-8")

    findings = ingest_file(jsonl_path)
    assert len(findings) == 6
    assert findings[2].check_id == "ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22"


def test_parse_native_fixture():
    findings = ingest_file(FIXTURES_DIR / "sample_native.json")
    assert len(findings) == 3

    aws_finding, azure_finding, gcp_finding = findings
    assert aws_finding.provider == "aws"
    assert aws_finding.check_id == "AWS-S3-001"
    assert aws_finding.status == "FAIL"
    assert aws_finding.severity == "HIGH"
    assert aws_finding.resource_arn == "arn:aws:s3:::acme-legacy-bucket"
    assert aws_finding.source_tool == "cloud_misconfig_detector"

    assert azure_finding.provider == "azure"
    assert azure_finding.resource_id == "stacmelegacy"
    assert azure_finding.resource_arn is None

    assert gcp_finding.provider == "gcp"
    assert gcp_finding.resource_arn == "projects/acme-gcp-prod/global/firewalls/allow-ssh-world"


def test_severity_and_status_normalization_edge_cases():
    record = {
        "class_uid": 2004,
        "severity": "Informational",
        "status": "Suppressed",
        "metadata": {"event_code": "custom_check", "product": {"name": "CustomScanner"}},
        "finding_info": {"uid": "id-123", "title": "Check missing resource list"},
        "cloud": {"provider": "Google Cloud"},
    }
    parsed = parse_prowler_ocsf_record(record)
    assert parsed.provider == "gcp"
    assert parsed.severity == "INFO"
    assert parsed.status == "MANUAL"
    assert parsed.resource_id == "id-123"
    assert parsed.source_tool == "customscanner_ocsf"

    native_empty = parse_native_findings([])
    assert native_empty == []
    assert parse_prowler_ocsf([]) == []
    assert ingest_findings("") == []


def test_invalid_record_raises_value_error():
    with pytest.raises(ValueError):
        parse_prowler_ocsf_record("not-a-dict")  # type: ignore[arg-type]
