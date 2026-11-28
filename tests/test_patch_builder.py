from pathlib import Path

from src.engine.deduplicator import FindingCluster, deduplicate_findings
from src.ingestors.prowler_ocsf import UnifiedFinding, ingest_file
from src.remediation.patch_builder import RemediationPatchBuilder, build_remediation_patches

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


def test_patch_builder_generates_bash_and_terraform_for_all_core_recipes(tmp_path):
    findings = [
        UnifiedFinding(
            finding_id="1",
            provider="aws",
            check_id="s3_bucket_public_access",
            title="S3 public access enabled",
            severity="CRITICAL",
            status="FAIL",
            resource_id="acme-prod-data",
            resource_arn="arn:aws:s3:::acme-prod-data",
            region="us-east-1",
        ),
        UnifiedFinding(
            finding_id="2",
            provider="aws",
            check_id="ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22",
            title="SG allows 0.0.0.0/0 on TCP 22",
            severity="HIGH",
            status="FAIL",
            resource_id="sg-0abc1234",
            resource_arn="arn:aws:ec2:us-west-2:111122223333:security-group/sg-0abc1234",
            region="us-west-2",
        ),
        UnifiedFinding(
            finding_id="3",
            provider="aws",
            check_id="ec2_instance_imdsv2_enabled",
            title="EC2 instance does not enforce IMDSv2",
            severity="HIGH",
            status="FAIL",
            resource_id="i-0deadbeef",
            resource_arn="arn:aws:ec2:us-east-1:111122223333:instance/i-0deadbeef",
            region="us-east-1",
        ),
        UnifiedFinding(
            finding_id="4",
            provider="aws",
            check_id="ec2_ebs_default_encryption",
            title="EBS default encryption not enabled",
            severity="MEDIUM",
            status="FAIL",
            resource_id="111122223333",
            region="eu-west-1",
        ),
        UnifiedFinding(
            finding_id="5",
            provider="azure",
            check_id="storage_ensure_https_encryption_enabled",
            title="Storage account does not enforce HTTPS",
            severity="MEDIUM",
            status="FAIL",
            resource_id="stacmeprod",
            resource_arn="/subscriptions/sub-1/resourceGroups/rg-prod/providers/Microsoft.Storage/storageAccounts/stacmeprod",
            region="eastus",
        ),
        UnifiedFinding(
            finding_id="6",
            provider="gcp",
            check_id="GCP-FW-001",
            title="Firewall rule allows 0.0.0.0/0 on critical ports",
            severity="HIGH",
            status="FAIL",
            resource_id="allow-ssh-world",
            resource_arn="projects/acme-gcp-prod/global/firewalls/allow-ssh-world",
        ),
    ]

    clusters = deduplicate_findings(findings)
    artifacts = build_remediation_patches(clusters, output_dir=tmp_path)

    assert len(artifacts.mapped_clusters) == 6
    assert artifacts.fallback_clusters == []
    assert (tmp_path / "remediate_cli.sh").is_file()
    assert (tmp_path / "terraform_patches.tf").is_file()

    # Bash safety & real resource interpolation
    assert 'DRY_RUN="${DRY_RUN:-true}"' in artifacts.bash_script
    assert "aws s3api put-public-access-block" in artifacts.bash_script
    assert "acme-prod-data" in artifacts.bash_script
    assert "sg-0abc1234" in artifacts.bash_script
    assert "i-0deadbeef" in artifacts.bash_script
    assert "aws ec2 enable-ebs-encryption-by-default" in artifacts.bash_script
    assert "eu-west-1" in artifacts.bash_script
    assert "az storage account update" in artifacts.bash_script
    assert "rg-prod" in artifacts.bash_script
    assert "gcloud compute firewall-rules update" in artifacts.bash_script
    assert "acme-gcp-prod" in artifacts.bash_script

    # Terraform HCL interpolation
    assert 'resource "aws_s3_bucket_public_access_block"' in artifacts.terraform_hcl
    assert 'bucket                  = "acme-prod-data"' in artifacts.terraform_hcl
    assert 'resource "aws_vpc_security_group_ingress_rule"' in artifacts.terraform_hcl
    assert 'security_group_id = "sg-0abc1234"' in artifacts.terraform_hcl
    assert 'resource "aws_instance"' in artifacts.terraform_hcl
    assert 'resource "aws_ebs_encryption_by_default"' in artifacts.terraform_hcl
    assert 'resource "azurerm_storage_account"' in artifacts.terraform_hcl
    assert 'resource_group_name             = "rg-prod"' in artifacts.terraform_hcl
    assert 'resource "google_compute_firewall"' in artifacts.terraform_hcl
    assert 'project       = "acme-gcp-prod"' in artifacts.terraform_hcl


def test_patch_builder_includes_fallback_comments_for_unmapped_checks():
    cluster = FindingCluster(
        cluster_id="gcp:iam_cloud_role_owner",
        provider="gcp",
        check_id="iam_cloud_role_owner",
        title="Primitive roles/owner granted at project level",
        severity="HIGH",
        affected_count=1,
        affected_resources=["projects/acme-gcp-prod/iamPolicy/user:ops@acme.test"],
        regions=[],
        risk_score=42.5,
        remediation_text="Replace roles/owner with least-privilege predefined roles.",
    )

    artifacts = RemediationPatchBuilder().build([cluster])
    assert artifacts.mapped_clusters == []
    assert artifacts.fallback_clusters == ["gcp:iam_cloud_role_owner"]
    assert "[MANUAL REMEDIATION REQUIRED" in artifacts.bash_script
    assert "Replace roles/owner with least-privilege predefined roles." in artifacts.bash_script
    assert "[MANUAL / UNMAPPED HCL PATCH]" in artifacts.terraform_hcl
    assert "user:ops@acme.test" in artifacts.terraform_hcl


def test_patch_builder_quotes_unsafe_shell_resource_names_and_handles_fixtures():
    weird_cluster = FindingCluster(
        cluster_id="aws:AWS-S3-001",
        provider="aws",
        check_id="AWS-S3-001",
        title="Public access block not fully enabled",
        severity="HIGH",
        affected_count=1,
        affected_resources=["bucket;rm -rf /"],
        regions=["us-east-1"],
        risk_score=57.5,
    )
    artifacts = build_remediation_patches([weird_cluster])
    assert "'bucket;rm -rf /'" in artifacts.bash_script

    fixture_clusters = deduplicate_findings(ingest_file(FIXTURES_DIR / "sample_prowler_ocsf.json"))
    fixture_artifacts = build_remediation_patches(fixture_clusters)
    assert len(fixture_artifacts.mapped_clusters) + len(fixture_artifacts.fallback_clusters) == len(fixture_clusters)
