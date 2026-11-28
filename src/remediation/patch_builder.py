"""Jinja2-powered remediation patch builder producing safe Bash and Terraform HCL."""

from __future__ import annotations

import re
import shlex
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from jinja2 import Environment, FileSystemLoader
from pydantic import BaseModel, Field

from src.engine.deduplicator import FindingCluster

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"

_EXACT_RECIPE_MAP: Dict[Tuple[str, str], str] = {
    # AWS S3 Public Access Block
    ("aws", "s3_bucket_public_access"): "aws_s3_public_access_block",
    ("aws", "s3_bucket_level_public_access_block"): "aws_s3_public_access_block",
    ("aws", "s3_account_level_public_access_block"): "aws_s3_public_access_block",
    ("aws", "AWS-S3-001"): "aws_s3_public_access_block",
    # AWS EC2 Security Group Ingress
    ("aws", "ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22"): "aws_ec2_sg_ingress",
    ("aws", "ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_3389"): "aws_ec2_sg_ingress",
    ("aws", "ec2_securitygroup_allow_ingress_from_internet_to_all_ports"): "aws_ec2_sg_ingress",
    ("aws", "AWS-EC2-001"): "aws_ec2_sg_ingress",
    # AWS EC2 IMDSv2
    ("aws", "ec2_instance_imdsv2_enabled"): "aws_ec2_imdsv2",
    ("aws", "ec2_instance_metadata_v2"): "aws_ec2_imdsv2",
    # AWS EBS Default Encryption
    ("aws", "ec2_ebs_default_encryption"): "aws_ebs_default_encryption",
    ("aws", "ec2_ebs_volume_encryption"): "aws_ebs_default_encryption",
    # Azure Storage HTTPS / Public Access
    ("azure", "storage_ensure_https_encryption_enabled"): "azure_storage_https_public",
    ("azure", "storage_ensure_public_access_disabled"): "azure_storage_https_public",
    ("azure", "storage_blob_public_access"): "azure_storage_https_public",
    ("azure", "AZ-STG-001"): "azure_storage_https_public",
    ("azure", "AZ-STG-002"): "azure_storage_https_public",
    # GCP Firewall Ingress
    ("gcp", "GCP-FW-001"): "gcp_firewall_ingress",
    ("gcp", "compute_firewall_ingress_allow_all"): "gcp_firewall_ingress",
    ("gcp", "vpc_firewall_ingress_ssh_open"): "gcp_firewall_ingress",
}


class RemediationArtifacts(BaseModel):
    """Rendered remediation outputs and traceability summary."""

    bash_script: str
    terraform_hcl: str
    mapped_clusters: List[str] = Field(default_factory=list)
    fallback_clusters: List[str] = Field(default_factory=list)
    bash_path: Optional[str] = None
    terraform_path: Optional[str] = None


def _sanitize_tf_name(raw: str, prefix: str = "patch") -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_]+", "_", raw).strip("_").lower()
    if not cleaned:
        cleaned = prefix
    if cleaned[0].isdigit():
        cleaned = f"{prefix}_{cleaned}"
    return cleaned


def _escape_hcl_string(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _resolve_recipe(cluster: FindingCluster) -> str:
    provider = cluster.provider.lower()
    check_id = cluster.check_id
    if (provider, check_id) in _EXACT_RECIPE_MAP:
        return _EXACT_RECIPE_MAP[(provider, check_id)]

    haystack = f"{check_id} {cluster.title}".lower()
    if provider == "aws":
        if "s3" in haystack and ("public" in haystack or "access block" in haystack):
            return "aws_s3_public_access_block"
        if "security" in haystack and "group" in haystack and ("ingress" in haystack or "0.0.0.0" in haystack):
            return "aws_ec2_sg_ingress"
        if "imdsv2" in haystack or "metadata" in haystack:
            return "aws_ec2_imdsv2"
        if "ebs" in haystack and "encrypt" in haystack:
            return "aws_ebs_default_encryption"
    elif provider == "azure":
        if "storage" in haystack and ("https" in haystack or "public" in haystack or "secure transfer" in haystack):
            return "azure_storage_https_public"
    elif provider == "gcp":
        if "firewall" in haystack and ("ingress" in haystack or "0.0.0.0" in haystack or "ssh" in haystack):
            return "gcp_firewall_ingress"

    return "manual_fallback"


def _extract_target_context(
    recipe: str,
    cluster: FindingCluster,
    entry: Dict[str, Optional[str]],
    index: int,
) -> Dict[str, str]:
    raw_arn = entry.get("resource_arn") or ""
    raw_id = entry.get("resource_id") or ""
    raw_resource = raw_arn or raw_id or "unknown-resource"
    default_region = "us-east-1" if cluster.provider.lower() == "aws" else "global"
    region = entry.get("region") or (cluster.regions[0] if cluster.regions else default_region)
    account_id = entry.get("account_id") or (cluster.account_ids[0] if cluster.account_ids else "")

    display_name = raw_id or raw_arn or "unknown-resource"
    resource_group = "<YOUR_RESOURCE_GROUP>"
    project_id = account_id or "<YOUR_GCP_PROJECT>"

    if recipe == "aws_s3_public_access_block":
        if raw_arn.startswith("arn:aws:s3:::"):
            display_name = raw_arn.split("arn:aws:s3:::", 1)[1].split("/", 1)[0]
    elif recipe == "aws_ec2_sg_ingress":
        sg_match = re.search(r"(sg-[a-zA-Z0-9]+)", raw_resource)
        if sg_match:
            display_name = sg_match.group(1)
        if not entry.get("region") and raw_arn.startswith("arn:aws:ec2:"):
            parts = raw_arn.split(":")
            if len(parts) > 3 and parts[3]:
                region = parts[3]
    elif recipe == "aws_ec2_imdsv2":
        inst_match = re.search(r"(i-[a-zA-Z0-9]+)", raw_resource)
        if inst_match:
            display_name = inst_match.group(1)
    elif recipe == "aws_ebs_default_encryption":
        display_name = region
    elif recipe == "azure_storage_https_public":
        rg_match = re.search(r"/resourceGroups/([^/]+)", raw_resource, re.IGNORECASE)
        if rg_match:
            resource_group = rg_match.group(1)
        acct_match = re.search(r"/storageAccounts/([^/]+)", raw_resource, re.IGNORECASE)
        if acct_match:
            display_name = acct_match.group(1)
    elif recipe == "gcp_firewall_ingress":
        proj_match = re.search(r"projects/([^/]+)/", raw_resource)
        if proj_match:
            project_id = proj_match.group(1)
        fw_match = re.search(r"/firewalls/([^/]+)$", raw_resource)
        if fw_match:
            display_name = fw_match.group(1)

    tf_name = _sanitize_tf_name(f"{cluster.provider}_{cluster.check_id}_{display_name}_{index}")
    return {
        "raw_resource": raw_resource,
        "display_name": display_name,
        "region": region,
        "resource_group": _escape_hcl_string(resource_group),
        "project_id": _escape_hcl_string(project_id),
        "hcl_name": _escape_hcl_string(display_name),
        "tf_name": tf_name,
        "shell_name": shlex.quote(display_name),
        "shell_region": shlex.quote(region),
        "shell_resource_group": shlex.quote(resource_group),
        "shell_project_id": shlex.quote(project_id),
    }


class RemediationPatchBuilder:
    """Renders parameterized Bash remediation scripts and Terraform HCL patches."""

    def __init__(self, templates_dir: Optional[Path] = None):
        self.templates_dir = Path(templates_dir) if templates_dir else TEMPLATES_DIR
        self.env = Environment(
            loader=FileSystemLoader(str(self.templates_dir)),
            autoescape=False,
            trim_blocks=True,
            lstrip_blocks=True,
        )

    def build(
        self,
        clusters: Iterable[FindingCluster],
        output_dir: Optional[Path | str] = None,
    ) -> RemediationArtifacts:
        cluster_list = list(clusters)
        items: List[Dict[str, Any]] = []
        mapped_clusters: List[str] = []
        fallback_clusters: List[str] = []

        for cluster in cluster_list:
            recipe = _resolve_recipe(cluster)
            if recipe == "manual_fallback":
                fallback_clusters.append(cluster.cluster_id)
            else:
                mapped_clusters.append(cluster.cluster_id)

            entries = cluster.resource_entries or [
                {"resource_id": res, "resource_arn": None, "region": None, "account_id": None}
                for res in (cluster.affected_resources or ["unknown-resource"])
            ]

            if recipe == "aws_ebs_default_encryption" and cluster.regions:
                entries = [
                    {
                        "resource_id": reg,
                        "resource_arn": None,
                        "region": reg,
                        "account_id": cluster.account_ids[0] if cluster.account_ids else None,
                    }
                    for reg in cluster.regions
                ]

            targets = [
                _extract_target_context(recipe, cluster, entry, idx)
                for idx, entry in enumerate(entries, start=1)
            ]
            items.append({"cluster": cluster, "recipe": recipe, "targets": targets})

        bash_script = self.env.get_template("remediate_cli.sh.j2").render(items=items)
        terraform_hcl = self.env.get_template("terraform_patches.tf.j2").render(items=items)

        bash_path_str: Optional[str] = None
        tf_path_str: Optional[str] = None
        if output_dir is not None:
            out = Path(output_dir)
            out.mkdir(parents=True, exist_ok=True)
            bash_file = out / "remediate_cli.sh"
            tf_file = out / "terraform_patches.tf"
            bash_file.write_text(bash_script, encoding="utf-8")
            tf_file.write_text(terraform_hcl, encoding="utf-8")
            bash_path_str = str(bash_file)
            tf_path_str = str(tf_file)

        return RemediationArtifacts(
            bash_script=bash_script,
            terraform_hcl=terraform_hcl,
            mapped_clusters=mapped_clusters,
            fallback_clusters=fallback_clusters,
            bash_path=bash_path_str,
            terraform_path=tf_path_str,
        )


def build_remediation_patches(
    clusters: Iterable[FindingCluster],
    output_dir: Optional[Path | str] = None,
) -> RemediationArtifacts:
    """Convenience wrapper rendering remediation scripts and Terraform patches."""
    return RemediationPatchBuilder().build(clusters, output_dir=output_dir)
