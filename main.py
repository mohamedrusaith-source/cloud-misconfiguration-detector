#!/usr/bin/env python3
import argparse
import logging
import os
from typing import List, Optional

from cloud_scanner.core import CloudScanner
from cloud_scanner.aws_scanner import AWSScanner
from cloud_scanner.azure_scanner import AzureScanner
from cloud_scanner.gcp_scanner import GCPScanner


def configure_logging(verbose: bool, quiet: bool):
    if quiet:
        level = logging.CRITICAL
    else:
        level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(level=level, format="%(asctime)s | %(levelname)s | %(name)s | %(message)s")
    if not verbose and not quiet:
        logging.getLogger("azure").setLevel(logging.WARNING)
        logging.getLogger("botocore").setLevel(logging.WARNING)
        logging.getLogger("boto3").setLevel(logging.WARNING)
        logging.getLogger("azure.core.pipeline.policies.http_logging_policy").setLevel(logging.WARNING)


def translate_azure_services(raw: Optional[List[str]]) -> Optional[List[str]]:
    if not raw:
        return ["all"]
    normalized = [s.lower() for s in raw]
    if "all" in normalized:
        return ["all"]
    mapping = {
        "vm": "compute",
        "compute": "compute",
        "iam": "identity",
        "identity": "identity",
        "storage": "storage",
        "blob": "storage",
        "network": "network",
        "nsg": "network",
    }
    out = []
    for s in normalized:
        mapped = mapping.get(s)
        if mapped and mapped not in out:
            out.append(mapped)
    return out if out else ["all"]


def translate_gcp_services(raw: Optional[List[str]]) -> Optional[List[str]]:
    if not raw:
        return ["all"]
    normalized = [s.lower() for s in raw]
    if "all" in normalized:
        return ["all"]
    mapping = {
        "vm": "compute",
        "compute": "compute",
        "iam": "iam",
        "storage": "storage",
        "bucket": "storage",
        "network": "network",
        "fw": "network",
    }
    out = []
    for s in normalized:
        mapped = mapping.get(s)
        if mapped and mapped not in out:
            out.append(mapped)
    return out if out else ["all"]


def build_provider_output_filename(base_file: str, provider: str, output_fmt: str) -> str:
    """
    Construct a per-provider report filename without colliding across providers
    regardless of whether the user passed a .json, .csv, .txt, or extensionless filename.
    Examples:
      build_provider_output_filename("findings.json", "aws", "json") -> "findings_aws.json"
      build_provider_output_filename("report.csv", "azure", "csv")   -> "report_azure.csv"
    """
    root, ext = os.path.splitext(base_file)
    if not ext:
        default_ext = {"json": ".json", "csv": ".csv", "pretty": ".txt"}.get(output_fmt.lower(), ".json")
        ext = default_ext
    return f"{root}_{provider.lower()}{ext}"


def run_aws(args) -> List[dict]:
    aws = AWSScanner(rules_path=args.rules)
    services = args.aws_services if args.aws_services else None
    aws.scan(services=services)
    aws.print_findings()
    if args.file:
        out = build_provider_output_filename(args.file, "aws", args.output)
        aws.generate_report(out, fmt=args.output)
        print(f"[+] AWS findings saved to {out}")
    return aws.findings


def run_azure(args) -> List[dict]:
    services = translate_azure_services(args.azure_services)
    az = AzureScanner(subscription_id=args.azure_sub, rules_path=args.rules, prefer_cli_cred=True)
    az.scan(services=None if services == ["all"] else services)
    az.print_findings()
    if args.file:
        out = build_provider_output_filename(args.file, "azure", args.output)
        az.generate_report(out, fmt=args.output)
        print(f"[+] Azure findings saved to {out}")
    return az.findings


def run_gcp(args) -> List[dict]:
    services = translate_gcp_services(args.gcp_services)
    gcp = GCPScanner(
        project=args.gcp_project,
        rules_path=args.rules,
        creds_path=getattr(args, "gcp_creds", None),
    )
    gcp.scan(services=None if services == ["all"] else services)
    gcp.print_findings()
    if args.file:
        out = build_provider_output_filename(args.file, "gcp", args.output)
        gcp.generate_report(out, fmt=args.output)
        print(f"[+] GCP findings saved to {out}")
    return gcp.findings


def main(argv: Optional[List[str]] = None):
    parser = argparse.ArgumentParser(description="Multi-Cloud Misconfiguration Detector")
    parser.add_argument(
        "--provider",
        nargs="+",
        choices=["aws", "azure", "gcp", "all"],
        default=["aws"],
        help="Which cloud provider(s) to scan",
    )
    parser.add_argument(
        "--output",
        choices=["json", "csv", "pretty"],
        default="json",
        help="Output format",
    )
    parser.add_argument("--file", help="File to save combined findings (e.g., findings.json)")
    parser.add_argument("--rules", default="rules.yaml", help="Path to rules.yaml")

    parser.add_argument("--aws-services", nargs="*", help="AWS services to scan (s3, ec2, iam)")
    parser.add_argument(
        "--azure-services",
        nargs="*",
        help="Azure services to scan (vm, iam, storage, network) or 'all'",
    )
    parser.add_argument("--azure-sub", help="Azure subscription id to scan (optional).")
    parser.add_argument("--gcp-project", help="GCP project id")
    parser.add_argument("--gcp-creds", help="Path to GCP service account JSON (optional)")
    parser.add_argument(
        "--gcp-services",
        nargs="*",
        help="GCP services to scan (compute, storage, iam, network) or 'all'",
    )

    parser.add_argument("--verbose", action="store_true", help="Enable verbose logging")
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress SDK progress logs; show only summary and findings",
    )
    args = parser.parse_args(argv)

    configure_logging(args.verbose, args.quiet)

    providers = args.provider
    if "all" in providers:
        providers = ["aws", "azure", "gcp"]

    combined_scanner = CloudScanner()

    if "aws" in providers:
        print("\n=== Running AWS Scanner ===")
        try:
            aws_findings = run_aws(args)
            for f in aws_findings:
                combined_scanner.add_finding(
                    f["cloud"], f["service"], f["resource"], f["rule_id"],
                    f["severity"], f["message"], f["remediation"], f.get("timestamp")
                )
        except Exception as e:
            logging.exception("AWS scan failed: %s", e)

    if "azure" in providers:
        print("\n=== Running Azure Scanner ===")
        try:
            az_findings = run_azure(args)
            for f in az_findings:
                combined_scanner.add_finding(
                    f["cloud"], f["service"], f["resource"], f["rule_id"],
                    f["severity"], f["message"], f["remediation"], f.get("timestamp")
                )
        except Exception as e:
            logging.exception("Azure scan failed: %s", e)

    if "gcp" in providers:
        print("\n=== Running GCP Scanner ===")
        try:
            gcp_findings = run_gcp(args)
            for f in gcp_findings:
                combined_scanner.add_finding(
                    f["cloud"], f["service"], f["resource"], f["rule_id"],
                    f["severity"], f["message"], f["remediation"], f.get("timestamp")
                )
        except Exception as e:
            logging.exception("GCP scan failed: %s", e)

    combined_findings = combined_scanner.findings

    if args.file:
        try:
            CloudScanner.write_findings_to_file(combined_findings, args.file, fmt=args.output)
            print(f"[+] Combined findings saved to {args.file}")
        except Exception as e:
            logging.exception("Failed to save combined findings: %s", e)

    if not combined_findings:
        print("\nNo misconfigurations found.")
    else:
        print(f"\nTotal combined findings: {len(combined_findings)}")

    return combined_findings


if __name__ == "__main__":
    main()
