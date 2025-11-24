#!/usr/bin/env python3
import argparse
import logging
import json
from typing import List, Optional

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
        "vm": "compute", "compute": "compute",
        "iam": "identity", "identity": "identity",
        "storage": "storage", "blob": "storage",
        "network": "network", "nsg": "network",
    }
    out = []
    for s in normalized:
        mapped = mapping.get(s)
        if mapped and mapped not in out:
            out.append(mapped)
    return out if out else ["all"]

def translate_gcp_services(raw: Optional[List[str]]) -> Optional[List[str]]:
    # keep mapping short names -> rule service groups used by rules.yaml
    if not raw:
        return ["all"]
    normalized = [s.lower() for s in raw]
    if "all" in normalized:
        return ["all"]
    mapping = {
        "vm": "compute", "compute": "compute",
        "iam": "iam", "iam": "iam",
        "storage": "storage", "bucket": "storage",
        "network": "network", "fw": "network",
    }
    out = []
    for s in normalized:
        mapped = mapping.get(s)
        if mapped and mapped not in out:
            out.append(mapped)
    return out if out else ["all"]

def run_aws(args) -> List[dict]:
    aws = AWSScanner(rules_path=args.rules)
    services = args.aws_services if args.aws_services else None
    aws.scan(services=services)
    aws.print_findings()
    if args.file:
        out = args.file.replace('.json', '_aws.json')
        aws.generate_report(out, fmt=args.output)
        print(f"[+] AWS findings saved to {out}")
    return aws.findings

def run_azure(args) -> List[dict]:
    services = translate_azure_services(args.azure_services)
    az = AzureScanner(subscription_id=args.azure_sub, rules_path=args.rules, prefer_cli_cred=True)
    az.scan(services=None if services == ["all"] else services)
    az.print_findings()
    if args.file:
        out = args.file.replace('.json', '_azure.json')
        az.generate_report(out, fmt=args.output)
        print(f"[+] Azure findings saved to {out}")
    return az.findings

def run_gcp(args) -> List[dict]:
    services = translate_gcp_services(args.gcp_services)
    gcp = GCPScanner(project=args.gcp_project, rules_path=args.rules)
    # pass None (or ["all"]) to run all rules if translate returned ["all"]
    gcp.scan(services=None if services == ["all"] else services)
    gcp.print_findings()
    if args.file:
        out = args.file.replace('.json', '_gcp.json')
        gcp.generate_report(out, fmt=args.output)
        print(f"[+] GCP findings saved to {out}")
    return gcp.findings

def main():
    parser = argparse.ArgumentParser(description="Multi-Cloud Misconfiguration Detector")
    parser.add_argument("--provider", nargs="+", choices=["aws", "azure", "gcp", "all"], default=["aws"],
                        help="Which cloud provider(s) to scan")
    parser.add_argument("--output", choices=["json", "csv", "pretty"], default="json", help="Output format")
    parser.add_argument("--file", help="File to save combined findings (e.g., findings.json)")
    parser.add_argument("--rules", default="rules.yaml", help="Path to rules.yaml")

    parser.add_argument("--aws-services", nargs="*", help="AWS services to scan (s3, ec2, iam)")
    parser.add_argument("--azure-services", nargs="*", help="Azure services to scan (vm, iam, storage, network) or 'all'")
    parser.add_argument("--azure-sub", help="Azure subscription id to scan (optional).")
    parser.add_argument("--gcp-project", help="GCP project id")
    parser.add_argument("--gcp-creds", help="Path to GCP service account JSON (optional)")
    parser.add_argument("--gcp-services", nargs="*", help="GCP services to scan (compute, storage, iam, network) or 'all'")

    parser.add_argument("--verbose", action="store_true", help="Enable verbose logging")
    parser.add_argument("--quiet", action="store_true", help="Suppress SDK progress logs; show only summary and findings")
    args = parser.parse_args()

    configure_logging(args.verbose, args.quiet)

    providers = args.provider
    if "all" in providers:
        providers = ["aws", "azure", "gcp"]

    combined_findings = []

    if "aws" in providers:
        print("\n=== Running AWS Scanner ===")
        try:
            aws_findings = run_aws(args)
            combined_findings.extend(aws_findings)
        except Exception as e:
            logging.exception("AWS scan failed: %s", e)

    if "azure" in providers:
        print("\n=== Running Azure Scanner ===")
        try:
            az_findings = run_azure(args)
            combined_findings.extend(az_findings)
        except Exception as e:
            logging.exception("Azure scan failed: %s", e)

    if "gcp" in providers:
        print("\n=== Running GCP Scanner ===")
        try:
            gcp_findings = run_gcp(args)
            combined_findings.extend(gcp_findings)
        except Exception as e:
            logging.exception("GCP scan failed: %s", e)

    if args.file and args.output == "json":
        try:
            with open(args.file, "w") as fh:
                json.dump(combined_findings, fh, indent=2)
            print(f"[+] Combined findings saved to {args.file}")
        except Exception as e:
            logging.exception("Failed to save combined findings: %s", e)

    if not combined_findings:
        print("\nNo misconfigurations found.")
    else:
        print(f"\nTotal combined findings: {len(combined_findings)}")

if __name__ == "__main__":
    main()
