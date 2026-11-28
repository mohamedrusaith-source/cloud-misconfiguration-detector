#!/usr/bin/env python3
import argparse
from datetime import date
import json
import logging
import os
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional

from cloud_scanner.core import CloudScanner

try:
    from cloud_scanner.aws_scanner import AWSScanner
    _AWS_IMPORT_ERROR: Optional[Exception] = None
except ImportError as exc:
    AWSScanner = None  # type: ignore[assignment]
    _AWS_IMPORT_ERROR = exc

try:
    from cloud_scanner.azure_scanner import AzureScanner
    _AZURE_IMPORT_ERROR: Optional[Exception] = None
except ImportError as exc:
    AzureScanner = None  # type: ignore[assignment]
    _AZURE_IMPORT_ERROR = exc

try:
    from cloud_scanner.gcp_scanner import GCPScanner
    _GCP_IMPORT_ERROR: Optional[Exception] = None
except ImportError as exc:
    GCPScanner = None  # type: ignore[assignment]
    _GCP_IMPORT_ERROR = exc

from src.engine.deduplicator import FindingCluster, deduplicate_findings, top_critical_fixes
from src.engine.differ import diff_findings
from src.ingestors.prowler_ocsf import UnifiedFinding, ingest_file
from src.remediation.patch_builder import build_remediation_patches
from src.reporting.pdf_generator import compile_report
from src.scanners.vps_host_auditor import audit_vps_host

V2_SUBCOMMANDS = {
    "ingest",
    "dedup",
    "remediate",
    "diff",
    "report",
    "audit-vps",
    "sprint-run",
}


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
    if AWSScanner is None:
        raise RuntimeError(f"AWSScanner unavailable: {_AWS_IMPORT_ERROR}")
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
    if AzureScanner is None:
        raise RuntimeError(f"AzureScanner unavailable: {_AZURE_IMPORT_ERROR}")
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
    if GCPScanner is None:
        raise RuntimeError(f"GCPScanner unavailable: {_GCP_IMPORT_ERROR}")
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


def _load_findings_from_paths(paths: List[str]) -> List[UnifiedFinding]:
    findings: List[UnifiedFinding] = []
    for path in paths:
        findings.extend(ingest_file(path))
    return findings


def _load_clusters_or_findings(paths: List[str]) -> List[FindingCluster]:
    clusters: List[FindingCluster] = []
    raw_findings: List[UnifiedFinding] = []

    for path in paths:
        text = Path(path).read_text(encoding="utf-8").strip()
        if not text:
            continue
        try:
            loaded = json.loads(text)
        except json.JSONDecodeError:
            raw_findings.extend(ingest_file(path))
            continue

        if (
            isinstance(loaded, list)
            and loaded
            and isinstance(loaded[0], dict)
            and "cluster_id" in loaded[0]
            and "affected_resources" in loaded[0]
        ):
            clusters.extend(FindingCluster.model_validate(item) for item in loaded)
        else:
            raw_findings.extend(ingest_file(path))

    if raw_findings:
        clusters.extend(deduplicate_findings(raw_findings))
    return clusters


def _write_json(path: str | Path, payload: Any) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return target


def _cmd_ingest(args) -> List[Dict[str, Any]]:
    findings = _load_findings_from_paths(args.input)
    serialized = [f.model_dump(mode="json") for f in findings]
    if args.output:
        out = _write_json(args.output, serialized)
        print(f"[+] Ingested {len(serialized)} findings -> {out}")
    else:
        print(json.dumps(serialized, indent=2))
    return serialized


def _cmd_dedup(args) -> List[Dict[str, Any]]:
    findings = _load_findings_from_paths(args.input)
    clusters = deduplicate_findings(findings)
    top_clusters = top_critical_fixes(clusters, limit=args.limit) if args.limit else clusters
    serialized = [c.model_dump(mode="json") for c in clusters]
    if args.output:
        out = _write_json(args.output, serialized)
        print(f"[+] Deduplicated {len(findings)} findings into {len(clusters)} cluster(s) -> {out}")
    else:
        print(f"[+] Deduplicated into {len(clusters)} cluster(s) (showing top {len(top_clusters)}):")
        for idx, c in enumerate(top_clusters, start=1):
            print(f"  {idx}. [{c.severity}] {c.cluster_id} (affected={c.affected_count}, risk={c.risk_score})")
    return serialized


def _cmd_remediate(args) -> Dict[str, Any]:
    clusters = _load_clusters_or_findings(args.input)
    artifacts = build_remediation_patches(clusters, output_dir=args.out_dir)
    print(
        f"[+] Generated remediation artifacts in {args.out_dir} "
        f"(mapped={len(artifacts.mapped_clusters)}, manual_fallback={len(artifacts.fallback_clusters)})"
    )
    return artifacts.model_dump(mode="json")


def _cmd_diff(args) -> Dict[str, Any]:
    baseline = ingest_file(args.baseline)
    retest = ingest_file(args.retest)
    ref_date = date.fromisoformat(args.as_of) if args.as_of else None
    result = diff_findings(baseline, retest, mutelist=args.mutelist, as_of=ref_date)
    print(result.format_terminal_summary())
    if args.output:
        out = result.write_json(args.output)
        print(f"[+] Diff JSON saved to {out}")
    return result.model_dump(mode="json")


def _cmd_report(args) -> Dict[str, Any]:
    findings = _load_findings_from_paths(args.input)
    diff_result = None
    if args.retest:
        diff_result = diff_findings(findings, ingest_file(args.retest), mutelist=args.mutelist)

    res = compile_report(
        findings,
        args.output,
        client_name=args.client_name,
        prepared_by=args.prepared_by,
        logo=args.logo,
        brand_color=args.brand_color,
        diff_result=diff_result,
        prefer_pdf=not args.html_only,
    )
    if res.warning:
        print(f"[!] {res.warning}")
    print(f"[+] Executive report written to {res.output_path} (format={res.format})")
    return res.model_dump(mode="json")


def _cmd_audit_vps(args) -> List[Dict[str, Any]]:
    findings = audit_vps_host(
        hostname=args.hostname,
        root_path=args.root_path,
        output_json_path=args.output,
    )
    serialized = [f.model_dump(mode="json") for f in findings]
    if args.output:
        print(f"[+] VPS host audit wrote {len(serialized)} finding(s) -> {args.output}")
    else:
        print(json.dumps(serialized, indent=2))
    return serialized


def _cmd_sprint_run(args) -> Dict[str, Any]:
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    findings: List[UnifiedFinding] = []
    if args.inputs:
        findings.extend(_load_findings_from_paths(args.inputs))
    if args.include_vps:
        findings.extend(audit_vps_host(root_path=args.vps_root))
    if not findings and not args.inputs and not args.include_vps:
        raise ValueError("sprint-run requires --inputs and/or --include-vps")

    norm_path = _write_json(out_dir / "normalized_findings.json", [f.model_dump(mode="json") for f in findings])
    clusters = deduplicate_findings(findings)
    clusters_path = _write_json(out_dir / "clusters.json", [c.model_dump(mode="json") for c in clusters])
    patches = build_remediation_patches(clusters, output_dir=out_dir)

    diff_result = None
    diff_path: Optional[str] = None
    if args.retest:
        diff_result = diff_findings(findings, ingest_file(args.retest), mutelist=args.mutelist)
        diff_path = str(diff_result.write_json(out_dir / "diff.json"))

    report_name = "executive_report.html" if args.html_only else "executive_report.pdf"
    report_res = compile_report(
        findings,
        out_dir / report_name,
        client_name=args.client_name,
        prepared_by=args.prepared_by,
        logo=args.logo,
        brand_color=args.brand_color,
        diff_result=diff_result,
        prefer_pdf=not args.html_only,
    )
    if report_res.warning:
        print(f"[!] {report_res.warning}")

    summary = {
        "normalized_findings_path": str(norm_path),
        "clusters_path": str(clusters_path),
        "remediate_sh_path": patches.bash_path,
        "terraform_tf_path": patches.terraform_path,
        "diff_path": diff_path,
        "report_path": report_res.output_path,
        "report_format": report_res.format,
        "finding_count": len(findings),
        "cluster_count": len(clusters),
    }
    print(f"[+] Sprint bundle created in {out_dir} (findings={len(findings)}, clusters={len(clusters)})")
    return summary


def _build_legacy_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Multi-Cloud Misconfiguration Detector & 7-Day Security Readiness Sprint CLI\n"
            "v2.0 subcommands: ingest | dedup | remediate | diff | report | audit-vps | sprint-run"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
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
    return parser


def _build_v2_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="main.py",
        description="7-Day Cloud & VPS Security Readiness Sprint v2.0 CLI",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_ingest = sub.add_parser("ingest", help="Normalize Prowler OCSF or native JSON findings")
    p_ingest.add_argument("--input", nargs="+", required=True, help="Input JSON/JSONL file(s)")
    p_ingest.add_argument("--output", "--out", "-o", help="Output normalized JSON path")
    p_ingest.set_defaults(func=_cmd_ingest)

    p_dedup = sub.add_parser("dedup", help="Collapse FAIL findings into root-cause clusters")
    p_dedup.add_argument("--input", nargs="+", required=True, help="Input finding JSON/JSONL file(s)")
    p_dedup.add_argument("--output", "--out", "-o", help="Output clusters JSON path")
    p_dedup.add_argument("--limit", type=int, default=10, help="Top critical fixes to display")
    p_dedup.set_defaults(func=_cmd_dedup)

    p_rem = sub.add_parser("remediate", help="Build parameterized Bash and Terraform remediation patches")
    p_rem.add_argument("--input", nargs="+", required=True, help="Input findings or clusters JSON/JSONL")
    p_rem.add_argument("--out-dir", default="remediation_out", help="Output directory for patches")
    p_rem.set_defaults(func=_cmd_remediate)

    p_diff = sub.add_parser("diff", help="Compare baseline vs retest findings with optional mutelist")
    p_diff.add_argument("--baseline", required=True, help="Baseline JSON/JSONL file")
    p_diff.add_argument("--retest", required=True, help="Retest JSON/JSONL file")
    p_diff.add_argument("--mutelist", help="Optional mutelist.yaml file")
    p_diff.add_argument("--as-of", help="Reference ISO date YYYY-MM-DD for mute expiry checks")
    p_diff.add_argument("--output", "--out", "-o", help="Optional output diff JSON path")
    p_diff.set_defaults(func=_cmd_diff)

    p_rep = sub.add_parser("report", help="Compile white-label executive HTML/PDF report")
    p_rep.add_argument("--input", nargs="+", required=True, help="Input findings JSON/JSONL file(s)")
    p_rep.add_argument("--output", "--out", "-o", default="security_readiness_report.pdf", help="Output .pdf or .html path")
    p_rep.add_argument("--client-name", default="Confidential Client", help="Client organization name")
    p_rep.add_argument("--prepared-by", default="Security Readiness Team", help="Advisory team name")
    p_rep.add_argument("--logo", help="Optional logo image path or data URI")
    p_rep.add_argument("--brand-color", default="#0f4c81", help="Hex brand accent color")
    p_rep.add_argument("--retest", help="Optional Day-30 retest JSON/JSONL for diff section")
    p_rep.add_argument("--mutelist", help="Optional mutelist.yaml when --retest is supplied")
    p_rep.add_argument("--html-only", action="store_true", help="Write HTML only without Playwright PDF")
    p_rep.set_defaults(func=_cmd_report)

    p_vps = sub.add_parser("audit-vps", help="Run read-only hybrid Linux/VPS host security audit")
    p_vps.add_argument("--hostname", help="Override detected hostname")
    p_vps.add_argument("--root-path", default="/", help="Host root filesystem path (default /)")
    p_vps.add_argument("--output", "--out", "-o", help="Output UnifiedFinding JSON path")
    p_vps.set_defaults(func=_cmd_audit_vps)

    p_sprint = sub.add_parser("sprint-run", help="Run full ingest -> dedup -> remediate -> diff -> report pipeline")
    p_sprint.add_argument("--inputs", nargs="*", default=[], help="Cloud OCSF or native JSON/JSONL files")
    p_sprint.add_argument("--include-vps", action="store_true", help="Include read-only local VPS host audit")
    p_sprint.add_argument("--vps-root", default="/", help="Root path for VPS auditor")
    p_sprint.add_argument("--retest", help="Optional retest JSON/JSONL for diff comparison")
    p_sprint.add_argument("--mutelist", help="Optional mutelist.yaml file")
    p_sprint.add_argument("--out-dir", default="sprint_output", help="Output bundle directory")
    p_sprint.add_argument("--client-name", default="Confidential Client", help="Client organization name")
    p_sprint.add_argument("--prepared-by", default="Security Readiness Team", help="Advisory team name")
    p_sprint.add_argument("--logo", help="Optional logo image path or data URI")
    p_sprint.add_argument("--brand-color", default="#0f4c81", help="Hex brand accent color")
    p_sprint.add_argument("--html-only", action="store_true", help="Write HTML report only")
    p_sprint.set_defaults(func=_cmd_sprint_run)

    return parser


def _run_legacy_cli(args) -> List[dict]:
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


def main(argv: Optional[List[str]] = None):
    args_list = list(sys.argv[1:] if argv is None else argv)

    if args_list and args_list[0] in V2_SUBCOMMANDS:
        v2_args = _build_v2_parser().parse_args(args_list)
        return v2_args.func(v2_args)

    legacy_args = _build_legacy_parser().parse_args(args_list)
    return _run_legacy_cli(legacy_args)


if __name__ == "__main__":
    main()
