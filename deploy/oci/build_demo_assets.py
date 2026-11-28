"""Generate static sanitized demo artifacts from offline sample fixtures (zero client data)."""

from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Dict

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from src.engine.deduplicator import deduplicate_findings, top_critical_fixes
from src.ingestors.prowler_ocsf import ingest_file
from src.remediation.patch_builder import build_remediation_patches
from src.reporting.pdf_generator import compile_report


def generate_demo_assets(output_dir: Path, fixtures_dir: Path | None = None) -> Dict[str, str]:
    """Build sanitized HTML report, summary JSON, and remediation samples into output_dir."""
    fx_dir = fixtures_dir or (ROOT_DIR / "tests" / "fixtures")
    findings = ingest_file(fx_dir / "sample_prowler_ocsf.json") + ingest_file(fx_dir / "sample_native.json")
    clusters = deduplicate_findings(findings)
    top_fixes = top_critical_fixes(clusters, limit=10)

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    report_res = compile_report(
        findings,
        out / "demo_report.html",
        client_name="Sanitized Demo Corp",
        prepared_by="7-Day Cloud & VPS Security Readiness Sprint",
        brand_color="#0f4c81",
        prefer_pdf=False,
    )
    patches = build_remediation_patches(top_fixes, output_dir=out)

    summary = {
        "demo_only": True,
        "client_data_present": False,
        "scorecard": report_res.scorecard.model_dump(mode="json"),
        "top_fixes": [c.model_dump(mode="json") for c in top_fixes],
        "mapped_recipes": patches.mapped_clusters,
        "manual_fallbacks": patches.fallback_clusters,
    }
    summary_path = out / "demo_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    return {
        "report_html": report_res.html_path,
        "summary_json": str(summary_path),
        "remediate_sh": patches.bash_path or "",
        "terraform_tf": patches.terraform_path or "",
    }


if __name__ == "__main__":
    target = Path(__file__).resolve().parent / "static"
    generated = generate_demo_assets(target)
    print(json.dumps(generated, indent=2))
