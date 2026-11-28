"""White-label Jinja2 HTML -> Playwright Chromium PDF report compiler with HTML fallback."""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import logging
import mimetypes
from pathlib import Path
import re
from typing import Any, Dict, Iterable, List, Optional, Union

from jinja2 import Environment, FileSystemLoader, select_autoescape
from pydantic import BaseModel, Field, field_validator
import yaml

from src.engine.deduplicator import FindingCluster, deduplicate_findings, top_critical_fixes, total_risk_score
from src.engine.differ import DiffResult
from src.ingestors.prowler_ocsf import UnifiedFinding, ingest_findings

logger = logging.getLogger(__name__)

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
DEFAULT_COMPLIANCE_MAP_PATH = Path(__file__).resolve().parent / "compliance_map.yaml"
_HEX_COLOR_RE = re.compile(r"^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})$")


class ReportBranding(BaseModel):
    """White-label branding options for executive HTML/PDF reports."""

    client_name: str = "Confidential Client"
    prepared_by: str = "Security Readiness Team"
    brand_color: str = "#0f4c81"
    logo_data_uri: Optional[str] = None

    @field_validator("brand_color", mode="before")
    @classmethod
    def _validate_brand_color(cls, value: Any) -> str:
        raw = str(value or "#0f4c81").strip()
        if _HEX_COLOR_RE.match(raw):
            return raw
        return "#0f4c81"


class ComplianceMappingEntry(BaseModel):
    """Crosswalk row linking a cluster to CIS, ISO 27001, SOC 2, and Sri Lanka PDPA."""

    cluster_id: str
    check_id: str
    severity: str
    cis: str
    iso27001: str
    soc2: str
    sri_lanka_pdpa: str


class ExecutiveScorecard(BaseModel):
    """Top-level numeric metrics shown on the executive scorecard."""

    total_findings: int
    total_fail: int
    total_pass: int
    total_manual: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    info_count: int
    cluster_count: int
    aggregate_risk_score: float


class ReportResult(BaseModel):
    """Result metadata returned after compiling HTML/PDF output."""

    output_path: str
    format: str
    html_path: str
    pdf_path: Optional[str] = None
    fallback_used: bool = False
    warning: Optional[str] = None
    scorecard: ExecutiveScorecard
    top_fixes_count: int
    crosswalk_count: int


def resolve_logo_data_uri(logo: Optional[str]) -> Optional[str]:
    """Convert a local image path, base64 payload, or data URI into a safe data URI."""
    if not logo:
        return None
    raw = str(logo).strip()
    if not raw:
        return None
    if raw.startswith("data:image/"):
        return raw

    candidate = Path(raw)
    if candidate.is_file():
        mime, _ = mimetypes.guess_type(str(candidate))
        mime = mime or "image/png"
        encoded = base64.b64encode(candidate.read_bytes()).decode("ascii")
        return f"data:{mime};base64,{encoded}"

    # Treat non-file base64 payload as PNG data URI if valid base64 chars
    if re.fullmatch(r"[A-Za-z0-9+/=\s]+", raw):
        compact = re.sub(r"\s+", "", raw)
        return f"data:image/png;base64,{compact}"
    return None


def load_compliance_map(path: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    """Load configurable compliance framework crosswalk from YAML."""
    map_path = Path(path) if path else DEFAULT_COMPLIANCE_MAP_PATH
    loaded = yaml.safe_load(map_path.read_text(encoding="utf-8")) or {}
    if not isinstance(loaded, dict):
        raise ValueError(f"Expected mapping in compliance map {map_path}")
    return loaded


def _resolve_compliance_row(cluster: FindingCluster, compliance_map: Dict[str, Any]) -> ComplianceMappingEntry:
    checks = compliance_map.get("checks") or {}
    if cluster.check_id in checks and isinstance(checks[cluster.check_id], dict):
        matched = checks[cluster.check_id]
    else:
        matched = None
        haystack = f"{cluster.check_id} {cluster.title} {' '.join(cluster.compliance_tags)}".lower()
        for rule in compliance_map.get("keyword_defaults") or []:
            kws = [str(k).lower() for k in (rule.get("keywords") or [])]
            if any(k in haystack for k in kws):
                matched = rule
                break
        if matched is None:
            matched = compliance_map.get("fallback") or {}

    return ComplianceMappingEntry(
        cluster_id=cluster.cluster_id,
        check_id=cluster.check_id,
        severity=cluster.severity,
        cis=str(matched.get("cis") or "CIS Baseline"),
        iso27001=str(matched.get("iso27001") or "ISO/IEC 27001:2022"),
        soc2=str(matched.get("soc2") or "SOC 2"),
        sri_lanka_pdpa=str(matched.get("sri_lanka_pdpa") or "SL PDPA No. 9 of 2022 §12"),
    )


def build_compliance_crosswalk(
    clusters: Iterable[FindingCluster],
    compliance_map: Optional[Dict[str, Any]] = None,
) -> List[ComplianceMappingEntry]:
    """Map deduplicated clusters to CIS, ISO 27001, SOC 2, and Sri Lanka PDPA."""
    cmap = compliance_map or load_compliance_map()
    return [_resolve_compliance_row(cluster, cmap) for cluster in clusters]


def build_scorecard(findings: List[UnifiedFinding], clusters: List[FindingCluster]) -> ExecutiveScorecard:
    fails = [f for f in findings if f.status == "FAIL"]
    passes = [f for f in findings if f.status == "PASS"]
    manuals = [f for f in findings if f.status == "MANUAL"]
    return ExecutiveScorecard(
        total_findings=len(findings),
        total_fail=len(fails),
        total_pass=len(passes),
        total_manual=len(manuals),
        critical_count=sum(1 for f in fails if f.severity == "CRITICAL"),
        high_count=sum(1 for f in fails if f.severity == "HIGH"),
        medium_count=sum(1 for f in fails if f.severity == "MEDIUM"),
        low_count=sum(1 for f in fails if f.severity == "LOW"),
        info_count=sum(1 for f in fails if f.severity == "INFO"),
        cluster_count=len(clusters),
        aggregate_risk_score=total_risk_score(clusters),
    )


def render_executive_html(
    findings: Iterable[Any],
    *,
    client_name: str = "Confidential Client",
    prepared_by: str = "Security Readiness Team",
    logo: Optional[str] = None,
    brand_color: str = "#0f4c81",
    diff_result: Optional[DiffResult] = None,
    compliance_map_path: Optional[Union[str, Path]] = None,
    templates_dir: Optional[Path] = None,
) -> tuple[str, ExecutiveScorecard, List[FindingCluster], List[ComplianceMappingEntry]]:
    """Render the white-label executive HTML report and compute report data models."""
    normalized = ingest_findings(list(findings))
    clusters = deduplicate_findings(normalized)
    top_fixes = top_critical_fixes(clusters, limit=10)
    scorecard = build_scorecard(normalized, clusters)
    cmap = load_compliance_map(compliance_map_path)
    crosswalk = build_compliance_crosswalk(top_fixes or clusters, compliance_map=cmap)

    branding = ReportBranding(
        client_name=client_name,
        prepared_by=prepared_by,
        brand_color=brand_color,
        logo_data_uri=resolve_logo_data_uri(logo),
    )

    tpl_dir = Path(templates_dir) if templates_dir else TEMPLATES_DIR
    env = Environment(
        loader=FileSystemLoader(str(tpl_dir)),
        autoescape=select_autoescape(["html", "xml"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    html = env.get_template("executive_report.html").render(
        branding=branding,
        scorecard=scorecard,
        top_fixes=top_fixes,
        crosswalk=crosswalk,
        diff_result=diff_result,
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
    )
    return html, scorecard, top_fixes, crosswalk


def _render_pdf_via_playwright(html_content: str, pdf_path: Path) -> None:
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        try:
            page = browser.new_page()
            page.set_content(html_content, wait_until="load")
            page.pdf(
                path=str(pdf_path),
                format="A4",
                print_background=True,
                margin={"top": "16mm", "right": "14mm", "bottom": "16mm", "left": "14mm"},
            )
        finally:
            browser.close()


def compile_report(
    findings: Iterable[Any],
    output_path: Union[str, Path],
    *,
    client_name: str = "Confidential Client",
    prepared_by: str = "Security Readiness Team",
    logo: Optional[str] = None,
    brand_color: str = "#0f4c81",
    diff_result: Optional[DiffResult] = None,
    compliance_map_path: Optional[Union[str, Path]] = None,
    prefer_pdf: bool = True,
) -> ReportResult:
    """
    Render executive HTML first, then convert to PDF via Playwright Chromium.
    Falls back cleanly to writing .html with a clear warning if Chromium is unavailable.
    """
    html_content, scorecard, top_fixes, crosswalk = render_executive_html(
        findings,
        client_name=client_name,
        prepared_by=prepared_by,
        logo=logo,
        brand_color=brand_color,
        diff_result=diff_result,
        compliance_map_path=compliance_map_path,
    )

    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    html_target = target.with_suffix(".html") if target.suffix.lower() != ".html" else target
    html_target.write_text(html_content, encoding="utf-8")

    want_pdf = prefer_pdf and target.suffix.lower() != ".html"
    if not want_pdf:
        return ReportResult(
            output_path=str(html_target),
            format="html",
            html_path=str(html_target),
            pdf_path=None,
            fallback_used=False,
            scorecard=scorecard,
            top_fixes_count=len(top_fixes),
            crosswalk_count=len(crosswalk),
        )

    pdf_target = target.with_suffix(".pdf")
    try:
        _render_pdf_via_playwright(html_content, pdf_target)
        return ReportResult(
            output_path=str(pdf_target),
            format="pdf",
            html_path=str(html_target),
            pdf_path=str(pdf_target),
            fallback_used=False,
            scorecard=scorecard,
            top_fixes_count=len(top_fixes),
            crosswalk_count=len(crosswalk),
        )
    except Exception as exc:
        warning = (
            f"Playwright Chromium PDF rendering unavailable ({exc}); "
            f"wrote HTML report fallback to {html_target}"
        )
        logger.warning(warning)
        return ReportResult(
            output_path=str(html_target),
            format="html",
            html_path=str(html_target),
            pdf_path=None,
            fallback_used=True,
            warning=warning,
            scorecard=scorecard,
            top_fixes_count=len(top_fixes),
            crosswalk_count=len(crosswalk),
        )
