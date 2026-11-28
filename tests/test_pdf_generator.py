from datetime import date
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from src.engine.differ import diff_findings
from src.ingestors.prowler_ocsf import ingest_file
from src.reporting.pdf_generator import compile_report, render_executive_html

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


def test_render_executive_html_includes_branding_crosswalk_and_diff(tmp_path):
    findings = ingest_file(FIXTURES_DIR / "sample_prowler_ocsf.json")
    logo_file = tmp_path / "logo.png"
    logo_file.write_bytes(b"\x89PNG\r\n\x1a\nfakepng")

    diff_res = diff_findings(findings, findings[2:], as_of=date(2026, 11, 28))
    html, scorecard, top_fixes, crosswalk = render_executive_html(
        findings,
        client_name="Acme Corp <Sec>",
        prepared_by="SecOps Advisory",
        logo=str(logo_file),
        brand_color="#1d4ed8",
        diff_result=diff_res,
    )

    assert scorecard.total_fail == 4
    assert scorecard.total_pass == 1
    assert scorecard.critical_count == 1
    assert len(top_fixes) == 4
    assert len(crosswalk) == 4

    # HTML escaping and white-label fields
    assert "Acme Corp &lt;Sec&gt;" in html
    assert "SecOps Advisory" in html
    assert "--brand: #1d4ed8;" in html
    assert "data:image/png;base64," in html

    # Compliance frameworks including Sri Lanka PDPA
    assert "CIS AWS" in html
    assert "ISO/IEC 27001:2022" in html
    assert "SOC 2" in html
    assert "SL PDPA No. 9 of 2022" in html

    # Day-30 diff section
    assert "Baseline vs. Retest Comparison" in html
    assert "Fix Rate:" in html


def test_compile_report_falls_back_to_html_when_chromium_unavailable(tmp_path):
    findings = ingest_file(FIXTURES_DIR / "sample_prowler_ocsf.json")
    pdf_out = tmp_path / "client_report.pdf"

    with patch("src.reporting.pdf_generator._render_pdf_via_playwright", side_effect=RuntimeError("Executable doesn't exist")):
        result = compile_report(findings, pdf_out, client_name="Lanka FinTech")

    assert result.fallback_used is True
    assert result.format == "html"
    assert result.pdf_path is None
    assert result.warning is not None and "fallback" in result.warning.lower()
    assert Path(result.html_path).is_file()
    assert "Lanka FinTech" in Path(result.html_path).read_text(encoding="utf-8")


def test_compile_report_writes_pdf_when_playwright_succeeds(tmp_path):
    findings = ingest_file(FIXTURES_DIR / "sample_native.json")
    pdf_out = tmp_path / "exec_report.pdf"

    fake_page = MagicMock()
    fake_page.pdf.side_effect = lambda **kwargs: Path(kwargs["path"]).write_bytes(b"%PDF-1.4\n%mock")
    fake_browser = MagicMock()
    fake_browser.new_page.return_value = fake_page
    fake_pw = SimpleNamespace(chromium=SimpleNamespace(launch=MagicMock(return_value=fake_browser)))
    fake_cm = MagicMock()
    fake_cm.__enter__.return_value = fake_pw
    fake_cm.__exit__.return_value = None

    with patch("playwright.sync_api.sync_playwright", return_value=fake_cm):
        result = compile_report(findings, pdf_out, brand_color="invalid-color")

    assert result.fallback_used is False
    assert result.format == "pdf"
    assert Path(result.pdf_path).is_file()
    assert Path(result.html_path).is_file()
    # Invalid hex falls back safely to #0f4c81
    assert "--brand: #0f4c81;" in Path(result.html_path).read_text(encoding="utf-8")
