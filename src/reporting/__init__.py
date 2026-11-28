"""White-label executive HTML/PDF report compiler with compliance crosswalk."""

from src.reporting.pdf_generator import (
    ComplianceMappingEntry,
    ReportBranding,
    ReportResult,
    build_compliance_crosswalk,
    compile_report,
    load_compliance_map,
    render_executive_html,
)

__all__ = [
    "ComplianceMappingEntry",
    "ReportBranding",
    "ReportResult",
    "build_compliance_crosswalk",
    "compile_report",
    "load_compliance_map",
    "render_executive_html",
]
