# HANDOFF.md — Architecture & Development Rules (`v1.1.0` -> `v2.0.0`)

## 1. Project Overview & Pivot Goal

This repository started as **Cloud Misconfiguration Detector (`v1.1.0`)**, an offline-tested CLI scanner for AWS, Azure, and GCP driven by a declarative YAML rule engine (`rules.yaml`, `rule_loader.py`, `rule_engine.py`).

For **`v2.0.0`**, the project pivots from adding bespoke cloud provider checks to becoming a unified **security finding orchestration, remediation, diffing, hybrid host auditing, and reporting platform**:

- **Orchestration & OCSF Ingestion**: Ingest standardized OCSF outputs (starting with Prowler OCSF) rather than reimplementing provider checks.
- **Root-Cause Deduplication**: Collapse redundant or overlapping findings onto shared underlying root causes.
- **Remediation Patch Builder**: Generate actionable remediation patches/artifacts from findings.
- **Baseline-vs-Retest Differ**: Compare baseline scans against retest scans to track resolved, persisting, and newly introduced issues.
- **White-Label Reporting**: Render client-ready reports via **Jinja2 HTML -> Playwright Chromium PDF**, with an **HTML fallback** when Playwright/Chromium is unavailable.
- **Read-Only Hybrid VPS/Linux Host Auditor**: Inspect VPS/Linux host configuration safely in strict read-only mode.

> **Scope Rule:** **DO NOT add raw AWS/Azure/GCP checks from scratch.** New cloud posture coverage must come through OCSF ingestion (e.g., Prowler OCSF) and orchestration.

---

## 2. Hard Constraints

1. **Preserve Baseline Test Stability**: All **45 existing offline tests** in `tests/` must continue passing at every phase (`venv\Scripts\python.exe -m pytest -v`). Do not break existing v1.1.0 CLI options, `RuleLoader`, `RuleEngine`, `CloudScanner`, or scanner module contracts.
2. **Package Structure**: All new `v2.0.0` modules must live under a clean `src/` package (`src/__init__.py` with domain subpackages).
3. **PDF Generation Stack**: Use **Jinja2 HTML -> Playwright Chromium** (`playwright`) — **never WeasyPrint**. Always provide a clean **HTML fallback** if Playwright/Chromium is not installed or unavailable at runtime.
4. **OCI Demo Isolation**: Any OCI demo portal/bundle (`deploy/oci/`) must be **strictly isolated**, bound exclusively to **`127.0.0.1:8088`**, and contain **zero client data**.
5. **Read-Only Host Auditing**: The hybrid VPS/Linux host auditor (`src/scanners/vps_host_auditor.py`) must be strictly read-only (no destructive or state-mutating operations).
6. **False-Positive Discipline (`v1.1.0` Baseline Guarantee)**:
   - Keep strict separation between booleans and numbers (`0 != False`, `1 != True`) in rule evaluation.
   - Treat unverified, missing, or permission-denied (`AccessDenied` / `Forbidden`) states as `None` (unknown) rather than emitting false-positive findings.

---

## 3. `v1.1.0` Baseline Inventory

| Component | Path | Purpose |
| :--- | :--- | :--- |
| CLI Entrypoint | `main.py` | Parses `--provider`, `--output` (`json`/`csv`/`pretty`), `--file`, `--rules`, and service/credential flags; aggregates combined findings and writes non-colliding per-provider outputs (`build_provider_output_filename()`). |
| Rule Loader | `rule_loader.py` | `RuleLoader` and `RuleValidationError`; validates required fields (`id`, `resource_type`, `conditions`), unique rule IDs, severities (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), and supported operators. |
| Rule Engine | `rule_engine.py` | `RuleEngine`; evaluates `any` OR blocks, AND conditions, and operators (`eq`, `ne`, `gt`, `gte`, `lt`, `lte`, `in`, `not_in`, `contains`) with strict bool/int separation and `None`-safe matching. |
| Rule Catalog | `rules.yaml` | 15 baseline checks across AWS (`AWS-S3-001..003`, `AWS-IAM-001`, `AWS-EC2-001`), Azure (`AZ-STG-001..002`, `AZ-NSG-001`, `AZ-VM-001`, `AZ-ID-001`), and GCP (`GCP-SB-001..002`, `GCP-FW-001`, `GCP-VM-001`, `GCP-IAM-001`). |
| Core & Scanners | `cloud_scanner/` | `core.py` (`CloudScanner` finding store, deduplication on `(cloud, service, resource, rule_id)`, JSON/CSV/pretty writers), plus `aws_scanner.py`, `azure_scanner.py`, `gcp_scanner.py`. |
| Offline Tests | `tests/` | `conftest.py`, `sdk_stubs.py`, and 5 test modules (`test_rule_engine.py`, `test_aws_scanner.py`, `test_azure_scanner.py`, `test_gcp_scanner.py`, `test_cli_and_reporting.py`) running 100% offline. |

---

## 4. `v2.0.0` Phased Delivery Roadmap

Target package layout uses `src/__init__.py`:

```text
Phase 0: CI + baseline
   │     (CI workflow, compile + test gate keeping all 45 baseline tests green)
   ▼
Phase 1: src/ingestors/prowler_ocsf.py
   │     (Ingest Prowler OCSF JSON/JSONL findings into normalized schema)
   ▼
Phase 2: src/engine/deduplicator.py
   │     (Root-cause deduplication across multi-source findings)
   ▼
Phase 3: src/remediation/patch_builder.py
   │     (Generate remediation patches/playbooks without mutating target infra)
   ▼
Phase 4: src/engine/differ.py
   │     (Baseline-vs-retest finding comparison: fixed, persisting, regressed)
   ▼
Phase 5: src/reporting/pdf_generator.py
   │     (White-label Jinja2 HTML -> Playwright Chromium PDF + HTML fallback)
   ▼
Phase 6: src/scanners/vps_host_auditor.py
   │     (Read-only hybrid VPS/Linux host security posture auditor)
   ▼
Phase 7: Unified CLI + deploy/oci/ ARM64 demo bundle
         (Unified CLI orchestration; isolated demo bound to 127.0.0.1:8088, zero client data)
```

---

## 5. Phase Progress Checklist

- [x] **Phase 0**: Baseline verification + `.github/workflows/ci.yml` (45/45 baseline tests)
- [x] **Phase 1**: OCSF & Native Ingestor (`src/ingestors/prowler_ocsf.py`) (50/50 tests)
- [x] **Phase 2**: Root-Cause Deduplicator (`src/engine/deduplicator.py`) (53/53 tests)
- [x] **Phase 3**: Remediation Patch Builder (`src/remediation/patch_builder.py`) (56/56 tests)
- [x] **Phase 4**: Baseline vs. Retest Differ (`src/engine/differ.py`) (59/59 tests)
- [x] **Phase 5**: White-Label Report Compiler (`src/reporting/pdf_generator.py`) (62/62 tests)
- [x] **Phase 6**: Hybrid VPS / Linux Host Gap Auditor (`src/scanners/vps_host_auditor.py`) (65/65 tests)
- [x] **Phase 7**: Unified CLI (`main.py`) + Isolated OCI ARM64 Demo Bundle (`deploy/oci/`) (69/69 tests)

---

## 6. Standard Verification Commands (Windows)

Compile check across v1.1.0 modules:
```powershell
venv\Scripts\python.exe -m py_compile main.py rule_loader.py rule_engine.py cloud_scanner/core.py cloud_scanner/aws_scanner.py cloud_scanner/azure_scanner.py cloud_scanner/gcp_scanner.py
```

Run offline test suite:
```powershell
venv\Scripts\python.exe -m pytest -v
```
