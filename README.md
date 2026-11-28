# Cloud Misconfiguration Detector (`v2.0.0`)

A zero-persistence security orchestration, OCSF ingestion, root-cause deduplication, remediation patch building, baseline-vs-retest diffing, white-label reporting, and read-only hybrid VPS auditing CLI ("7-Day Cloud & VPS Security Readiness Sprint"), paired with an isolated ARM64 Docker demo portal.

## Core Capabilities

- **OCSF & Native Ingestion (`src/ingestors/prowler_ocsf.py`)**: Normalizes Prowler v5 `json-ocsf` (OCSF v1.3.0 JSON arrays or JSONL) and native `cloud_scanner` JSON findings into a strict Pydantic v2 `UnifiedFinding` schema.
- **Root-Cause Deduplication (`src/engine/deduplicator.py`)**: Collapses multi-region/multi-resource `FAIL` findings by `(provider, check_id)` into prioritized `FindingCluster` objects with deterministic risk scoring.
- **Remediation Patch Builder (`src/remediation/patch_builder.py`)**: Uses Jinja2 templates to render parameterized `remediate_cli.sh` (`DRY_RUN=true` default) and `terraform_patches.tf` with fallback comments for unmapped checks.
- **Baseline vs. Retest Differ (`src/engine/differ.py`)**: Compares baseline and retest findings with optional expiring `mutelist.yaml` rules (`FIXED`, `STILL_OPEN`, `REGRESSED`, `MUTED`, `EXPIRED_MUTE`).
- **White-Label Report Compiler (`src/reporting/pdf_generator.py`)**: Renders an executive HTML scorecard, CIS / ISO 27001 / SOC 2 / Sri Lanka PDPA (No. 9 of 2022) compliance crosswalk, and optional Day-30 diff via Jinja2 -> Playwright Chromium PDF (with automatic `.html` fallback if Chromium binaries are unavailable).
- **Read-Only Hybrid VPS Host Auditor (`src/scanners/vps_host_auditor.py`)**: Audits Ubuntu/Debian VPS hosts without mutations for Docker-UFW iptables bypasses, SSH hardening drift, exposed local databases (`5432`, `3306`, `27017`, `6379`), unattended upgrades, world-readable private keys, and kernel sysctl hygiene.
- **Backward-Compatible Legacy Multi-Cloud Scanner (`v1.1.0`)**: Preserves `--provider aws|azure|gcp|all` and `rules.yaml` YAML checks untouched.

---

## Setup

### Windows (PowerShell)
```powershell
python -m venv venv
venv\Scripts\python.exe -m pip install -r requirements.txt
# Optional for PDF output (otherwise HTML fallback is used automatically):
venv\Scripts\python.exe -m playwright install chromium
```

### Linux / Oracle Cloud Ubuntu
```bash
python3 -m venv venv
./venv/bin/pip install -r requirements.txt
# Optional for PDF output:
./venv/bin/playwright install chromium
```

---

## Prowler v5 Docker Integration + v2.0 Sprint Pipeline

1. Run Prowler v5 in Docker to produce OCSF JSON (`prowler-output.ocsf.json`):
```bash
docker run --rm --env-file aws.env \
  -v "$(pwd)/prowler_out:/home/prowler/output" \
  toniblyx/prowler:5.0.0 aws -M json-ocsf -o /home/prowler/output
```

2. Run the full zero-persistence Readiness Sprint pipeline:

**Windows (PowerShell):**
```powershell
venv\Scripts\python.exe main.py sprint-run `
  --inputs tests\fixtures\sample_prowler_ocsf.json tests\fixtures\sample_native.json `
  --out-dir .\sprint_output `
  --client-name "Acme Lanka (Pvt) Ltd" `
  --prepared-by "Cloud Readiness Advisory" `
  --brand-color "#0f4c81"
```

**Linux / OCI Ubuntu (including read-only local VPS audit):**
```bash
./venv/bin/python main.py sprint-run \
  --inputs ./prowler_out/*.ocsf.json \
  --include-vps \
  --out-dir ./sprint_output \
  --client-name "Acme Lanka (Pvt) Ltd" \
  --prepared-by "Cloud Readiness Advisory"
```

---

## Individual Subcommands

```powershell
# 1. Normalize OCSF or native JSON findings
venv\Scripts\python.exe main.py ingest --input tests\fixtures\sample_prowler_ocsf.json -o normalized.json

# 2. Collapse FAIL findings into prioritized clusters
venv\Scripts\python.exe main.py dedup --input normalized.json -o clusters.json --limit 10

# 3. Generate safe Bash (DRY_RUN=true) + Terraform patches
venv\Scripts\python.exe main.py remediate --input clusters.json --out-dir .\remediation_out

# 4. Compare baseline vs retest with optional mutelist.yaml
venv\Scripts\python.exe main.py diff --baseline baseline.json --retest retest.json --mutelist mutelist.yaml -o diff.json

# 5. Compile white-label PDF / HTML executive report
venv\Scripts\python.exe main.py report --input normalized.json --client-name "Acme Corp" -o executive_report.pdf

# 6. Run read-only VPS host audit (Linux/OCI host)
./venv/bin/python main.py audit-vps -o vps_findings.json
```

---

## Legacy v1.1.0 Cloud Scanner Usage (Preserved)

```powershell
venv\Scripts\python.exe main.py --provider all --output csv --file report.csv
venv\Scripts\python.exe main.py --provider aws --aws-services s3 ec2 iam --output json --file aws.json
```

---

## Isolated OCI ARM64 Demo Portal (`deploy/oci/`)

Serves a sanitized, zero-client-data demo portal generated strictly from offline fixtures and a stateless `/api/sprint-intake` webhook. Binds exclusively to `127.0.0.1:8088` to prevent Docker from bypassing UFW.

```bash
# On Oracle Cloud ARM64 Ubuntu server:
export TELEGRAM_BOT_TOKEN="123456:your-bot-token"   # optional
export TELEGRAM_CHAT_ID="987654321"               # optional

docker compose -f deploy/oci/docker-compose.demo.yml up -d --build
curl -fsS http://127.0.0.1:8088/healthz
```

Append `deploy/oci/Caddyfile.snippet` to `/etc/caddy/Caddyfile` and reload Caddy (`sudo systemctl reload caddy`).

---

## Automated Verification

```powershell
venv\Scripts\python.exe -m pytest -v
```
