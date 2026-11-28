import json
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch
import yaml

import main as cli_main
from deploy.oci.app import SprintIntakeRequest, load_demo_summary, process_sprint_intake
from deploy.oci.build_demo_assets import generate_demo_assets

ROOT_DIR = Path(__file__).resolve().parents[1]
FIXTURES_DIR = ROOT_DIR / "tests" / "fixtures"


def test_v2_cli_individual_subcommands_end_to_end(tmp_path):
    ocsf_fixture = str(FIXTURES_DIR / "sample_prowler_ocsf.json")
    native_fixture = str(FIXTURES_DIR / "sample_native.json")

    norm_path = tmp_path / "normalized.json"
    ingested = cli_main.main(["ingest", "--input", ocsf_fixture, native_fixture, "-o", str(norm_path)])
    assert len(ingested) == 9
    assert norm_path.is_file()

    clusters_path = tmp_path / "clusters.json"
    clusters = cli_main.main(["dedup", "--input", str(norm_path), "-o", str(clusters_path), "--limit", "5"])
    assert len(clusters) == 7
    assert clusters_path.is_file()

    rem_dir = tmp_path / "patches"
    rem_res = cli_main.main(["remediate", "--input", str(clusters_path), "--out-dir", str(rem_dir)])
    assert (rem_dir / "remediate_cli.sh").is_file()
    assert (rem_dir / "terraform_patches.tf").is_file()
    assert len(rem_res["mapped_clusters"]) >= 4

    diff_path = tmp_path / "diff.json"
    diff_res = cli_main.main([
        "diff",
        "--baseline", ocsf_fixture,
        "--retest", native_fixture,
        "--as-of", "2026-11-28",
        "-o", str(diff_path),
    ])
    assert diff_path.is_file()
    assert diff_res["summary"]["baseline_fail_count"] == 4

    report_path = tmp_path / "report.html"
    rep_res = cli_main.main([
        "report",
        "--input", str(norm_path),
        "--output", str(report_path),
        "--client-name", "Demo Bank",
        "--html-only",
    ])
    assert rep_res["format"] == "html"
    assert report_path.is_file()
    assert "Demo Bank" in report_path.read_text(encoding="utf-8")

    vps_out = tmp_path / "vps.json"
    vps_res = cli_main.main(["audit-vps", "--hostname", "test-vps", "--root-path", str(tmp_path), "-o", str(vps_out)])
    assert vps_out.is_file()
    assert len(vps_res) >= 3


def test_v2_cli_sprint_run_pipeline(tmp_path):
    out_dir = tmp_path / "sprint_bundle"
    with patch("src.reporting.pdf_generator._render_pdf_via_playwright", side_effect=RuntimeError("no browser")):
        res = cli_main.main([
            "sprint-run",
            "--inputs",
            str(FIXTURES_DIR / "sample_prowler_ocsf.json"),
            str(FIXTURES_DIR / "sample_native.json"),
            "--include-vps",
            "--vps-root",
            str(tmp_path),
            "--retest",
            str(FIXTURES_DIR / "sample_native.json"),
            "--out-dir",
            str(out_dir),
            "--client-name",
            "Lanka Holdings",
        ])

    assert (out_dir / "normalized_findings.json").is_file()
    assert (out_dir / "clusters.json").is_file()
    assert (out_dir / "remediate_cli.sh").is_file()
    assert (out_dir / "terraform_patches.tf").is_file()
    assert (out_dir / "diff.json").is_file()
    assert (out_dir / "executive_report.html").is_file()
    assert res["finding_count"] >= 9
    assert res["cluster_count"] >= 7


def test_oci_demo_bundle_isolation_assets_and_telegram_intake(tmp_path):
    # 1. Verify docker-compose binds strictly to 127.0.0.1:8088:8088
    compose_data = yaml.safe_load((ROOT_DIR / "deploy" / "oci" / "docker-compose.demo.yml").read_text(encoding="utf-8"))
    ports = compose_data["services"]["demo-portal"]["ports"]
    assert ports == ["127.0.0.1:8088:8088"]
    assert compose_data["services"]["demo-portal"]["read_only"] is True

    caddy_text = (ROOT_DIR / "deploy" / "oci" / "Caddyfile.snippet").read_text(encoding="utf-8")
    assert "reverse_proxy 127.0.0.1:8088" in caddy_text

    # 2. Build static sanitized demo assets
    assets = generate_demo_assets(tmp_path, fixtures_dir=FIXTURES_DIR)
    assert Path(assets["report_html"]).is_file()
    summary = load_demo_summary(tmp_path)
    assert summary["demo_only"] is True
    assert summary["client_data_present"] is False
    assert summary["scorecard"]["total_fail"] == 7

    # 3. Verify zero-persistence intake + optional Telegram forwarding
    intake = SprintIntakeRequest(
        name="Alex Perera",
        email="alex@example.lk",
        company="Example FinTech",
        environment_summary="AWS + 1 OCI ARM64 VPS",
    )
    sent_payloads = []

    def fake_poster(url: str, payload: dict[str, str]) -> int:
        sent_payloads.append((url, payload))
        return 200

    res_with_tg = process_sprint_intake(
        intake,
        bot_token="12345:FAKE_TOKEN",
        chat_id="99999",
        poster=fake_poster,
    )
    assert res_with_tg["accepted"] is True
    assert res_with_tg["persisted"] is False
    assert res_with_tg["telegram_notified"] is True
    assert len(sent_payloads) == 1
    assert "Example FinTech" in sent_payloads[0][1]["text"]

    res_no_tg = process_sprint_intake(intake, bot_token="", chat_id="", poster=fake_poster)
    assert res_no_tg["accepted"] is True
    assert res_no_tg["telegram_notified"] is False


def test_real_cli_subprocess_works_without_sdk_stubs(tmp_path):
    help_proc = subprocess.run(
        [sys.executable, str(ROOT_DIR / "main.py"), "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert help_proc.returncode == 0
    assert "sprint-run" in help_proc.stdout

    out_norm = tmp_path / "cli_norm.json"
    ingest_proc = subprocess.run(
        [
            sys.executable,
            str(ROOT_DIR / "main.py"),
            "ingest",
            "--input",
            str(FIXTURES_DIR / "sample_prowler_ocsf.json"),
            "-o",
            str(out_norm),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ingest_proc.returncode == 0
    assert out_norm.is_file()
    assert len(json.loads(out_norm.read_text(encoding="utf-8"))) == 6

