import csv
import json
import os
import shutil
import tempfile
import unittest
from unittest.mock import patch, MagicMock

import tests.conftest  # noqa: F401
from cloud_scanner.core import CloudScanner
import main as cli_main

RULES_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "rules.yaml"))


class TestCLIAndReporting(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.mkdtemp(prefix="cmd_test_")

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_core_deduplication_across_all_providers(self):
        """Regression for DEF-15: CloudScanner.add_finding deduplicates identical findings."""
        scanner = CloudScanner()
        added1 = scanner.add_finding("Azure", "NSG", "nsg-1", "AZ-NSG-001", "HIGH", "Open inbound", "Fix it")
        added2 = scanner.add_finding("Azure", "NSG", "nsg-1", "AZ-NSG-001", "HIGH", "Open inbound", "Fix it")
        self.assertTrue(added1)
        self.assertFalse(added2)
        self.assertEqual(len(scanner.findings), 1)
        self.assertTrue(scanner.findings[0]["timestamp"].endswith("Z"))

    def test_generate_report_supports_json_csv_and_pretty_formats(self):
        """Regression for DEF-08: --output pretty with --file must not raise ValueError."""
        scanner = CloudScanner()
        scanner.add_finding("AWS", "S3", "bucket-1", "AWS-S3-001", "HIGH", "PAB disabled", "Enable PAB")

        json_path = os.path.join(self.temp_dir, "out.json")
        csv_path = os.path.join(self.temp_dir, "out.csv")
        pretty_path = os.path.join(self.temp_dir, "out.txt")

        scanner.generate_report(json_path, fmt="json")
        scanner.generate_report(csv_path, fmt="csv")
        scanner.generate_report(pretty_path, fmt="pretty")

        with open(json_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        self.assertEqual(len(data), 1)
        self.assertEqual(
            set(data[0].keys()),
            {"cloud", "service", "resource", "rule_id", "severity", "message", "remediation", "timestamp"},
        )

        with open(csv_path, "r", encoding="utf-8") as f:
            rows = list(csv.reader(f))
        self.assertEqual(rows[0], ["cloud", "service", "resource", "rule_id", "severity", "message", "remediation", "timestamp"])
        self.assertEqual(rows[1][0], "AWS")
        self.assertEqual(rows[1][3], "AWS-S3-001")

        with open(pretty_path, "r", encoding="utf-8") as f:
            pretty_text = f.read()
        self.assertIn("Cloud: AWS", pretty_text)
        self.assertIn("Rule: AWS-S3-001", pretty_text)

    @patch("main.GCPScanner")
    @patch("main.AzureScanner")
    @patch("main.AWSScanner")
    def test_multi_provider_csv_and_pretty_cli_does_not_overwrite_files(
        self, mock_aws_cls, mock_az_cls, mock_gcp_cls
    ):
        """
        Regression for DEF-08 & DEF-09:
        1. Running --provider all --output csv --file report.csv writes:
           - report_aws.csv
           - report_azure.csv
           - report_gcp.csv
           - report.csv (combined CSV with all 3 providers!)
        2. --gcp-creds is passed through to GCPScanner(creds_path=...).
        """
        def setup_mock_scanner(cls_mock, cloud, svc, res, rule_id):
            inst = CloudScanner()
            inst.scan = MagicMock(
                side_effect=lambda services=None: inst.add_finding(
                    cloud, svc, res, rule_id, "HIGH", f"{cloud} issue", f"Fix {cloud}"
                )
            )
            cls_mock.return_value = inst
            return inst

        setup_mock_scanner(mock_aws_cls, "AWS", "S3", "aws-bkt", "AWS-S3-001")
        setup_mock_scanner(mock_az_cls, "Azure", "NSG", "az-nsg", "AZ-NSG-001")
        setup_mock_scanner(mock_gcp_cls, "GCP", "StorageBucket", "gcp-bkt", "GCP-SB-001")

        combined_csv = os.path.join(self.temp_dir, "report.csv")
        cli_main.main([
            "--provider", "all",
            "--output", "csv",
            "--file", combined_csv,
            "--rules", RULES_PATH,
            "--gcp-project", "my-gcp-proj",
            "--gcp-creds", "/tmp/fake-creds.json",
            "--quiet",
        ])

        # Verify --gcp-creds was wired to GCPScanner
        mock_gcp_cls.assert_called_once_with(
            project="my-gcp-proj",
            rules_path=RULES_PATH,
            creds_path="/tmp/fake-creds.json",
        )

        # Verify all 4 files exist and none overwrote each other
        aws_csv = os.path.join(self.temp_dir, "report_aws.csv")
        az_csv = os.path.join(self.temp_dir, "report_azure.csv")
        gcp_csv = os.path.join(self.temp_dir, "report_gcp.csv")

        for p in (aws_csv, az_csv, gcp_csv, combined_csv):
            self.assertTrue(os.path.isfile(p), f"Expected report file missing: {p}")

        with open(combined_csv, "r", encoding="utf-8") as f:
            combined_rows = list(csv.reader(f))
        # Header + 3 findings (1 AWS, 1 Azure, 1 GCP)
        self.assertEqual(len(combined_rows), 4)
        clouds_in_combined = {r[0] for r in combined_rows[1:]}
        self.assertEqual(clouds_in_combined, {"AWS", "Azure", "GCP"})


if __name__ == "__main__":
    unittest.main()
