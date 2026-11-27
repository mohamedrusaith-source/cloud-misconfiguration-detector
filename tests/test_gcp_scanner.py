import os
import unittest
from unittest.mock import MagicMock

import tests.conftest  # noqa: F401
from cloud_scanner.gcp_scanner import GCPScanner

RULES_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "rules.yaml"))


class TestGCPScanner(unittest.TestCase):
    def setUp(self):
        self.scanner = GCPScanner(project="gcp-test-proj", rules_path=RULES_PATH)

    # ------------------------------------------------------------------
    # Cloud Storage Checks: GCP-SB-001 (Public) & GCP-SB-002 (CMEK)
    # ------------------------------------------------------------------
    def test_gcp_storage_public_bucket_without_cmek_triggers_sb001_and_sb002(self):
        """
        Regression for DEF-01 & DEF-05:
        Bucket with allUsers in IAM policy bindings and default_kms_key_name=None
        must trigger both GCP-SB-001 and GCP-SB-002.
        """
        bucket = MagicMock()
        bucket.name = "gcp-public-unencrypted-bucket"
        bucket.iam_configuration = {"public_access_prevention": "inherited"}
        bucket.default_kms_key_name = None

        policy = MagicMock()
        policy.bindings = [
            {"role": "roles/storage.objectViewer", "members": ["allUsers"]}
        ]
        bucket.get_iam_policy.return_value = policy

        storage_client = MagicMock()
        storage_client.list_buckets.return_value = [bucket]
        self.scanner._storage_client = storage_client

        self.scanner.scan_storage_buckets()
        rule_ids = {f["rule_id"] for f in self.scanner.findings}
        self.assertEqual(rule_ids, {"GCP-SB-001", "GCP-SB-002"})
        sb001 = [f for f in self.scanner.findings if f["rule_id"] == "GCP-SB-001"][0]
        self.assertIn("allUsers", sb001["message"])

    def test_gcp_storage_secure_bucket_with_cmek_and_private_iam_triggers_zero_findings(self):
        bucket = MagicMock()
        bucket.name = "gcp-secure-bucket"
        bucket.iam_configuration = {"public_access_prevention": "enforced"}
        bucket.default_kms_key_name = "projects/gcp-test-proj/locations/us/keyRings/kr/cryptoKeys/key1"

        policy = MagicMock()
        policy.bindings = [
            {"role": "roles/storage.objectAdmin", "members": ["user:alice@example.com"]}
        ]
        bucket.get_iam_policy.return_value = policy

        storage_client = MagicMock()
        storage_client.list_buckets.return_value = [bucket]
        self.scanner._storage_client = storage_client

        self.scanner.scan_storage_buckets()
        self.assertEqual(self.scanner.findings, [])

    def test_gcp_storage_iam_permission_error_does_not_report_false_positive_public_bucket(self):
        bucket = MagicMock()
        bucket.name = "gcp-restricted-bucket"
        bucket.iam_configuration = {"public_access_prevention": "inherited"}
        bucket.default_kms_key_name = "projects/p/locations/l/keyRings/r/cryptoKeys/k"
        bucket.get_iam_policy.side_effect = RuntimeError("403 Forbidden")

        storage_client = MagicMock()
        storage_client.list_buckets.return_value = [bucket]
        self.scanner._storage_client = storage_client

        self.scanner.scan_storage_buckets()
        self.assertEqual(self.scanner.findings, [])

    # ------------------------------------------------------------------
    # Compute Engine Check: GCP-VM-001 (Public IP via accessConfigs)
    # ------------------------------------------------------------------
    def test_gcp_compute_instance_with_external_nat_ip_triggers_gcp_vm_001(self):
        """
        Regression for DEF-01 & DEF-04:
        External IP in networkInterfaces[].accessConfigs[].natIP must trigger GCP-VM-001,
        while internal networkIP only must NOT trigger GCP-VM-001.
        """
        compute_srv = MagicMock()
        compute_srv.instances().aggregatedList().execute.return_value = {
            "items": {
                "zones/us-central1-a": {
                    "instances": [
                        {
                            "name": "vm-public",
                            "networkInterfaces": [
                                {
                                    "networkIP": "10.128.0.2",
                                    "accessConfigs": [{"name": "External NAT", "natIP": "34.102.1.55"}],
                                }
                            ],
                        },
                        {
                            "name": "vm-private",
                            "networkInterfaces": [
                                {
                                    "networkIP": "10.128.0.3",
                                    "accessConfigs": [],
                                }
                            ],
                        },
                    ]
                }
            }
        }
        compute_srv.instances().aggregatedList_next.return_value = None
        self.scanner._compute_srv = compute_srv

        self.scanner.scan_compute_instances()
        self.assertEqual(len(self.scanner.findings), 1)
        self.assertEqual(self.scanner.findings[0]["rule_id"], "GCP-VM-001")
        self.assertEqual(self.scanner.findings[0]["resource"], "vm-public")
        self.assertIn("34.102.1.55", self.scanner.findings[0]["message"])

    # ------------------------------------------------------------------
    # Firewall Check: GCP-FW-001
    # ------------------------------------------------------------------
    def test_gcp_firewall_ingress_open_critical_port_triggers_and_disabled_or_egress_ignored(self):
        """
        Regression for DEF-01:
        Enabled INGRESS rule with 0.0.0.0/0 on port 22 triggers GCP-FW-001.
        Disabled rules, EGRESS rules, and non-critical port (443) rules do NOT trigger.
        """
        compute_srv = MagicMock()
        compute_srv.firewalls().list().execute.return_value = {
            "items": [
                {
                    "name": "fw-allow-ssh-world",
                    "direction": "INGRESS",
                    "disabled": False,
                    "sourceRanges": ["0.0.0.0/0"],
                    "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}],
                },
                {
                    "name": "fw-disabled-ssh",
                    "direction": "INGRESS",
                    "disabled": True,
                    "sourceRanges": ["0.0.0.0/0"],
                    "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}],
                },
                {
                    "name": "fw-egress-world",
                    "direction": "EGRESS",
                    "disabled": False,
                    "sourceRanges": ["0.0.0.0/0"],
                    "allowed": [{"IPProtocol": "all"}],
                },
                {
                    "name": "fw-https-only",
                    "direction": "INGRESS",
                    "disabled": False,
                    "sourceRanges": ["0.0.0.0/0"],
                    "allowed": [{"IPProtocol": "tcp", "ports": ["443"]}],
                },
            ]
        }
        compute_srv.firewalls().list_next.return_value = None
        self.scanner._compute_srv = compute_srv

        self.scanner.scan_firewalls()
        self.assertEqual(len(self.scanner.findings), 1)
        self.assertEqual(self.scanner.findings[0]["rule_id"], "GCP-FW-001")
        self.assertEqual(self.scanner.findings[0]["resource"], "fw-allow-ssh-world")

    # ------------------------------------------------------------------
    # IAM Check: GCP-IAM-001 (Primitive Owner Role vs. ObjectOwner)
    # ------------------------------------------------------------------
    def test_gcp_iam_primitive_owner_triggers_and_storage_object_owner_ignored(self):
        """
        Regression for DEF-01 & DEF-14:
        roles/owner must trigger GCP-IAM-001 and include member details, whereas
        roles/storage.objectOwner and roles/viewer must NOT trigger.
        """
        iam_srv = MagicMock()
        iam_srv.projects().getIamPolicy().execute.return_value = {
            "bindings": [
                {
                    "role": "roles/owner",
                    "members": ["user:founder@example.com", "serviceAccount:ci@test.iam.gserviceaccount.com"],
                },
                {
                    "role": "roles/storage.objectOwner",
                    "members": ["user:app@example.com"],
                },
                {
                    "role": "roles/viewer",
                    "members": ["user:auditor@example.com"],
                },
            ]
        }
        self.scanner._iam_srv = iam_srv

        self.scanner.scan_iam_roles()
        self.assertEqual(len(self.scanner.findings), 1)
        finding = self.scanner.findings[0]
        self.assertEqual(finding["rule_id"], "GCP-IAM-001")
        self.assertIn("user:founder@example.com", finding["resource"])
        self.assertIn("user:founder@example.com", finding["message"])

    def test_gcp_creds_path_sets_environment_variable(self):
        scanner = GCPScanner(
            project="proj-creds",
            rules_path=RULES_PATH,
            creds_path="/tmp/mock-gcp-sa.json",
        )
        self.assertEqual(os.environ.get("GOOGLE_APPLICATION_CREDENTIALS"), "/tmp/mock-gcp-sa.json")
        self.assertEqual(scanner.creds_path, "/tmp/mock-gcp-sa.json")


if __name__ == "__main__":
    unittest.main()


class TestGCPEdgeCases(unittest.TestCase):
    def setUp(self):
        self.scanner = GCPScanner(project="gcp-test-proj", rules_path=RULES_PATH)

    def test_gcp_missing_or_incomplete_resource_fields_handled_safely(self):
        # Bucket with missing name
        b_empty = MagicMock()
        b_empty.name = None
        storage_client = MagicMock()
        storage_client.list_buckets.return_value = [b_empty]
        self.scanner._storage_client = storage_client
        self.scanner.scan_storage_buckets()

        # Compute with empty items / warning page
        compute_srv = MagicMock()
        compute_srv.instances().aggregatedList().execute.return_value = {
            "items": {"zones/us-central1-a": {"warning": {"code": "NO_RESULTS_ON_PAGE"}}, "zones/us-east1-b": {"instances": [{}]}}
        }
        compute_srv.instances().aggregatedList_next.return_value = None
        compute_srv.firewalls().list().execute.return_value = {"items": [{}, {"name": "fw-empty"}]}
        compute_srv.firewalls().list_next.return_value = None
        self.scanner._compute_srv = compute_srv
        self.scanner.scan_compute_instances()
        self.scanner.scan_firewalls()

        # IAM with empty bindings or roles/owner with empty members list
        iam_srv = MagicMock()
        iam_srv.projects().getIamPolicy().execute.return_value = {
            "bindings": [{}, {"role": "roles/owner", "members": []}]
        }
        self.scanner._iam_srv = iam_srv
        self.scanner.scan_iam_roles()

        self.assertEqual(self.scanner.findings, [])

    def test_gcp_api_errors_across_all_services_do_not_crash_or_false_positive(self):
        storage_client = MagicMock()
        storage_client.list_buckets.side_effect = RuntimeError("403 Storage API Forbidden")
        self.scanner._storage_client = storage_client
        self.scanner.scan_storage_buckets()

        compute_srv = MagicMock()
        compute_srv.instances().aggregatedList.side_effect = RuntimeError("403 Compute Forbidden")
        compute_srv.firewalls().list.side_effect = RuntimeError("403 Firewall Forbidden")
        self.scanner._compute_srv = compute_srv
        self.scanner.scan_compute_instances()
        self.scanner.scan_firewalls()

        iam_srv = MagicMock()
        iam_srv.projects().getIamPolicy().execute.side_effect = RuntimeError("403 IAM Forbidden")
        self.scanner._iam_srv = iam_srv
        self.scanner.scan_iam_roles()

        self.assertEqual(self.scanner.findings, [])
