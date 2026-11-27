import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock
import tests.conftest  # noqa: F401
from botocore.exceptions import ClientError
from cloud_scanner.aws_scanner import AWSScanner

RULES_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "rules.yaml"))


def make_client_error(code: str, message: str = "Simulated AWS error", op: str = "TestOp") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": message}}, op)


class TestAWSScanner(unittest.TestCase):
    def setUp(self):
        self.scanner = AWSScanner(rules_path=RULES_PATH, regions=["us-east-1"])

    # ------------------------------------------------------------------
    # S3 Checks: AWS-S3-001, AWS-S3-002, AWS-S3-003
    # ------------------------------------------------------------------
    def test_s3_insecure_bucket_triggers_all_three_s3_rules(self):
        """Insecure bucket: PAB disabled, public ACL (AllUsers), and no server-side encryption."""
        s3_mock = MagicMock()
        s3_mock.list_buckets.return_value = {"Buckets": [{"Name": "insecure-bucket"}]}
        s3_mock.get_public_access_block.side_effect = make_client_error("NoSuchPublicAccessBlockConfiguration")
        s3_mock.get_bucket_acl.return_value = {
            "Grants": [
                {
                    "Grantee": {
                        "Type": "Group",
                        "URI": "http://acs.amazonaws.com/groups/global/AllUsers",
                    },
                    "Permission": "READ",
                }
            ]
        }
        s3_mock.get_bucket_encryption.side_effect = make_client_error("ServerSideEncryptionConfigurationNotFoundError")

        self.scanner._client = MagicMock(return_value=s3_mock)
        self.scanner._get_account_public_access_block = MagicMock(return_value=None)

        self.scanner.scan_s3_buckets()
        rule_ids = {f["rule_id"] for f in self.scanner.findings}
        self.assertEqual(rule_ids, {"AWS-S3-001", "AWS-S3-002", "AWS-S3-003"})

    def test_s3_secure_bucket_triggers_zero_findings(self):
        """Secure bucket: all 4 PAB flags True, private ACL, and KMS encryption configured."""
        s3_mock = MagicMock()
        s3_mock.list_buckets.return_value = {"Buckets": [{"Name": "secure-bucket"}]}
        s3_mock.get_public_access_block.return_value = {
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            }
        }
        s3_mock.get_bucket_acl.return_value = {
            "Grants": [{"Grantee": {"Type": "CanonicalUser", "ID": "owner123"}, "Permission": "FULL_CONTROL"}]
        }
        s3_mock.get_bucket_encryption.return_value = {
            "ServerSideEncryptionConfiguration": {
                "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}}]
            }
        }

        self.scanner._client = MagicMock(return_value=s3_mock)
        self.scanner._get_account_public_access_block = MagicMock(return_value=None)

        self.scanner.scan_s3_buckets()
        self.assertEqual(self.scanner.findings, [])

    def test_s3_account_level_pab_prevents_false_positives_and_blocks_acl(self):
        """
        Regression test: When Account-Level PublicAccessBlock is fully enabled,
        a bucket without bucket-level PAB or with a legacy AllUsers ACL is NOT effectively exposed.
        """
        s3_mock = MagicMock()
        s3_mock.list_buckets.return_value = {"Buckets": [{"Name": "protected-by-account-pab"}]}
        s3_mock.get_public_access_block.side_effect = make_client_error("NoSuchPublicAccessBlockConfiguration")
        s3_mock.get_bucket_acl.return_value = {
            "Grants": [
                {
                    "Grantee": {"Type": "Group", "URI": "http://acs.amazonaws.com/groups/global/AllUsers"},
                    "Permission": "READ",
                }
            ]
        }
        s3_mock.get_bucket_encryption.return_value = {
            "ServerSideEncryptionConfiguration": {
                "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
            }
        }

        self.scanner._client = MagicMock(return_value=s3_mock)
        self.scanner._get_account_public_access_block = MagicMock(
            return_value={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            }
        )

        self.scanner.scan_s3_buckets()
        self.assertEqual(self.scanner.findings, [])

    def test_s3_access_denied_does_not_report_false_positive_findings(self):
        """
        Regression for DEF-11: AccessDenied on get_public_access_block, get_bucket_acl,
        or get_bucket_encryption must NOT report confirmed misconfigurations.
        """
        s3_mock = MagicMock()
        s3_mock.list_buckets.return_value = {"Buckets": [{"Name": "restricted-bucket"}]}
        s3_mock.get_public_access_block.side_effect = make_client_error("AccessDenied")
        s3_mock.get_bucket_acl.side_effect = make_client_error("AccessDenied")
        s3_mock.get_bucket_encryption.side_effect = make_client_error("AccessDenied")

        self.scanner._client = MagicMock(return_value=s3_mock)
        self.scanner._get_account_public_access_block = MagicMock(return_value=None)

        self.scanner.scan_s3_buckets()
        self.assertEqual(self.scanner.findings, [])

    # ------------------------------------------------------------------
    # IAM Checks: AWS-IAM-001 & Active Key Age
    # ------------------------------------------------------------------
    def test_iam_console_user_without_mfa_triggers_aws_iam_001(self):
        iam_mock = MagicMock()
        iam_mock.list_users.return_value = {"Users": [{"UserName": "alice-console"}]}
        iam_mock.get_login_profile.return_value = {"LoginProfile": {"UserName": "alice-console"}}
        iam_mock.list_mfa_devices.return_value = {"MFADevices": []}
        iam_mock.list_access_keys.return_value = {"AccessKeyMetadata": []}

        self.scanner._client = MagicMock(return_value=iam_mock)
        self.scanner.scan_iam_users()

        self.assertEqual(len(self.scanner.findings), 1)
        self.assertEqual(self.scanner.findings[0]["rule_id"], "AWS-IAM-001")
        self.assertEqual(self.scanner.findings[0]["resource"], "alice-console")

    def test_iam_programmatic_service_user_without_login_profile_not_flagged_for_mfa(self):
        """
        Regression test: Service-account IAM user without a console password (NoSuchEntity on
        get_login_profile) must not be falsely flagged for missing console MFA.
        """
        iam_mock = MagicMock()
        iam_mock.list_users.return_value = {"Users": [{"UserName": "ci-deploy-bot"}]}
        iam_mock.get_login_profile.side_effect = make_client_error("NoSuchEntity")
        iam_mock.list_mfa_devices.return_value = {"MFADevices": []}
        iam_mock.list_access_keys.return_value = {"AccessKeyMetadata": []}

        self.scanner._client = MagicMock(return_value=iam_mock)
        self.scanner.scan_iam_users()
        self.assertEqual(self.scanner.findings, [])

    def test_iam_access_denied_on_mfa_does_not_flag_false_positive(self):
        iam_mock = MagicMock()
        iam_mock.list_users.return_value = {"Users": [{"UserName": "bob"}]}
        iam_mock.get_login_profile.return_value = {"LoginProfile": {"UserName": "bob"}}
        iam_mock.list_mfa_devices.side_effect = make_client_error("AccessDenied")
        iam_mock.list_access_keys.return_value = {"AccessKeyMetadata": []}

        self.scanner._client = MagicMock(return_value=iam_mock)
        self.scanner.scan_iam_users()
        self.assertEqual(self.scanner.findings, [])

    def test_iam_inactive_access_keys_ignored_in_key_age_calculation(self):
        """Verify that Inactive keys do not inflate active key_age_days."""
        old_date = datetime.now(timezone.utc) - timedelta(days=200)
        recent_date = datetime.now(timezone.utc) - timedelta(days=10)

        iam_mock = MagicMock()
        iam_mock.list_users.return_value = {"Users": [{"UserName": "key-user"}]}
        iam_mock.get_login_profile.return_value = {"LoginProfile": {"UserName": "key-user"}}
        iam_mock.list_mfa_devices.return_value = {"MFADevices": [{"SerialNumber": "arn:aws:iam::123:mfa/key-user"}]}
        iam_mock.list_access_keys.return_value = {
            "AccessKeyMetadata": [
                {"AccessKeyId": "AKIAOLDINACTIVE", "Status": "Inactive", "CreateDate": old_date},
                {"AccessKeyId": "AKIARECENTACTIVE", "Status": "Active", "CreateDate": recent_date},
            ]
        }

        captured_rd = []
        orig_eval = self.scanner.rule_engine.evaluate
        def spy_eval(rd):
            captured_rd.append(rd)
            return orig_eval(rd)

        self.scanner.rule_engine.evaluate = spy_eval
        self.scanner._client = MagicMock(return_value=iam_mock)
        self.scanner.scan_iam_users()

        self.assertEqual(len(captured_rd), 1)
        self.assertLessEqual(captured_rd[0]["key_age_days"], 11)

    # ------------------------------------------------------------------
    # EC2 Security Group Check: AWS-EC2-001
    # ------------------------------------------------------------------
    def test_ec2_sg_outbound_egress_only_does_not_trigger_false_positive(self):
        """
        Regression for DEF-02: Standard Security Group with 0.0.0.0/0 in IpPermissionsEgress
        and restricted/empty IpPermissions (Inbound) must NOT trigger AWS-EC2-001.
        """
        ec2_mock = MagicMock()
        ec2_mock.describe_security_groups.return_value = {
            "SecurityGroups": [
                {
                    "GroupId": "sg-outbound-only",
                    "IpPermissions": [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 22,
                            "ToPort": 22,
                            "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
                        }
                    ],
                    "IpPermissionsEgress": [
                        {
                            "IpProtocol": "-1",
                            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                            "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
                        }
                    ],
                }
            ]
        }
        self.scanner._client = MagicMock(return_value=ec2_mock)
        self.scanner.scan_ec2_security_groups()
        self.assertEqual(self.scanner.findings, [])

    def test_ec2_sg_inbound_ssh_ipv4_and_rdp_ipv6_trigger_aws_ec2_001(self):
        """Inbound 0.0.0.0/0 on port 22 or ::/0 on port 3389 must trigger AWS-EC2-001."""
        ec2_mock = MagicMock()
        ec2_mock.describe_security_groups.return_value = {
            "SecurityGroups": [
                {
                    "GroupId": "sg-open-ssh",
                    "IpPermissions": [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 22,
                            "ToPort": 22,
                            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                        }
                    ],
                    "IpPermissionsEgress": [],
                },
                {
                    "GroupId": "sg-open-rdp-v6",
                    "IpPermissions": [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 3380,
                            "ToPort": 3395,
                            "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
                        }
                    ],
                    "IpPermissionsEgress": [],
                },
            ]
        }
        self.scanner._client = MagicMock(return_value=ec2_mock)
        self.scanner.scan_ec2_security_groups()

        self.assertEqual(len(self.scanner.findings), 2)
        resources = {f["resource"] for f in self.scanner.findings}
        self.assertEqual(resources, {"sg-open-ssh@us-east-1", "sg-open-rdp-v6@us-east-1"})
        for f in self.scanner.findings:
            self.assertEqual(f["rule_id"], "AWS-EC2-001")
            self.assertIn("Ports:", f["message"])


if __name__ == "__main__":
    unittest.main()


class TestAWSEdgeCases(unittest.TestCase):
    def setUp(self):
        self.scanner = AWSScanner(rules_path=RULES_PATH, regions=["us-east-1"])

    def test_s3_missing_or_incomplete_bucket_data_handled_safely(self):
        s3_mock = MagicMock()
        s3_mock.list_buckets.return_value = {"Buckets": [{}, {"Name": ""}]}
        self.scanner._client = MagicMock(return_value=s3_mock)
        self.scanner.scan_s3_buckets()
        self.assertEqual(self.scanner.findings, [])

    def test_iam_user_with_mfa_enabled_triggers_zero_findings(self):
        iam_mock = MagicMock()
        iam_mock.list_users.return_value = {"Users": [{"UserName": "secure-admin"}]}
        iam_mock.get_login_profile.return_value = {"LoginProfile": {"UserName": "secure-admin"}}
        iam_mock.list_mfa_devices.return_value = {
            "MFADevices": [{"UserName": "secure-admin", "SerialNumber": "arn:aws:iam::123456789012:mfa/secure-admin"}]
        }
        iam_mock.list_access_keys.return_value = {"AccessKeyMetadata": []}
        self.scanner._client = MagicMock(return_value=iam_mock)
        self.scanner.scan_iam_users()
        self.assertEqual(self.scanner.findings, [])

    def test_iam_missing_username_and_list_users_error_handled(self):
        iam_mock = MagicMock()
        iam_mock.list_users.return_value = {"Users": [{}]}
        self.scanner._client = MagicMock(return_value=iam_mock)
        self.scanner.scan_iam_users()
        self.assertEqual(self.scanner.findings, [])

        iam_mock.list_users.side_effect = make_client_error("AccessDenied")
        self.scanner.scan_iam_users()
        self.assertEqual(self.scanner.findings, [])

    def test_ec2_sg_inbound_https_443_only_not_flagged_as_critical_port(self):
        ec2_mock = MagicMock()
        ec2_mock.describe_security_groups.return_value = {
            "SecurityGroups": [
                {
                    "GroupId": "sg-web-https",
                    "IpPermissions": [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 443,
                            "ToPort": 443,
                            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                        }
                    ],
                    "IpPermissionsEgress": [],
                }
            ]
        }
        self.scanner._client = MagicMock(return_value=ec2_mock)
        self.scanner.scan_ec2_security_groups()
        self.assertEqual(self.scanner.findings, [])

    def test_ec2_sg_missing_group_id_and_region_error_handled(self):
        ec2_mock = MagicMock()
        ec2_mock.describe_security_groups.return_value = {"SecurityGroups": [{}]}
        self.scanner._client = MagicMock(return_value=ec2_mock)
        self.scanner.scan_ec2_security_groups()
        self.assertEqual(self.scanner.findings, [])

        ec2_mock.describe_security_groups.side_effect = make_client_error("UnauthorizedOperation")
        self.scanner.scan_ec2_security_groups()
        self.assertEqual(self.scanner.findings, [])
