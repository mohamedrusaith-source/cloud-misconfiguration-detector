# Changelog

## [1.1.0] - 2026-10-24 (Audit Remediation & Verification Release)

### Fixed — Critical Detection Bugs
- **GCP Rule Alignment & Detection (`rules.yaml`, `cloud_scanner/gcp_scanner.py`)**:
  - Aligned `resource_type` and condition keys for all 5 GCP rules (`GCP-SB-001`, `GCP-SB-002`, `GCP-FW-001`, `GCP-VM-001`, `GCP-IAM-001`), restoring GCP rule evaluation from 0/5 working to 5/5 working.
  - Replaced placeholder `iam_configuration is None` check in `scan_storage_buckets()` with real inspection of `bucket.get_iam_policy()` bindings for `allUsers` and `allAuthenticatedUsers` (while respecting enforced Public Access Prevention).
  - Implemented `cmek_enabled` evaluation in `scan_storage_buckets()` using `bucket.default_kms_key_name` (`GCP-SB-002`).
  - Fixed `scan_compute_instances()` (`GCP-VM-001`) to inspect `networkInterfaces[].accessConfigs[].natIP` (and `ipv6AccessConfigs`) instead of checking `"natIP" in ni.get("networkIP", "")`.
  - Fixed `scan_firewalls()` (`GCP-FW-001`) to ignore `disabled` rules and `EGRESS` rules, evaluate critical ports/protocols (`22`, `3389`, database ports, or `all`), and emit `open_to_world`.
  - Fixed `scan_iam_roles()` (`GCP-IAM-001`) to match exact primitive `roles/owner` (avoiding false positives on `roles/storage.objectOwner`) and include affected IAM `members` in finding evidence.
- **AWS Security Group, S3 & IAM False-Positive Fixes (`cloud_scanner/aws_scanner.py`)**:
  - Separated inbound (`IpPermissions`) evaluation from outbound (`IpPermissionsEgress`) in `scan_ec2_security_groups()` so default outbound internet access no longer triggers a 100% false-positive rate on `AWS-EC2-001`.
  - Added critical port and protocol (`-1`/`all`, `22`, `3389`, database ports, wide port ranges) evaluation across IPv4 (`0.0.0.0/0`) and IPv6 (`::/0`) and paginated `describe_security_groups`.
  - Added AWS Account-Level `s3control.get_public_access_block` evaluation to `scan_s3_buckets()` so buckets protected at the account level are not falsely flagged by `AWS-S3-001` or `AWS-S3-002`.
  - Distinguished `AccessDenied` API errors from missing configurations (`NoSuchPublicAccessBlockConfiguration`, `ServerSideEncryptionConfigurationNotFoundError`) so permission failures set `None` instead of false-positive findings.
  - Updated `scan_iam_users()` (`AWS-IAM-001`) to check `iam.get_login_profile` so programmatic-only service users without console passwords are not falsely flagged for missing console MFA, and filtered out `Inactive` access keys when calculating `key_age_days`.
- **Azure VM, NSG, Storage & Identity Fixes (`cloud_scanner/azure_scanner.py`)**:
  - Removed hardcoded `"endpoint_protection": False` and `"public_ip": False` in `scan_vms()` (`AZ-VM-001`), representing unverified VM agent state as `None` (unknown) unless explicitly populated.
  - Updated `scan_nsg()` (`AZ-NSG-001`) to require `direction == "inbound"` and `access == "allow"` before flagging open source prefixes.
  - Aligned `public_access` on `StorageAccount` (`AZ-STG-001`) and removed `https_enforced` from child `BlobStorage` container dicts so `AZ-STG-002` no longer fires duplicate findings per container.
  - Updated `_extract_resource_group()` to use case-insensitive regex matching (`/resourceGroups/([^/]+)`).

### Added — Rule Engine, CLI & Automated Tests
- **RuleEngine & RuleLoader (`rule_engine.py`, `rule_loader.py`)**:
  - Enforced strict distinction between boolean and numeric types (`0 != False`, `1 != True`).
  - Added support for `eq`, `ne`, `gt`, `gte`, `lt`, `lte`, `in`, `not_in`, and `contains` operators, and ensured `None` / missing fields never trigger false positives.
  - Added schema validation rejecting malformed rules, duplicate rule IDs, invalid severities, and unsupported operators.
- **CLI & Reporting (`main.py`, `cloud_scanner/core.py`)**:
  - Wired `--gcp-creds` into `GCPScanner(creds_path=...)`.
  - Fixed `build_provider_output_filename()` using `os.path.splitext()` so `--output csv` and `--output pretty` write distinct per-provider and combined report files without overwriting.
  - Centralized finding deduplication in `CloudScanner.add_finding()` and replaced deprecated `datetime.utcnow()` with `datetime.now(timezone.utc)`.
- **Offline Automated Test Suite (`tests/`)**:
  - Added 45 offline unit and regression tests across `test_rule_engine.py`, `test_aws_scanner.py`, `test_azure_scanner.py`, `test_gcp_scanner.py`, and `test_cli_and_reporting.py`.
