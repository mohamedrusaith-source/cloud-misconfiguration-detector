from typing import List, Dict, Any, Optional, Iterable
import logging
from datetime import datetime, timezone
import boto3
from botocore.exceptions import ClientError, NoCredentialsError
from botocore.config import Config

from .core import CloudScanner
from rule_loader import RuleLoader
from rule_engine import RuleEngine

logger = logging.getLogger(__name__)


class AWSScanner(CloudScanner):
    def __init__(self, rules_path: str = "rules.yaml", regions: Optional[List[str]] = None):
        """
        rules_path: path to YAML rules file that RuleLoader understands
        regions: optional list of regions to scan (if None, use describe_regions)
        """
        super().__init__()

        # Rule engine setup
        loader = RuleLoader(rules_path=rules_path)
        raw_aws_rules = loader.get_rules_for_cloud("aws") or []
        for r in raw_aws_rules:
            if "cloud" not in r:
                r["cloud"] = "AWS"
        self.rule_engine = RuleEngine(raw_aws_rules)

        # service handlers
        self.aws_services = {
            "s3": self.scan_s3_buckets,
            "ec2": self.scan_ec2_security_groups,
            "iam": self.scan_iam_users,
        }

        # boto3 session + resilient config
        self.session = boto3.Session()
        self.boto_config = Config(retries={"max_attempts": 6, "mode": "standard"})

        # optional explicit region list (helps avoid listing all regions in large orgs)
        self.regions_override = regions

    # -----------------------
    # Public entrypoint
    # -----------------------
    def scan(self, services: Optional[List[str]] = None):
        """
        Scan chosen services (list of keys from aws_services) or all supported.
        """
        logger.info("Starting AWS scan")
        services_to_scan = services or list(self.aws_services.keys())
        for svc in services_to_scan:
            handler = self.aws_services.get(svc)
            if not handler:
                logger.warning("Unknown AWS service requested: %s", svc)
                continue
            try:
                handler()
            except Exception as e:
                # log but continue other services
                logger.exception("Unhandled error scanning %s: %s", svc, e)

    # -----------------------
    # Helpers
    # -----------------------
    def _client(self, service: str, region_name: Optional[str] = None):
        """
        Create a boto3 client using the configured session and config.
        """
        args = {"service_name": service}
        if region_name:
            args["region_name"] = region_name
        return self.session.client(**args, config=self.boto_config)

    def _paginate(self, client, method_name: str, result_key: str, **kwargs) -> Iterable[Dict[str, Any]]:
        """
        Generic paginator helper that yields items from result_key across pages.
        Example: _paginate(iam_client, "list_users", "Users")
        """
        try:
            paginator = client.get_paginator(method_name)
        except Exception:
            # Some clients/methods may not have paginator; fallback to direct call once
            try:
                resp = getattr(client, method_name)(**kwargs)
                for item in resp.get(result_key, []) or []:
                    yield item
            except Exception as e:
                logger.debug("Pagination fallback failed for %s: %s", method_name, e)
            return

        for page in paginator.paginate(**kwargs):
            for item in page.get(result_key, []) or []:
                yield item

    def _age_days(self, dt) -> int:
        """
        Convert a boto3 CreateDate (datetime or ISO string) to age in days.
        Returns 0 when unknown/unparseable.
        """
        if not dt:
            return 0
        if isinstance(dt, str):
            try:
                # Accept 'Z' or offset; ensure timezone-aware
                dt_parsed = datetime.fromisoformat(dt.replace("Z", "+00:00"))
                dt = dt_parsed
            except Exception:
                try:
                    # last-resort parse
                    dt = datetime.strptime(dt, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
                except Exception:
                    return 0
        if isinstance(dt, datetime):
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            now = datetime.now(timezone.utc)
            return max(0, (now - dt).days)
        return 0

    def _safe_map_and_add_findings(self, findings: List[Dict[str, Any]], default_service: str = "AWS", resource_data: Optional[Dict[str, Any]] = None):
        """
        Take findings returned by RuleEngine and add them via CloudScanner.add_finding,
        using safe defaults when fields are missing.
        """
        rd = resource_data or {}
        for f in findings or []:
            resource = f.get("resource") or rd.get("resource_name") or "unknown"
            rule_id = f.get("rule_id") or f.get("id") or "UNKNOWN_RULE"
            severity = f.get("severity") or "LOW"
            message = f.get("message") or f.get("desc") or "No message provided"
            remediation = f.get("remediation") or f.get("remed") or "Refer to rule documentation"
            service = rd.get("service") or default_service

            # prevent duplicates: simple dedupe by rule+resource
            # (optional: you may want a more sophisticated dedupe)
            existing_key = f"{service}:{resource}:{rule_id}"
            if any((finding.get("service") == service and finding.get("resource") == resource and finding.get("rule_id") == rule_id) for finding in self.findings):
                logger.debug("Skipping duplicate finding %s", existing_key)
                continue

            self.add_finding(
                cloud="AWS",
                service=service,
                resource=resource,
                rule_id=rule_id,
                severity=severity,
                message=message,
                remediation=remediation,
            )

    # -----------------------
    # S3 scanning
    # -----------------------
    def scan_s3_buckets(self):
        """
        Enumerate S3 buckets and evaluate rules for each bucket.
        Normalized resource_data fields used by rules:
          - resource_type: "s3_bucket"
          - resource_name: bucket name
          - public_access_block: bool
          - acl_public: bool
          - encryption_enabled: bool
          - service: "S3"
        """
        client = self._client("s3")
        try:
            resp = client.list_buckets()
            buckets = resp.get("Buckets", []) or []
        except NoCredentialsError:
            logger.warning("AWS credentials not found for S3. Skipping S3 scan.")
            return
        except ClientError as e:
            logger.exception("Error listing S3 buckets: %s", e)
            return

        for b in buckets:
            bucket_name = b.get("Name")
            if not bucket_name:
                continue

            public_access_block = False
            acl_public = False
            encryption_enabled = False

            # Public Access Block
            try:
                pab = client.get_public_access_block(Bucket=bucket_name)
                cfg = pab.get("PublicAccessBlockConfiguration", {}) or {}
                public_access_block = all(
                    [
                        cfg.get("BlockPublicAcls", False),
                        cfg.get("IgnorePublicAcls", False),
                        cfg.get("BlockPublicPolicy", False),
                        cfg.get("RestrictPublicBuckets", False),
                    ]
                )
            except ClientError as e:
                code = e.response.get("Error", {}).get("Code", "")
                # Log debug; treat as not configured
                logger.debug("S3 get_public_access_block for %s failed: %s", bucket_name, code)
                public_access_block = False

            # Bucket ACLs
            try:
                acl = client.get_bucket_acl(Bucket=bucket_name)
                for g in acl.get("Grants", []) or []:
                    grantee = g.get("Grantee", {}) or {}
                    if grantee.get("Type") == "Group":
                        uri = grantee.get("URI", "") or ""
                        if "AllUsers" in uri or "AuthenticatedUsers" in uri:
                            acl_public = True
                            break
            except ClientError as e:
                logger.debug("S3 get_bucket_acl error for %s: %s", bucket_name, e)

            # Bucket encryption
            try:
                enc = client.get_bucket_encryption(Bucket=bucket_name)
                rules = enc.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
                encryption_enabled = bool(rules)
            except ClientError as e:
                code = e.response.get("Error", {}).get("Code", "")
                logger.debug("S3 get_bucket_encryption for %s: %s", bucket_name, code)
                encryption_enabled = False

            resource_data = {
                "resource_type": "s3_bucket",
                "resource_name": bucket_name,
                "public_access_block": public_access_block,
                "acl_public": acl_public,
                "encryption_enabled": encryption_enabled,
                "service": "S3",
            }

            findings = self.rule_engine.evaluate(resource_data)
            self._safe_map_and_add_findings(findings, default_service="S3", resource_data=resource_data)

    # -----------------------
    # IAM scanning
    # -----------------------
    def scan_iam_users(self):
        """
        Enumerate IAM users and evaluate rules.
        Normalized fields:
          - resource_type: "iam_user"
          - resource_name: user name
          - mfa_enabled: bool
          - key_age_days: int (max age among active access keys)
          - service: "IAM"
        """
        iam = self._client("iam")
        try:
            users_iter = self._paginate(iam, "list_users", "Users")
        except NoCredentialsError:
            logger.warning("AWS credentials not found for IAM. Skipping IAM scan.")
            return
        except ClientError as e:
            logger.exception("Error listing IAM users: %s", e)
            return

        for u in users_iter:
            user_name = u.get("UserName")
            if not user_name:
                continue

            # MFA check (paginated not necessary here)
            mfa_enabled = False
            try:
                mfa_resp = iam.list_mfa_devices(UserName=user_name)
                mfa_devices = mfa_resp.get("MFADevices", []) or []
                mfa_enabled = len(mfa_devices) > 0
            except ClientError:
                logger.debug("Error listing MFA devices for %s", user_name)
                mfa_enabled = False

            # Access key age: use paginator for many keys
            max_age = 0
            try:
                for key_meta in self._paginate(iam, "list_access_keys", "AccessKeyMetadata", UserName=user_name):
                    create_date = key_meta.get("CreateDate")
                    age = self._age_days(create_date)
                    if age > max_age:
                        max_age = age
            except ClientError:
                logger.debug("Error listing access keys for %s", user_name)

            key_age_days = int(max_age)

            resource_data = {
                "resource_type": "iam_user",
                "resource_name": user_name,
                "mfa_enabled": mfa_enabled,
                "key_age_days": key_age_days,
                "service": "IAM",
            }

            findings = self.rule_engine.evaluate(resource_data)
            self._safe_map_and_add_findings(findings, default_service="IAM", resource_data=resource_data)

    # -----------------------
    # EC2 security group scanning
    # -----------------------
    def _get_regions(self) -> List[str]:
        """
        Return list of AWS regions to scan. Use override if provided, else describe regions.
        """
        if self.regions_override:
            logger.debug("Using regions override: %s", self.regions_override)
            return self.regions_override

        try:
            ec2 = self._client("ec2", region_name="us-east-1")
            regions_resp = ec2.describe_regions()["Regions"]
            regions = [r["RegionName"] for r in regions_resp]
            return regions
        except Exception as e:
            # fallback to session region or default
            fallback = [self.session.region_name or "us-east-1"]
            logger.debug("Could not describe regions, using fallback %s (%s)", fallback, e)
            return fallback

    def scan_ec2_security_groups(self):
        """
        Scan EC2 security groups across regions.
        Normalized fields:
          - resource_type: "ec2_sg"
          - resource_name: "<group-id>@<region>"
          - open_to_world: bool
          - open_ports: string (e.g., "22,80,0-65535")
          - service: "EC2"
        """
        regions = self._get_regions()
        for region in regions:
            try:
                ec2 = self._client("ec2", region_name=region)
                sgs_resp = ec2.describe_security_groups()
                security_groups = sgs_resp.get("SecurityGroups", []) or []
            except ClientError as e:
                logger.debug("Skipping region %s due to error: %s", region, e)
                continue

            for sg in security_groups:
                group_id = sg.get("GroupId")
                if not group_id:
                    continue

                open_to_world = False
                open_ports_set = set()

                # Ingress
                for perm in sg.get("IpPermissions", []) or []:
                    ports = self._format_ports(perm)
                    for ipr in perm.get("IpRanges", []) or []:
                        cidr = ipr.get("CidrIp")
                        if cidr == "0.0.0.0/0":
                            open_to_world = True
                            open_ports_set.add(ports)
                    for ip6 in perm.get("Ipv6Ranges", []) or []:
                        cidr6 = ip6.get("CidrIpv6")
                        if cidr6 == "::/0":
                            open_to_world = True
                            open_ports_set.add(ports)

                # Egress
                for perm in sg.get("IpPermissionsEgress", []) or []:
                    ports = self._format_ports(perm)
                    for ipr in perm.get("IpRanges", []) or []:
                        cidr = ipr.get("CidrIp")
                        if cidr == "0.0.0.0/0":
                            open_to_world = True
                            open_ports_set.add(f"egress:{ports}")
                    for ip6 in perm.get("Ipv6Ranges", []) or []:
                        cidr6 = ip6.get("CidrIpv6")
                        if cidr6 == "::/0":
                            open_to_world = True
                            open_ports_set.add(f"egress:{ports}")

                open_ports = ",".join(sorted(open_ports_set)) if open_ports_set else ""

                resource_data = {
                    "resource_type": "ec2_sg",
                    "resource_name": f"{group_id}@{region}",
                    "open_to_world": bool(open_to_world),
                    "open_ports": open_ports,
                    "service": "EC2",
                }

                findings = self.rule_engine.evaluate(resource_data)
                # append ports to message for context (if present)
                for f in findings or []:
                    # Ensure message has ports appended if not already
                    msg = f.get("message") or ""
                    if resource_data.get("open_ports"):
                        msg = msg + f" Ports: {resource_data.get('open_ports')}"
                        f["message"] = msg
                self._safe_map_and_add_findings(findings, default_service="EC2", resource_data=resource_data)

    # -----------------------
    # Port formatting helper
    # -----------------------
    def _format_ports(self, permission: Dict[str, Any]) -> str:
        """
        Convert IpPermission to readable port string.
        """
        from_port = permission.get("FromPort")
        to_port = permission.get("ToPort")
        # None -> all ports/protocol
        if from_port is None and to_port is None:
            return "all"
        if from_port == to_port:
            return str(from_port)
        if from_port is None:
            return f"0-{to_port}"
        if to_port is None:
            return f"{from_port}-65535"
        return f"{from_port}-{to_port}"
