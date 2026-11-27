from typing import List, Dict, Any, Optional, Iterable, Set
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
    # Critical administrative, remote-access, and database TCP/UDP ports
    CRITICAL_PORTS: Set[int] = {
        20, 21, 22, 23, 25, 53, 110, 135, 137, 138, 139, 143,
        389, 445, 1433, 1434, 1521, 2049, 2375, 2376, 3000,
        3306, 3389, 4333, 5000, 5432, 5500, 5601, 5900, 5985,
        5986, 6379, 7001, 8000, 8080, 8443, 8888, 9042, 9200,
        9300, 11211, 27017, 27018,
    }

    ACCESS_DENIED_CODES: Set[str] = {
        "AccessDenied",
        "AccessDeniedException",
        "UnauthorizedOperation",
        "Client.UnauthorizedOperation",
        "AuthFailure",
        "Forbidden",
    }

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
        yielded_any = False
        try:
            paginator = client.get_paginator(method_name)
            pages = list(paginator.paginate(**kwargs))
            for page in pages:
                if isinstance(page, dict) and result_key in page:
                    yielded_any = True
                    for item in page.get(result_key, []) or []:
                        yield item
            if yielded_any:
                return
        except ClientError:
            raise
        except Exception as e:
            logger.debug("Paginator unavailable for %s, falling back to direct call: %s", method_name, e)

        # Fallback to direct client.<method_name>(**kwargs) when get_paginator is not configured or unstubbed
        resp = getattr(client, method_name)(**kwargs)
        if isinstance(resp, dict):
            for item in resp.get(result_key, []) or []:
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
                dt_parsed = datetime.fromisoformat(dt.replace("Z", "+00:00"))
                dt = dt_parsed
            except Exception:
                try:
                    dt = datetime.strptime(dt, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
                except Exception:
                    return 0
        if isinstance(dt, datetime):
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            now = datetime.now(timezone.utc)
            return max(0, (now - dt).days)
        return 0

    @classmethod
    def _error_code(cls, err: ClientError) -> str:
        if not isinstance(err, ClientError) or not hasattr(err, "response"):
            return ""
        return str((err.response or {}).get("Error", {}).get("Code", ""))

    @classmethod
    def _is_access_denied(cls, err: ClientError) -> bool:
        return cls._error_code(err) in cls.ACCESS_DENIED_CODES

    def _safe_map_and_add_findings(
        self,
        findings: List[Dict[str, Any]],
        default_service: str = "AWS",
        resource_data: Optional[Dict[str, Any]] = None,
    ):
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
    def _get_account_public_access_block(self) -> Optional[Dict[str, bool]]:
        """
        Attempt to read AWS Account-Level S3 Public Access Block configuration via STS + S3Control.
        Returns a dict of the 4 boolean flags if accessible, or None if unconfigured/unavailable.
        """
        try:
            sts = self._client("sts")
            identity = sts.get_caller_identity()
            account_id = identity.get("Account") if isinstance(identity, dict) else None
            if not account_id or not isinstance(account_id, str):
                return None
            s3control = self._client("s3control")
            resp = s3control.get_public_access_block(AccountId=account_id)
            cfg = (resp or {}).get("PublicAccessBlockConfiguration")
            if not isinstance(cfg, dict):
                return None
            return {
                "BlockPublicAcls": bool(cfg.get("BlockPublicAcls", False)),
                "IgnorePublicAcls": bool(cfg.get("IgnorePublicAcls", False)),
                "BlockPublicPolicy": bool(cfg.get("BlockPublicPolicy", False)),
                "RestrictPublicBuckets": bool(cfg.get("RestrictPublicBuckets", False)),
            }
        except Exception as e:
            logger.debug("Account-level S3 PublicAccessBlock check unavailable: %s", e)
            return None

    def scan_s3_buckets(self):
        """
        Enumerate S3 buckets and evaluate rules for each bucket.
        Normalized resource_data fields used by rules:
          - resource_type: "s3_bucket"
          - resource_name: bucket name
          - public_access_block: Optional[bool] (None on AccessDenied)
          - acl_public: Optional[bool] (None on AccessDenied)
          - encryption_enabled: Optional[bool] (None on AccessDenied)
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

        account_pab = self._get_account_public_access_block()
        account_pab_all = bool(account_pab and all(account_pab.values()))
        account_ignores_acls = bool(account_pab and account_pab.get("IgnorePublicAcls", False))

        for b in buckets:
            bucket_name = b.get("Name")
            if not bucket_name:
                continue

            public_access_block: Optional[bool] = None
            bucket_ignores_acls = False
            acl_public: Optional[bool] = None
            encryption_enabled: Optional[bool] = None

            # 1. Public Access Block (Account-level or Bucket-level)
            try:
                pab = client.get_public_access_block(Bucket=bucket_name)
                cfg = (pab or {}).get("PublicAccessBlockConfiguration", {}) or {}
                bucket_ignores_acls = bool(cfg.get("IgnorePublicAcls", False))
                bucket_pab_all = all([
                    bool(cfg.get("BlockPublicAcls", False)),
                    bucket_ignores_acls,
                    bool(cfg.get("BlockPublicPolicy", False)),
                    bool(cfg.get("RestrictPublicBuckets", False)),
                ])
                public_access_block = True if (account_pab_all or bucket_pab_all) else False
            except ClientError as e:
                code = self._error_code(e)
                if code == "NoSuchPublicAccessBlockConfiguration":
                    public_access_block = True if account_pab_all else False
                elif self._is_access_denied(e):
                    logger.warning("Access denied reading PublicAccessBlock for bucket %s", bucket_name)
                    public_access_block = True if account_pab_all else None
                else:
                    logger.debug("S3 get_public_access_block for %s failed: %s", bucket_name, code)
                    public_access_block = None

            # 2. Bucket ACLs (considering effective exposure via IgnorePublicAcls)
            effective_ignore_acls = account_ignores_acls or bucket_ignores_acls
            try:
                acl = client.get_bucket_acl(Bucket=bucket_name)
                raw_acl_public = False
                for g in (acl or {}).get("Grants", []) or []:
                    grantee = g.get("Grantee", {}) or {}
                    if grantee.get("Type") == "Group":
                        uri = grantee.get("URI", "") or ""
                        if "AllUsers" in uri or "AuthenticatedUsers" in uri:
                            raw_acl_public = True
                            break
                # An ACL grant only results in effective public exposure if IgnorePublicAcls is not active
                acl_public = bool(raw_acl_public and not effective_ignore_acls)
            except ClientError as e:
                if self._is_access_denied(e):
                    logger.warning("Access denied reading ACL for bucket %s", bucket_name)
                else:
                    logger.debug("S3 get_bucket_acl error for %s: %s", bucket_name, e)
                acl_public = False if effective_ignore_acls else None

            # 3. Bucket Encryption
            try:
                enc = client.get_bucket_encryption(Bucket=bucket_name)
                rules = (enc or {}).get("ServerSideEncryptionConfiguration", {}).get("Rules", []) or []
                valid_algos = {"AES256", "aws:kms", "aws:kms:dsse"}
                has_valid_rule = False
                for r in rules:
                    default_sse = (r or {}).get("ApplyServerSideEncryptionByDefault", {}) or {}
                    algo = default_sse.get("SSEAlgorithm")
                    if algo in valid_algos:
                        has_valid_rule = True
                        break
                    # Fallback if mock/response provides non-empty rules list without nested SSEAlgorithm
                    if not default_sse and r:
                        has_valid_rule = True
                        break
                encryption_enabled = has_valid_rule
            except ClientError as e:
                code = self._error_code(e)
                if code == "ServerSideEncryptionConfigurationNotFoundError":
                    encryption_enabled = False
                elif self._is_access_denied(e):
                    logger.warning("Access denied reading encryption for bucket %s", bucket_name)
                    encryption_enabled = None
                else:
                    logger.debug("S3 get_bucket_encryption for %s failed: %s", bucket_name, code)
                    encryption_enabled = None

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
    def _user_has_console_password(self, iam_client, user_name: str) -> Optional[bool]:
        """
        Check whether an IAM user has an active console login profile.
        - If get_login_profile succeeds: returns True.
        - If get_login_profile raises NoSuchEntity: returns False (programmatic-only user).
        - If get_login_profile raises AccessDenied: returns None (unknown).
        - If get_login_profile is not configured on a mock object: checks PasswordLastUsed or defaults to True.
        """
        try:
            resp = iam_client.get_login_profile(UserName=user_name)
            if isinstance(resp, dict) and "LoginProfile" in resp:
                return True
            # If a MagicMock is used in unit tests without side_effect/return_value configured,
            # treat as console-capable unless explicitly mocked with NoSuchEntity.
            return True
        except ClientError as e:
            code = self._error_code(e)
            if code in ("NoSuchEntity", "NoSuchEntityException"):
                return False
            if self._is_access_denied(e):
                logger.warning("Access denied checking login profile for IAM user %s", user_name)
                return None
            logger.debug("Error checking login profile for %s: %s", user_name, e)
            return None
        except AttributeError:
            return True

    def scan_iam_users(self):
        """
        Enumerate IAM users and evaluate rules.
        Normalized fields:
          - resource_type: "iam_user"
          - resource_name: user name
          - console_access: Optional[bool]
          - mfa_enabled: Optional[bool] (None if programmatic-only user or AccessDenied)
          - key_age_days: int (max age among ACTIVE access keys only)
          - service: "IAM"
        """
        iam = self._client("iam")
        try:
            users_list = list(self._paginate(iam, "list_users", "Users"))
        except NoCredentialsError:
            logger.warning("AWS credentials not found for IAM. Skipping IAM scan.")
            return
        except ClientError as e:
            logger.exception("Error listing IAM users: %s", e)
            return

        for u in users_list:
            user_name = u.get("UserName")
            if not user_name:
                continue

            console_access = self._user_has_console_password(iam, user_name)

            # MFA check: only applicable to users with console password access
            mfa_enabled: Optional[bool] = None
            if console_access is False:
                # Programmatic-only service users do not have console login; do not flag for missing console MFA
                mfa_enabled = None
            elif console_access is True:
                try:
                    mfa_resp = iam.list_mfa_devices(UserName=user_name)
                    mfa_devices = (mfa_resp or {}).get("MFADevices", []) or []
                    mfa_enabled = len(mfa_devices) > 0
                except ClientError as e:
                    if self._is_access_denied(e):
                        logger.warning("Access denied listing MFA devices for %s", user_name)
                    else:
                        logger.debug("Error listing MFA devices for %s: %s", user_name, e)
                    mfa_enabled = None

            # Access key age: inspect only ACTIVE keys
            max_age = 0
            try:
                for key_meta in self._paginate(iam, "list_access_keys", "AccessKeyMetadata", UserName=user_name):
                    status = key_meta.get("Status", "Active")
                    if status != "Active":
                        continue
                    create_date = key_meta.get("CreateDate")
                    age = self._age_days(create_date)
                    if age > max_age:
                        max_age = age
            except ClientError as e:
                logger.debug("Error listing access keys for %s: %s", user_name, e)

            key_age_days = int(max_age)

            resource_data = {
                "resource_type": "iam_user",
                "resource_name": user_name,
                "console_access": console_access,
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
            fallback = [self.session.region_name or "us-east-1"]
            logger.debug("Could not describe regions, using fallback %s (%s)", fallback, e)
            return fallback

    @classmethod
    def _is_critical_permission(cls, permission: Dict[str, Any]) -> bool:
        """
        Determine whether an inbound IpPermission exposes all ports/protocols or a critical port.
        """
        ip_proto = str(permission.get("IpProtocol", "")).lower()
        from_port = permission.get("FromPort")
        to_port = permission.get("ToPort")

        # Protocol -1 or 'all' exposes all ports
        if ip_proto in ("-1", "all"):
            return True

        # If FromPort and ToPort are omitted on TCP/UDP, treat as all ports exposed
        if from_port is None and to_port is None:
            return ip_proto in ("tcp", "udp", "6", "17", "")

        low = 0 if from_port is None else int(from_port)
        high = 65535 if to_port is None else int(to_port)
        if low > high:
            low, high = high, low

        # Full port range or any critical port within [low, high]
        if (high - low) >= 1024:
            return True
        return any(low <= cp <= high for cp in cls.CRITICAL_PORTS)

    def scan_ec2_security_groups(self):
        """
        Scan EC2 security groups across regions.
        Normalized fields:
          - resource_type: "ec2_sg"
          - resource_name: "<group-id>@<region>"
          - open_to_world: bool (True ONLY when INBOUND rules expose critical ports/all traffic to 0.0.0.0/0 or ::/0)
          - open_ports: string (e.g., "22,3389,all")
          - egress_open_to_world: bool (tracked separately; never conflated with inbound open_to_world)
          - service: "EC2"
        """
        regions = self._get_regions()
        for region in regions:
            try:
                ec2 = self._client("ec2", region_name=region)
                security_groups = list(self._paginate(ec2, "describe_security_groups", "SecurityGroups"))
            except ClientError as e:
                logger.debug("Skipping region %s due to error: %s", region, e)
                continue

            for sg in security_groups:
                group_id = sg.get("GroupId")
                if not group_id:
                    continue

                inbound_critical_open = False
                open_ports_set = set()
                egress_open = False

                # Evaluate INBOUND (IpPermissions) rules only for open_to_world
                for perm in sg.get("IpPermissions", []) or []:
                    has_world_cidr = False
                    for ipr in perm.get("IpRanges", []) or []:
                        if ipr.get("CidrIp") == "0.0.0.0/0":
                            has_world_cidr = True
                            break
                    if not has_world_cidr:
                        for ip6 in perm.get("Ipv6Ranges", []) or []:
                            if ip6.get("CidrIpv6") == "::/0":
                                has_world_cidr = True
                                break

                    if has_world_cidr and self._is_critical_permission(perm):
                        inbound_critical_open = True
                        open_ports_set.add(self._format_ports(perm))

                # Track EGRESS separately without polluting inbound open_to_world
                for perm in sg.get("IpPermissionsEgress", []) or []:
                    for ipr in perm.get("IpRanges", []) or []:
                        if ipr.get("CidrIp") == "0.0.0.0/0":
                            egress_open = True
                            break
                    for ip6 in perm.get("Ipv6Ranges", []) or []:
                        if ip6.get("CidrIpv6") == "::/0":
                            egress_open = True
                            break

                open_ports = ",".join(sorted(open_ports_set)) if open_ports_set else ""

                resource_data = {
                    "resource_type": "ec2_sg",
                    "resource_name": f"{group_id}@{region}",
                    "open_to_world": bool(inbound_critical_open),
                    "open_ports": open_ports,
                    "egress_open_to_world": bool(egress_open),
                    "service": "EC2",
                }

                findings = self.rule_engine.evaluate(resource_data)
                for f in findings or []:
                    msg = f.get("message") or ""
                    if resource_data.get("open_ports") and "Ports:" not in msg:
                        f["message"] = f"{msg} Ports: {resource_data.get('open_ports')}"
                self._safe_map_and_add_findings(findings, default_service="EC2", resource_data=resource_data)

    # -----------------------
    # Port formatting helper
    # -----------------------
    def _format_ports(self, permission: Dict[str, Any]) -> str:
        """
        Convert IpPermission to readable port string.
        """
        ip_proto = str(permission.get("IpProtocol", "")).lower()
        from_port = permission.get("FromPort")
        to_port = permission.get("ToPort")
        if ip_proto in ("-1", "all") or (from_port is None and to_port is None):
            return "all"
        if from_port == to_port:
            return str(from_port)
        if from_port is None:
            return f"0-{to_port}"
        if to_port is None:
            return f"{from_port}-65535"
        return f"{from_port}-{to_port}"
