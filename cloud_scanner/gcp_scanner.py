# cloud_scanner/gcp_scanner.py
from typing import List, Optional, Dict, Any, Set
import logging
import os

from .core import CloudScanner
from rule_loader import RuleLoader
from rule_engine import RuleEngine

# google cloud imports
from google.auth import default as gcloud_default
from googleapiclient.discovery import build
from google.cloud import storage

logger = logging.getLogger(__name__)


class GCPScanner(CloudScanner):
    PUBLIC_IAM_MEMBERS: Set[str] = {"allUsers", "allAuthenticatedUsers"}
    CRITICAL_PORTS: Set[int] = {
        20, 21, 22, 23, 25, 53, 110, 135, 137, 138, 139, 143,
        389, 445, 1433, 1434, 1521, 2049, 2375, 2376, 3000,
        3306, 3389, 4333, 5000, 5432, 5500, 5601, 5900, 5985,
        5986, 6379, 7001, 8000, 8080, 8443, 8888, 9042, 9200,
        9300, 11211, 27017, 27018,
    }

    def __init__(
        self,
        project: Optional[str] = None,
        rules_path: str = "rules.yaml",
        creds_path: Optional[str] = None,
    ):
        super().__init__()
        loader = RuleLoader(rules_path=rules_path)
        raw_rules = loader.get_rules_for_cloud("gcp") or []
        for r in raw_rules:
            if "cloud" not in r:
                r["cloud"] = "GCP"
        self.rule_engine = RuleEngine(raw_rules)

        # services -> handlers
        self.handlers = {
            "storage": self.scan_storage_buckets,
            "compute": self.scan_compute_instances,
            "iam": self.scan_iam_roles,
            "network": self.scan_firewalls,
        }

        # auth / project
        self.creds_path = creds_path
        if creds_path:
            os.environ["GOOGLE_APPLICATION_CREDENTIALS"] = creds_path

        detected_project = None
        self.creds = None
        try:
            self.creds, detected_project = gcloud_default()
        except Exception as e:
            logger.warning("Could not load default GCP credentials during init: %s", e)

        self.project = project or detected_project

        # clients (create lazily to avoid import/auth issues)
        self._storage_client = None
        self._compute_srv = None
        self._iam_srv = None

    # public scan accepts services param (list or None)
    def scan(self, services: Optional[List[str]] = None):
        logger.info("Starting GCP scan for project: %s", self.project)
        services_requested = services or ["all"]
        if "all" in services_requested or services_requested == ["all"]:
            to_run = list(self.handlers.values())
        else:
            to_run = []
            normalized = [s.lower() for s in services_requested]
            for s in normalized:
                h = self.handlers.get(s)
                if h and h not in to_run:
                    to_run.append(h)

        for handler in to_run:
            try:
                handler()
            except Exception as e:
                logger.exception("GCP handler %s failed: %s", getattr(handler, "__name__", str(handler)), e)

    # -----------------------
    # 1. Cloud Storage Buckets (GCP-SB-001 & GCP-SB-002)
    # -----------------------
    def _get_storage(self):
        if not self._storage_client:
            self._storage_client = storage.Client(project=self.project, credentials=self.creds)
        return self._storage_client

    def scan_storage_buckets(self):
        try:
            client = self._get_storage()
            buckets = list(client.list_buckets())
        except Exception as e:
            logger.error("Failed to list GCP storage buckets: %s", e)
            return

        for bucket in buckets:
            bucket_name = getattr(bucket, "name", None)
            if not bucket_name:
                continue

            # Check whether Public Access Prevention is enforced on the bucket
            iam_cfg = getattr(bucket, "iam_configuration", None)
            pap_enforced = False
            if isinstance(iam_cfg, dict):
                pap_enforced = str(iam_cfg.get("public_access_prevention", "")).lower() == "enforced"
            elif iam_cfg is not None:
                pap_val = getattr(iam_cfg, "public_access_prevention", None)
                if isinstance(pap_val, str):
                    pap_enforced = pap_val.lower() == "enforced"

            # Inspect IAM policy bindings for allUsers / allAuthenticatedUsers
            public_access: Optional[bool] = None
            public_members: List[str] = []
            if pap_enforced:
                public_access = False
            else:
                try:
                    policy = bucket.get_iam_policy(requested_policy_version=3)
                    bindings = getattr(policy, "bindings", None)
                    if bindings is None and isinstance(policy, dict):
                        bindings = policy.get("bindings", [])
                    bindings = bindings or []

                    is_pub = False
                    for b in bindings:
                        members = b.get("members", []) if isinstance(b, dict) else getattr(b, "members", [])
                        role = b.get("role", "") if isinstance(b, dict) else getattr(b, "role", "")
                        for m in members or []:
                            if m in self.PUBLIC_IAM_MEMBERS:
                                is_pub = True
                                public_members.append(f"{m} ({role})")
                    public_access = is_pub
                except Exception as e:
                    logger.warning("Could not retrieve IAM policy for bucket %s: %s", bucket_name, e)
                    public_access = None

            # Evaluate Customer-Managed Encryption Key (CMEK) configuration
            cmek_enabled: Optional[bool] = None
            kms_key = getattr(bucket, "default_kms_key_name", None)
            if isinstance(kms_key, str):
                cmek_enabled = len(kms_key.strip()) > 0
            elif kms_key is None:
                cmek_enabled = False

            rd = {
                "resource_type": "gcp_storage_bucket",
                "resource_name": bucket_name,
                "public_access": public_access,
                "cmek_enabled": cmek_enabled,
                "public_members": public_members,
                "service": "StorageBucket",
            }
            matches = self.rule_engine.evaluate(rd)
            for f in matches:
                msg = f.get("message") or ""
                if f.get("rule_id") == "GCP-SB-001" and public_members and "Bindings:" not in msg:
                    msg = f"{msg} (Bindings: {', '.join(public_members)})"
                self.add_finding(
                    cloud="GCP",
                    service="StorageBucket",
                    resource=bucket_name,
                    rule_id=f.get("rule_id"),
                    severity=f.get("severity"),
                    message=msg,
                    remediation=f.get("remediation"),
                )

    # -----------------------
    # 2. Compute Engine Instances (GCP-VM-001)
    # -----------------------
    def _get_compute(self):
        if not self._compute_srv:
            self._compute_srv = build("compute", "v1", credentials=self.creds)
        return self._compute_srv

    def scan_compute_instances(self):
        try:
            compute = self._get_compute()
            req = compute.instances().aggregatedList(project=self.project)
        except Exception as e:
            logger.error("Failed to initialize GCP Compute instances scan: %s", e)
            return

        while req is not None:
            try:
                resp = req.execute()
            except Exception as e:
                logger.error("GCP instances aggregatedList failed: %s", e)
                break

            for zone, data in (resp or {}).get("items", {}).items():
                if not isinstance(data, dict):
                    continue
                for inst in data.get("instances", []) or []:
                    inst_name = inst.get("name")
                    if not inst_name:
                        continue

                    external_ips: List[str] = []
                    for ni in inst.get("networkInterfaces", []) or []:
                        if not isinstance(ni, dict):
                            continue
                        for ac in ni.get("accessConfigs", []) or []:
                            if isinstance(ac, dict):
                                nat_ip = ac.get("natIP")
                                if nat_ip and isinstance(nat_ip, str) and nat_ip.strip():
                                    external_ips.append(nat_ip.strip())
                        for ipv6_ac in ni.get("ipv6AccessConfigs", []) or []:
                            if isinstance(ipv6_ac, dict):
                                ext_ipv6 = ipv6_ac.get("externalIpv6")
                                if ext_ipv6 and isinstance(ext_ipv6, str) and ext_ipv6.strip():
                                    external_ips.append(ext_ipv6.strip())

                    has_public_ip = len(external_ips) > 0

                    rd = {
                        "resource_type": "gcp_compute_instance",
                        "resource_name": inst_name,
                        "public_ip": has_public_ip,
                        "external_ips": external_ips,
                        "service": "ComputeInstance",
                    }
                    matches = self.rule_engine.evaluate(rd)
                    for f in matches:
                        msg = f.get("message") or ""
                        if external_ips and "External IP" not in msg:
                            msg = f"{msg} (External IPs: {', '.join(external_ips)})"
                        self.add_finding(
                            cloud="GCP",
                            service="Compute",
                            resource=rd["resource_name"],
                            rule_id=f.get("rule_id"),
                            severity=f.get("severity"),
                            message=msg,
                            remediation=f.get("remediation"),
                        )

            try:
                req = compute.instances().aggregatedList_next(previous_request=req, previous_response=resp)
            except Exception:
                req = None

    # -----------------------
    # 3. Cloud Resource Manager IAM Bindings (GCP-IAM-001)
    # -----------------------
    def scan_iam_roles(self):
        try:
            if not self._iam_srv:
                self._iam_srv = build("cloudresourcemanager", "v1", credentials=self.creds)
            policy = self._iam_srv.projects().getIamPolicy(resource=self.project, body={}).execute()
        except Exception as e:
            logger.error("GCP IAM scan failed: %s", e)
            return

        for binding in (policy or {}).get("bindings", []) or []:
            if not isinstance(binding, dict):
                continue
            role = str(binding.get("role") or "").strip()
            members = [str(m) for m in (binding.get("members") or []) if m]
            if not role:
                continue

            # Exact primitive Owner role match (do not match roles/storage.objectOwner etc.)
            is_primitive_owner = role.lower() == "roles/owner" and len(members) > 0

            members_str = ", ".join(members) if members else "none"
            resource_label = f"{role} ({members_str})" if is_primitive_owner else role

            rd = {
                "resource_type": "gcp_iam_binding",
                "resource_name": resource_label,
                "role": role,
                "members": members,
                "owner_role": is_primitive_owner,
                "service": "IAM",
            }
            matches = self.rule_engine.evaluate(rd)
            for f in matches:
                msg = f.get("message") or ""
                if is_primitive_owner and members and "Members:" not in msg:
                    msg = f"{msg} (Members: {members_str})"
                self.add_finding(
                    cloud="GCP",
                    service="IAM",
                    resource=rd["resource_name"],
                    rule_id=f.get("rule_id"),
                    severity=f.get("severity"),
                    message=msg,
                    remediation=f.get("remediation"),
                )

    # -----------------------
    # 4. VPC Firewall Rules (GCP-FW-001)
    # -----------------------
    @classmethod
    def _port_spec_is_critical(cls, port_spec: str) -> bool:
        spec = str(port_spec).strip()
        if not spec:
            return False
        if "-" in spec:
            parts = spec.split("-", 1)
            try:
                low, high = int(parts[0]), int(parts[1])
                if low > high:
                    low, high = high, low
                if (high - low) >= 1024:
                    return True
                return any(low <= cp <= high for cp in cls.CRITICAL_PORTS)
            except ValueError:
                return False
        else:
            try:
                return int(spec) in cls.CRITICAL_PORTS
            except ValueError:
                return False

    @classmethod
    def _allowed_rule_exposes_critical_ports(cls, allowed_entry: Dict[str, Any]) -> bool:
        proto = str(allowed_entry.get("IPProtocol", "")).strip().lower()
        ports = allowed_entry.get("ports")
        if proto in ("all", "-1", "sctp"):
            return True
        if proto in ("tcp", "udp", "6", "17"):
            # In GCP firewall rules, omitting 'ports' on tcp/udp allows ALL ports (1-65535)
            if not ports:
                return True
            return any(cls._port_spec_is_critical(p) for p in ports)
        return False

    def scan_firewalls(self):
        try:
            compute = self._get_compute()
            req = compute.firewalls().list(project=self.project)
        except Exception as e:
            logger.error("Failed to initialize GCP Firewall scan: %s", e)
            return

        while req is not None:
            try:
                resp = req.execute()
            except Exception as e:
                logger.error("Firewall scan failed: %s", e)
                break

            for fw in (resp or {}).get("items", []) or []:
                if not isinstance(fw, dict):
                    continue
                fw_name = fw.get("name")
                if not fw_name:
                    continue

                # Ignore disabled firewall rules and EGRESS firewall rules
                is_disabled = bool(fw.get("disabled", False))
                direction = str(fw.get("direction", "INGRESS") or "INGRESS").strip().upper()
                allowed_rules = fw.get("allowed", []) or []
                source_ranges = [str(r).strip() for r in (fw.get("sourceRanges", []) or []) if r]

                has_public_source = any(r in ("0.0.0.0/0", "any", "::/0", "*") for r in source_ranges)

                open_to_world = False
                exposed_specs: List[str] = []

                if not is_disabled and direction == "INGRESS" and has_public_source and allowed_rules:
                    for rule in allowed_rules:
                        if isinstance(rule, dict) and self._allowed_rule_exposes_critical_ports(rule):
                            open_to_world = True
                            proto = rule.get("IPProtocol", "all")
                            ports = ",".join(rule.get("ports", ["all"]))
                            exposed_specs.append(f"{proto}:{ports}")

                rd = {
                    "resource_type": "gcp_firewall",
                    "resource_name": fw_name,
                    "open_to_world": open_to_world,
                    "inbound_open": open_to_world,
                    "exposed_protocols_ports": exposed_specs,
                    "service": "Network",
                }
                matches = self.rule_engine.evaluate(rd)
                for f in matches:
                    msg = f.get("message") or ""
                    if exposed_specs and "Exposed:" not in msg:
                        msg = f"{msg} (Exposed: {', '.join(exposed_specs)})"
                    self.add_finding(
                        cloud="GCP",
                        service="Network",
                        resource=rd["resource_name"],
                        rule_id=f.get("rule_id"),
                        severity=f.get("severity"),
                        message=msg,
                        remediation=f.get("remediation"),
                    )

            try:
                if hasattr(compute.firewalls(), "list_next"):
                    req = compute.firewalls().list_next(previous_request=req, previous_response=resp)
                else:
                    req = None
            except Exception:
                req = None
