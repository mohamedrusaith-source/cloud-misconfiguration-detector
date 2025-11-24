# cloud_scanner/gcp_scanner.py
from typing import List, Optional
import logging

from .core import CloudScanner
from rule_loader import RuleLoader
from rule_engine import RuleEngine

# google cloud imports
from google.auth import default as gcloud_default
from googleapiclient.discovery import build
from google.cloud import storage

logger = logging.getLogger(__name__)

class GCPScanner(CloudScanner):
    def __init__(self, project: Optional[str] = None, rules_path: str = "rules.yaml", creds_path: Optional[str] = None):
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
        if creds_path:
            # if user provided a service account json path you can set GOOGLE_APPLICATION_CREDENTIALS externally
            import os
            os.environ["GOOGLE_APPLICATION_CREDENTIALS"] = creds_path

        creds, detected_project = gcloud_default()
        if not project:
            project = detected_project
        self.project = project

        # clients (create lazily to avoid import issues)
        self._storage_client = None
        self._compute_srv = None
        self._iam_srv = None

    # public scan accepts services param (list or None)
    def scan(self, services: Optional[List[str]] = None):
        logger.info("Starting GCP scan for project: %s", self.project)
        services_requested = services or ["all"]
        # if 'all' requested, run all handlers detected in rules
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

    # handlers (minimal implementations)
    def _get_storage(self):
        if not self._storage_client:
            self._storage_client = storage.Client(project=self.project)
        return self._storage_client

    def scan_storage_buckets(self):
        client = self._get_storage()
        for bucket in client.list_buckets():
            rd = {
                "resource_type": "gcp_storage_bucket",
                "resource_name": bucket.name,
                # example property for rules: uniform_bucket_level_access or public ACL
                "public_access": getattr(bucket, "iam_configuration", None) is None,  # placeholder
                "service": "StorageBucket"
            }
            matches = self.rule_engine.evaluate(rd)
            for f in matches:
                self.add_finding(cloud="GCP", service="StorageBucket", resource=bucket.name,
                                 rule_id=f.get("rule_id"), severity=f.get("severity"),
                                 message=f.get("message"), remediation=f.get("remediation"))

    def _get_compute(self):
        if not self._compute_srv:
            self._compute_srv = build("compute", "v1")
        return self._compute_srv

    def scan_compute_instances(self):
        compute = self._get_compute()
        # list instances across zones (simple approach)
        req = compute.instances().aggregatedList(project=self.project)
        while req is not None:
            resp = req.execute()
            for zone, data in resp.get("items", {}).items():
                for inst in data.get("instances", []) or []:
                    rd = {
                        "resource_type": "gcp_compute_instance",
                        "resource_name": inst.get("name"),
                        "public_ip": any("natIP" in ni.get("networkIP", "") for ni in inst.get("networkInterfaces", []) or []),
                        "service": "ComputeInstance"
                    }
                    matches = self.rule_engine.evaluate(rd)
                    for f in matches:
                        self.add_finding(cloud="GCP", service="Compute", resource=rd["resource_name"],
                                         rule_id=f.get("rule_id"), severity=f.get("severity"),
                                         message=f.get("message"), remediation=f.get("remediation"))
            req = compute.instances().aggregatedList_next(previous_request=req, previous_response=resp)

    def scan_iam_roles(self):
        # minimal IAM scan using cloudresourcemanager or iam API
        try:
            iam = build("cloudresourcemanager", "v1")
            policy = iam.projects().getIamPolicy(resource=self.project, body={}).execute()
            for binding in policy.get("bindings", []) or []:
                rd = {
                    "resource_type": "gcp_iam_binding",
                    "resource_name": f"{binding.get('role')}",
                    "excessive_permissions": "owner" in binding.get("role", "").lower(),
                    "service": "IAM"
                }
                matches = self.rule_engine.evaluate(rd)
                for f in matches:
                    self.add_finding(cloud="GCP", service="IAM", resource=rd["resource_name"],
                                     rule_id=f.get("rule_id"), severity=f.get("severity"),
                                     message=f.get("message"), remediation=f.get("remediation"))
        except Exception:
            logger.exception("IAM scan failed")

    def scan_firewalls(self):
        try:
            compute = self._get_compute()
            req = compute.firewalls().list(project=self.project)
            resp = req.execute()
            for fw in resp.get("items", []) or []:
                # detect 0.0.0.0/0 allowed ingress rules
                open_to_world = False
                for rule in fw.get("allowed", []) or []:
                    # cloud firewall has 'sourceRanges'
                    for r in fw.get("sourceRanges", []) or []:
                        if r in ("0.0.0.0/0", "any", "::/0"):
                            open_to_world = True
                rd = {
                    "resource_type": "gcp_firewall",
                    "resource_name": fw.get("name"),
                    "inbound_open": open_to_world,
                    "service": "Network"
                }
                matches = self.rule_engine.evaluate(rd)
                for f in matches:
                    self.add_finding(cloud="GCP", service="Network", resource=rd["resource_name"],
                                     rule_id=f.get("rule_id"), severity=f.get("severity"),
                                     message=f.get("message"), remediation=f.get("remediation"))
        except Exception:
            logger.exception("Firewall scan failed")
