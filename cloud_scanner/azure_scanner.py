from typing import List, Optional
import logging

from .core import CloudScanner
from rule_loader import RuleLoader
from rule_engine import RuleEngine

# Azure SDK
from azure.identity import AzureCliCredential, DefaultAzureCredential
from azure.mgmt.resource import SubscriptionClient
from azure.mgmt.storage import StorageManagementClient
from azure.mgmt.network import NetworkManagementClient
from azure.mgmt.compute import ComputeManagementClient
from azure.mgmt.resource import ResourceManagementClient
from azure.storage.blob import BlobServiceClient
from azure.core.exceptions import AzureError


logger = logging.getLogger(__name__)


class AzureScanner(CloudScanner):
    def __init__(self, subscription_id: Optional[str] = None,
                 rules_path: str = "rules.yaml",
                 prefer_cli_cred: bool = True):
        super().__init__()

        # ----- Load Azure rules -----
        loader = RuleLoader(rules_path)
        raw_rules = loader.get_rules_for_cloud("azure") or []

        for r in raw_rules:
            r["cloud"] = "Azure"

        self.rule_engine = RuleEngine(raw_rules)

        # All resource_types referenced in the YAML
        self.rule_resource_types = sorted(set(
            r.get("resource")
            or r.get("resource_type")
            for r in raw_rules
        ))

        # Map resource_type → handler
        self.resource_handlers = {
            "azure_storage": self.scan_storage,
            "azure_storage_account": self.scan_storage,
            "azure_nsg": self.scan_nsg,
            "azure_vm": self.scan_vms,
            "azure_identity": self.scan_identity,
        }

        # ----- Credentials -----
        try:
            if prefer_cli_cred:
                logger.debug("Using AzureCliCredential")
                self.credential = AzureCliCredential()
                self.credential.get_token("https://management.azure.com/.default")
            else:
                raise Exception("Default forced")
        except Exception:
            logger.debug("Falling back to DefaultAzureCredential")
            self.credential = DefaultAzureCredential()

        # Store subscription
        self.subscription_id = subscription_id

        # Client for subscription enumeration
        self.sub_client = SubscriptionClient(self.credential)

        # Silence Azure HTTP noise
        logging.getLogger("azure.core.pipeline.policies.http_logging_policy").setLevel(logging.WARNING)

    # ----------------------------------------------------------------------
    # Entry Point
    # ----------------------------------------------------------------------
    def scan(self, services: Optional[List[str]] = None):

        logger.info("Starting Azure scan")

        services = services or ["all"]

        if "all" in services:
            handlers = []
            for rt in self.rule_resource_types:
                h = self.resource_handlers.get(rt)
                if h and h not in handlers:
                    handlers.append(h)
        else:
            svc_map = {
                "storage": [self.scan_storage],
                "network": [self.scan_nsg],
                "nsg": [self.scan_nsg],
                "compute": [self.scan_vms],
                "identity": [self.scan_identity],
            }
            handlers = []
            for s in services:
                for h in svc_map.get(s, []):
                    if h not in handlers:
                        handlers.append(h)

        # which subscriptions to scan
        subs = [self.subscription_id] if self.subscription_id else [
            s.subscription_id for s in self.sub_client.subscriptions.list()
        ]

        for sub in subs:
            logger.info(f"Scanning subscription: {sub}")

            # Create clients
            try:
                storage_client = StorageManagementClient(self.credential, sub)
                network_client = NetworkManagementClient(self.credential, sub)
                compute_client = ComputeManagementClient(self.credential, sub)
                resource_client = ResourceManagementClient(self.credential, sub)
            except Exception as e:
                logger.error(f"Failed to initialize clients for {sub}: {e}")
                continue

            # Run requested handlers
            for h in handlers:
                try:
                    if h == self.scan_storage:
                        h(storage_client, sub)
                    elif h == self.scan_nsg:
                        h(network_client, sub)
                    elif h == self.scan_vms:
                        h(compute_client, sub)
                    elif h == self.scan_identity:
                        h(resource_client, sub)
                except Exception as e:
                    logger.error(f"Handler {h.__name__} failed: {e}")

    # ----------------------------------------------------------------------
    # Storage Accounts + Blob Containers
    # ----------------------------------------------------------------------
    def scan_storage(self, storage_client: StorageManagementClient, sub: str):
        try:
            accounts = list(storage_client.storage_accounts.list())
        except AzureError as e:
            logger.error(f"Storage list failed: {e}")
            return

        for acct in accounts:
            name = acct.name
            rg = acct.id.split("/resourceGroups/")[1].split("/")[0]

            # ----- account-level properties -----
            try:
                props = storage_client.storage_accounts.get_properties(rg, name)
                https = bool(getattr(props, "enable_https_traffic_only", False))
                allow_public = bool(getattr(props, "allow_blob_public_access", False))
            except Exception:
                https = False
                allow_public = False

            # Evaluate account-level rules
            rd_acct = {
                "resource_type": "azure_storage_account",
                "resource_name": name,
                "https_enforced": https,
                "allow_blob_public_access": allow_public,
                "service": "StorageAccount",
            }

            for f in self.rule_engine.evaluate(rd_acct):
                self.add_finding("Azure", "StorageAccount", name,
                                 f["rule_id"], f["severity"], f["message"], f["remediation"])

            # also evaluate under "azure_storage" to catch generic rules
            rd_acct2 = rd_acct.copy()
            rd_acct2["resource_type"] = "azure_storage"
            for f in self.rule_engine.evaluate(rd_acct2):
                self.add_finding("Azure", "StorageAccount", name,
                                 f["rule_id"], f["severity"], f["message"], f["remediation"])

            # ----- container-level: list containers -----
            try:
                blob = BlobServiceClient(
                    account_url=f"https://{name}.blob.core.windows.net",
                    credential=self.credential
                )

                for c in blob.list_containers():
                    rd = {
                        "resource_type": "azure_storage",
                        "resource_name": f"{name}/{c.name}",
                        "public_access": bool(getattr(c, "public_access", None)),
                        "https_enforced": https,
                        "service": "BlobStorage",
                    }

                    for f in self.rule_engine.evaluate(rd):
                        self.add_finding("Azure", "BlobStorage", rd["resource_name"],
                                         f["rule_id"], f["severity"], f["message"], f["remediation"])
            except Exception:
                logger.debug(f"No data-plane access for {name}")

    # ----------------------------------------------------------------------
    # NSGs
    # ----------------------------------------------------------------------
    def scan_nsg(self, net_client: NetworkManagementClient, sub: str):
        try:
            nsgs = list(net_client.network_security_groups.list_all())
        except AzureError:
            logger.error("NSG list failed")
            return

        for nsg in nsgs:
            nsg_id = nsg.id

            open_inbound = False
            for rule in getattr(nsg, "security_rules", []) or []:
                if getattr(rule, "source_address_prefix", "") in ["*", "0.0.0.0/0", "Internet"]:
                    open_inbound = True
                for p in getattr(rule, "source_address_prefixes", []) or []:
                    if p in ["*", "0.0.0.0/0", "Internet"]:
                        open_inbound = True

            rd = {
                "resource_type": "azure_nsg",
                "resource_name": nsg_id,
                "inbound_open": open_inbound,
                "service": "NSG",
            }

            for f in self.rule_engine.evaluate(rd):
                self.add_finding("Azure", "NSG", nsg_id,
                                 f["rule_id"], f["severity"], f["message"], f["remediation"])

    # ----------------------------------------------------------------------
    # VMs
    # ----------------------------------------------------------------------
    def scan_vms(self, compute_client: ComputeManagementClient, sub: str):
        try:
            vms = list(compute_client.virtual_machines.list_all())
        except AzureError:
            logger.error("VM list failed")
            return

        for vm in vms:
            vm_name = vm.name

            rd = {
                "resource_type": "azure_vm",
                "resource_name": vm_name,
                "public_ip": False,               # extend if needed
                "endpoint_protection": False,     # extend if needed
                "service": "VM",
            }

            for f in self.rule_engine.evaluate(rd):
                self.add_finding("Azure", "VM", vm_name,
                                 f["rule_id"], f["severity"], f["message"], f["remediation"])

    # ----------------------------------------------------------------------
    # Identity / Role Assignments
    # ----------------------------------------------------------------------
    def scan_identity(self, res_client: ResourceManagementClient, sub: str):
        try:
            roles = res_client.role_assignments.list_for_scope(f"/subscriptions/{sub}")
        except Exception:
            return

        for r in roles:
            role = (r.role_definition_id or "").lower()

            is_owner = role.endswith("/8e3af657-a8ff-443c-a75c-2fe8c4bcb635")

            rd = {
                "resource_type": "azure_identity",
                "resource_name": getattr(r, "principal_id", "unknown"),
                "excessive_permissions": is_owner,
                "service": "Identity",
            }

            for f in self.rule_engine.evaluate(rd):
                self.add_finding("Azure", "Identity", rd["resource_name"],
                                 f["rule_id"], f["severity"], f["message"], f["remediation"])
