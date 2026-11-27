from typing import List, Optional, Set
import logging
import re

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
    OWNER_ROLE_GUID = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
    INTERNET_SOURCES: Set[str] = {"*", "0.0.0.0/0", "::/0", "internet", "any"}

    def __init__(
        self,
        subscription_id: Optional[str] = None,
        rules_path: str = "rules.yaml",
        prefer_cli_cred: bool = True,
    ):
        super().__init__()

        # ----- Load Azure rules -----
        loader = RuleLoader(rules_path)
        raw_rules = loader.get_rules_for_cloud("azure") or []

        for r in raw_rules:
            r["cloud"] = "Azure"

        self.rule_engine = RuleEngine(raw_rules)

        # All resource_types referenced in the YAML
        self.rule_resource_types = sorted(
            set(
                r.get("resource") or r.get("resource_type")
                for r in raw_rules
                if (r.get("resource") or r.get("resource_type"))
            )
        )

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
                raise RuntimeError("Default credential fallback requested")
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
                "vm": [self.scan_vms],
                "identity": [self.scan_identity],
                "iam": [self.scan_identity],
            }
            handlers = []
            for s in services:
                for h in svc_map.get(s.lower(), []):
                    if h not in handlers:
                        handlers.append(h)

        # Determine subscriptions to scan
        try:
            subs = (
                [self.subscription_id]
                if self.subscription_id
                else [s.subscription_id for s in self.sub_client.subscriptions.list()]
            )
        except Exception as e:
            logger.error("Failed to list Azure subscriptions: %s", e)
            return

        for sub in subs:
            logger.info("Scanning subscription: %s", sub)

            try:
                storage_client = StorageManagementClient(self.credential, sub)
                network_client = NetworkManagementClient(self.credential, sub)
                compute_client = ComputeManagementClient(self.credential, sub)
                resource_client = ResourceManagementClient(self.credential, sub)
            except Exception as e:
                logger.error("Failed to initialize clients for %s: %s", sub, e)
                continue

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
                    logger.error("Handler %s failed: %s", getattr(h, "__name__", str(h)), e)

    @staticmethod
    def _extract_resource_group(resource_id: Optional[str]) -> Optional[str]:
        if not resource_id or not isinstance(resource_id, str):
            return None
        match = re.search(r"/resourceGroups/([^/]+)", resource_id, re.IGNORECASE)
        return match.group(1) if match else None

    # ----------------------------------------------------------------------
    # Storage Accounts + Blob Containers
    # ----------------------------------------------------------------------
    def scan_storage(self, storage_client: StorageManagementClient, sub: str):
        try:
            accounts = list(storage_client.storage_accounts.list())
        except Exception as e:
            logger.error("Storage list failed: %s", e)
            return

        for acct in accounts:
            name = getattr(acct, "name", None)
            if not name:
                continue
            rg = self._extract_resource_group(getattr(acct, "id", ""))

            # ----- Account-level properties -----
            https: Optional[bool] = None
            allow_public: Optional[bool] = None

            try:
                props = (
                    storage_client.storage_accounts.get_properties(rg, name)
                    if rg
                    else acct
                )
                raw_https = getattr(props, "enable_https_traffic_only", None)
                if raw_https is not None:
                    https = bool(raw_https)

                raw_pub = getattr(props, "allow_blob_public_access", None)
                if raw_pub is not None:
                    allow_public = bool(raw_pub)
            except Exception as e:
                logger.warning("Failed to get properties for storage account %s: %s", name, e)
                # Leave https and allow_public as None so API errors are not misreported as findings
                https = None
                allow_public = None

            # Evaluate account-level rules ONCE under "azure_storage"
            rd_acct = {
                "resource_type": "azure_storage",
                "resource_name": name,
                "public_access": allow_public,
                "allow_blob_public_access": allow_public,
                "https_enforced": https,
                "service": "StorageAccount",
            }

            for f in self.rule_engine.evaluate(rd_acct):
                self.add_finding(
                    "Azure",
                    "StorageAccount",
                    name,
                    f["rule_id"],
                    f["severity"],
                    f["message"],
                    f["remediation"],
                )

            # ----- Container-level public access check -----
            # If account-level allow_blob_public_access is explicitly False, containers cannot be public
            if allow_public is False:
                continue

            try:
                blob = BlobServiceClient(
                    account_url=f"https://{name}.blob.core.windows.net",
                    credential=self.credential,
                )

                for c in blob.list_containers():
                    c_name = getattr(c, "name", "unknown")
                    c_pub = getattr(c, "public_access", None)
                    is_container_public = bool(c_pub and str(c_pub).lower() != "none")
                    # Omit https_enforced on container dict so AZ-STG-002 does not duplicate per container
                    rd_container = {
                        "resource_type": "azure_storage",
                        "resource_name": f"{name}/{c_name}",
                        "public_access": is_container_public,
                        "service": "BlobStorage",
                    }

                    for f in self.rule_engine.evaluate(rd_container):
                        self.add_finding(
                            "Azure",
                            "BlobStorage",
                            rd_container["resource_name"],
                            f["rule_id"],
                            f["severity"],
                            f["message"],
                            f["remediation"],
                        )
            except Exception as e:
                logger.debug("No data-plane container access for %s: %s", name, e)

    # ----------------------------------------------------------------------
    # NSGs
    # ----------------------------------------------------------------------
    def scan_nsg(self, net_client: NetworkManagementClient, sub: str):
        try:
            nsgs = list(net_client.network_security_groups.list_all())
        except Exception as e:
            logger.error("NSG list failed: %s", e)
            return

        for nsg in nsgs:
            nsg_id = getattr(nsg, "id", None) or getattr(nsg, "name", "unknown-nsg")

            open_inbound = False
            exposed_ports = []

            for rule in getattr(nsg, "security_rules", []) or []:
                direction = str(getattr(rule, "direction", "") or "").strip().lower()
                access = str(getattr(rule, "access", "") or "").strip().lower()

                # Only Inbound + Allow rules can expose workloads to inbound internet traffic
                if direction != "inbound" or access != "allow":
                    continue

                prefixes = []
                single_prefix = getattr(rule, "source_address_prefix", None)
                if single_prefix:
                    prefixes.append(str(single_prefix).strip().lower())
                for p in getattr(rule, "source_address_prefixes", []) or []:
                    if p:
                        prefixes.append(str(p).strip().lower())

                if any(p in self.INTERNET_SOURCES for p in prefixes):
                    open_inbound = True
                    dest_port = getattr(rule, "destination_port_range", None) or ",".join(
                        getattr(rule, "destination_port_ranges", []) or []
                    )
                    if dest_port:
                        exposed_ports.append(str(dest_port))

            rd = {
                "resource_type": "azure_nsg",
                "resource_name": nsg_id,
                "inbound_open": open_inbound,
                "exposed_ports": ",".join(exposed_ports),
                "service": "NSG",
            }

            for f in self.rule_engine.evaluate(rd):
                msg = f["message"]
                if exposed_ports and "Ports:" not in msg:
                    msg = f"{msg} (Exposed ports: {','.join(exposed_ports)})"
                self.add_finding(
                    "Azure",
                    "NSG",
                    nsg_id,
                    f["rule_id"],
                    f["severity"],
                    msg,
                    f["remediation"],
                )

    # ----------------------------------------------------------------------
    # VMs
    # ----------------------------------------------------------------------
    def scan_vms(self, compute_client: ComputeManagementClient, sub: str):
        """
        Evaluate Azure VMs without hardcoding false security states.
        Because ComputeManagementClient.virtual_machines.list_all() does not return
        operational Microsoft Defender for Cloud endpoint protection health unless
        explicitly provided on the VM object/security profile, endpoint_protection
        defaults to None (unknown/unverified) rather than falsely flagging every VM.
        """
        try:
            vms = list(compute_client.virtual_machines.list_all())
        except Exception as e:
            logger.error("VM list failed: %s", e)
            return

        for vm in vms:
            vm_name = getattr(vm, "name", None)
            if not vm_name:
                continue

            # Only set endpoint_protection to a boolean if explicitly verifiable from the VM object
            endpoint_protection: Optional[bool] = getattr(vm, "endpoint_protection", None)
            if not isinstance(endpoint_protection, bool):
                endpoint_protection = None

            public_ip: Optional[bool] = getattr(vm, "public_ip", None)
            if not isinstance(public_ip, bool):
                public_ip = None

            rd = {
                "resource_type": "azure_vm",
                "resource_name": vm_name,
                "public_ip": public_ip,
                "endpoint_protection": endpoint_protection,
                "service": "VM",
            }

            for f in self.rule_engine.evaluate(rd):
                self.add_finding(
                    "Azure",
                    "VM",
                    vm_name,
                    f["rule_id"],
                    f["severity"],
                    f["message"],
                    f["remediation"],
                )

    # ----------------------------------------------------------------------
    # Identity / Role Assignments
    # ----------------------------------------------------------------------
    def scan_identity(self, res_client: ResourceManagementClient, sub: str):
        try:
            roles = list(res_client.role_assignments.list_for_scope(f"/subscriptions/{sub}"))
        except Exception as e:
            logger.error("Role assignment list failed for subscription %s: %s", sub, e)
            return

        for r in roles:
            # Handle both flattened SDK attributes and nested properties if present
            props = getattr(r, "properties", None)
            role_def_id = (
                getattr(r, "role_definition_id", None)
                or (getattr(props, "role_definition_id", None) if props else None)
                or ""
            )
            principal_id = (
                getattr(r, "principal_id", None)
                or (getattr(props, "principal_id", None) if props else None)
                or "unknown"
            )
            principal_type = (
                getattr(r, "principal_type", None)
                or (getattr(props, "principal_type", None) if props else None)
                or ""
            )

            role_norm = str(role_def_id).strip().lower()
            is_owner = role_norm.endswith(f"/{self.OWNER_ROLE_GUID}") or role_norm == self.OWNER_ROLE_GUID

            # If principal_type is provided and is not a ServicePrincipal (e.g. User/Group),
            # only flag if either principal_type is ServicePrincipal or principal_type is unspecified
            if principal_type and str(principal_type).lower() not in ("serviceprincipal", "msi", "managedidentity"):
                excessive_permissions = False
            else:
                excessive_permissions = is_owner

            resource_label = f"{principal_id} ({principal_type})" if principal_type else str(principal_id)

            rd = {
                "resource_type": "azure_identity",
                "resource_name": resource_label,
                "principal_id": str(principal_id),
                "principal_type": str(principal_type),
                "excessive_permissions": excessive_permissions,
                "service": "Identity",
            }

            for f in self.rule_engine.evaluate(rd):
                self.add_finding(
                    "Azure",
                    "Identity",
                    rd["resource_name"],
                    f["rule_id"],
                    f["severity"],
                    f["message"],
                    f["remediation"],
                )
