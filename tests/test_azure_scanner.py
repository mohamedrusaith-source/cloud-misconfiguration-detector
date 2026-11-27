import os
import unittest
from unittest.mock import MagicMock, patch

import tests.conftest  # noqa: F401
from cloud_scanner.azure_scanner import AzureScanner

RULES_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "rules.yaml"))


class TestAzureScanner(unittest.TestCase):
    def setUp(self):
        self.scanner = AzureScanner(subscription_id="sub-123", rules_path=RULES_PATH, prefer_cli_cred=False)

    # ------------------------------------------------------------------
    # Storage Checks: AZ-STG-001 & AZ-STG-002
    # ------------------------------------------------------------------
    @patch("cloud_scanner.azure_scanner.BlobServiceClient")
    def test_azure_storage_account_insecure_triggers_once_without_container_duplication(self, mock_blob_cls):
        """
        Regression for DEF-07:
        1. Account with allow_blob_public_access=True triggers AZ-STG-001 at the StorageAccount level.
        2. Account with enable_https_traffic_only=False triggers AZ-STG-002 ONCE (not duplicated per container).
        """
        acct = MagicMock()
        acct.name = "stginsecure01"
        acct.id = "/subscriptions/sub-123/resourceGroups/rg-prod/providers/Microsoft.Storage/storageAccounts/stginsecure01"

        props = MagicMock()
        props.enable_https_traffic_only = False
        props.allow_blob_public_access = True

        storage_client = MagicMock()
        storage_client.storage_accounts.list.return_value = [acct]
        storage_client.storage_accounts.get_properties.return_value = props

        c1 = MagicMock()
        c1.name = "public-container"
        c1.public_access = "blob"
        c2 = MagicMock()
        c2.name = "private-container"
        c2.public_access = None

        mock_blob_instance = MagicMock()
        mock_blob_instance.list_containers.return_value = [c1, c2]
        mock_blob_cls.return_value = mock_blob_instance

        self.scanner.scan_storage(storage_client, "sub-123")

        stg_002_findings = [f for f in self.scanner.findings if f["rule_id"] == "AZ-STG-002"]
        self.assertEqual(len(stg_002_findings), 1, "AZ-STG-002 must fire only once per storage account")
        self.assertEqual(stg_002_findings[0]["resource"], "stginsecure01")

        stg_001_findings = [f for f in self.scanner.findings if f["rule_id"] == "AZ-STG-001"]
        resources_001 = {f["resource"] for f in stg_001_findings}
        self.assertEqual(resources_001, {"stginsecure01", "stginsecure01/public-container"})

    def test_azure_storage_secure_account_triggers_zero_findings(self):
        acct = MagicMock()
        acct.name = "stgsecure01"
        acct.id = "/subscriptions/sub-123/resourcegroups/rg-lower/providers/Microsoft.Storage/storageAccounts/stgsecure01"

        props = MagicMock()
        props.enable_https_traffic_only = True
        props.allow_blob_public_access = False

        storage_client = MagicMock()
        storage_client.storage_accounts.list.return_value = [acct]
        storage_client.storage_accounts.get_properties.return_value = props

        self.scanner.scan_storage(storage_client, "sub-123")
        self.assertEqual(self.scanner.findings, [])

    def test_azure_storage_api_error_on_get_properties_does_not_report_false_positive(self):
        """Regression for DEF-11: Exception on get_properties must not report https_enforced=False."""
        acct = MagicMock()
        acct.name = "stglocked"
        acct.id = "/subscriptions/sub-123/resourceGroups/rg-prod/providers/Microsoft.Storage/storageAccounts/stglocked"

        storage_client = MagicMock()
        storage_client.storage_accounts.list.return_value = [acct]
        storage_client.storage_accounts.get_properties.side_effect = RuntimeError("AuthorizationFailed")

        self.scanner.scan_storage(storage_client, "sub-123")
        self.assertEqual(self.scanner.findings, [])

    # ------------------------------------------------------------------
    # NSG Check: AZ-NSG-001
    # ------------------------------------------------------------------
    def test_azure_nsg_deny_and_outbound_rules_do_not_trigger_false_positive(self):
        """
        Regression for DEF-06: Inbound Deny from Internet and Outbound Allow to Internet
        must NOT trigger AZ-NSG-001.
        """
        deny_inbound = MagicMock()
        deny_inbound.direction = "Inbound"
        deny_inbound.access = "Deny"
        deny_inbound.source_address_prefix = "*"
        deny_inbound.source_address_prefixes = []

        allow_outbound = MagicMock()
        allow_outbound.direction = "Outbound"
        allow_outbound.access = "Allow"
        allow_outbound.source_address_prefix = "*"
        allow_outbound.source_address_prefixes = []

        nsg = MagicMock()
        nsg.id = "nsg-secure"
        nsg.security_rules = [deny_inbound, allow_outbound]

        net_client = MagicMock()
        net_client.network_security_groups.list_all.return_value = [nsg]

        self.scanner.scan_nsg(net_client, "sub-123")
        self.assertEqual(self.scanner.findings, [])

    def test_azure_nsg_inbound_allow_from_internet_triggers_az_nsg_001(self):
        allow_inbound = MagicMock()
        allow_inbound.direction = "Inbound"
        allow_inbound.access = "Allow"
        allow_inbound.source_address_prefix = "Internet"
        allow_inbound.source_address_prefixes = []
        allow_inbound.destination_port_range = "22"

        nsg = MagicMock()
        nsg.id = "nsg-insecure"
        nsg.security_rules = [allow_inbound]

        net_client = MagicMock()
        net_client.network_security_groups.list_all.return_value = [nsg]

        self.scanner.scan_nsg(net_client, "sub-123")
        self.assertEqual(len(self.scanner.findings), 1)
        self.assertEqual(self.scanner.findings[0]["rule_id"], "AZ-NSG-001")
        self.assertIn("22", self.scanner.findings[0]["message"])

    # ------------------------------------------------------------------
    # VM Check: AZ-VM-001
    # ------------------------------------------------------------------
    def test_azure_vm_unverified_endpoint_protection_does_not_fire_hardcoded_false_positive(self):
        """
        Regression for DEF-03: VMs returned by list_all() without verified endpoint_protection
        state must default to None (unknown) rather than hardcoded False.
        """
        vm = MagicMock(spec=["name", "id"])
        vm.name = "vm-prod-01"
        vm.id = "/subscriptions/sub-123/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm-prod-01"

        compute_client = MagicMock()
        compute_client.virtual_machines.list_all.return_value = [vm]

        self.scanner.scan_vms(compute_client, "sub-123")
        self.assertEqual(self.scanner.findings, [])

    def test_azure_vm_explicitly_disabled_endpoint_protection_triggers_az_vm_001(self):
        vm = MagicMock()
        vm.name = "vm-unprotected"
        vm.endpoint_protection = False

        compute_client = MagicMock()
        compute_client.virtual_machines.list_all.return_value = [vm]

        self.scanner.scan_vms(compute_client, "sub-123")
        self.assertEqual(len(self.scanner.findings), 1)
        self.assertEqual(self.scanner.findings[0]["rule_id"], "AZ-VM-001")

    # ------------------------------------------------------------------
    # Identity Check: AZ-ID-001
    # ------------------------------------------------------------------
    def test_azure_identity_owner_role_triggers_az_id_001_and_reader_does_not(self):
        owner_assignment = MagicMock()
        owner_assignment.role_definition_id = "/subscriptions/sub-123/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
        owner_assignment.principal_id = "sp-1111"
        owner_assignment.principal_type = "ServicePrincipal"

        reader_assignment = MagicMock()
        reader_assignment.role_definition_id = "/subscriptions/sub-123/providers/Microsoft.Authorization/roleDefinitions/acdd72a7-3385-48ef-bd42-f606fba81ae7"
        reader_assignment.principal_id = "sp-2222"
        reader_assignment.principal_type = "ServicePrincipal"

        res_client = MagicMock()
        res_client.role_assignments.list_for_scope.return_value = [owner_assignment, reader_assignment]

        self.scanner.scan_identity(res_client, "sub-123")
        self.assertEqual(len(self.scanner.findings), 1)
        self.assertEqual(self.scanner.findings[0]["rule_id"], "AZ-ID-001")
        self.assertIn("sp-1111", self.scanner.findings[0]["resource"])


if __name__ == "__main__":
    unittest.main()


class TestAzureEdgeCases(unittest.TestCase):
    def setUp(self):
        self.scanner = AzureScanner(subscription_id="sub-123", rules_path=RULES_PATH, prefer_cli_cred=False)

    def test_azure_missing_or_incomplete_resources_handled_safely(self):
        # Storage account with missing name
        acct = MagicMock()
        acct.name = None
        storage_client = MagicMock()
        storage_client.storage_accounts.list.return_value = [acct]
        self.scanner.scan_storage(storage_client, "sub-123")

        # NSG with None security_rules
        nsg = MagicMock()
        nsg.id = "nsg-empty"
        nsg.security_rules = None
        net_client = MagicMock()
        net_client.network_security_groups.list_all.return_value = [nsg]
        self.scanner.scan_nsg(net_client, "sub-123")

        # VM with missing name and VM with endpoint_protection=True
        vm_no_name = MagicMock()
        vm_no_name.name = None
        vm_secure = MagicMock()
        vm_secure.name = "vm-protected"
        vm_secure.endpoint_protection = True
        compute_client = MagicMock()
        compute_client.virtual_machines.list_all.return_value = [vm_no_name, vm_secure]
        self.scanner.scan_vms(compute_client, "sub-123")

        # Role assignment with None role_definition_id
        role_empty = MagicMock()
        role_empty.role_definition_id = None
        role_empty.principal_id = "sp-none"
        role_empty.principal_type = "ServicePrincipal"
        res_client = MagicMock()
        res_client.role_assignments.list_for_scope.return_value = [role_empty]
        self.scanner.scan_identity(res_client, "sub-123")

        self.assertEqual(self.scanner.findings, [])

    def test_azure_list_api_errors_handled_gracefully(self):
        storage_client = MagicMock()
        storage_client.storage_accounts.list.side_effect = RuntimeError("Storage API down")
        self.scanner.scan_storage(storage_client, "sub-123")

        net_client = MagicMock()
        net_client.network_security_groups.list_all.side_effect = RuntimeError("Network API down")
        self.scanner.scan_nsg(net_client, "sub-123")

        compute_client = MagicMock()
        compute_client.virtual_machines.list_all.side_effect = RuntimeError("Compute API down")
        self.scanner.scan_vms(compute_client, "sub-123")

        res_client = MagicMock()
        res_client.role_assignments.list_for_scope.side_effect = RuntimeError("Auth API down")
        self.scanner.scan_identity(res_client, "sub-123")

        self.assertEqual(self.scanner.findings, [])
