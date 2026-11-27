"""
Offline SDK stub installer so unit and regression tests can run deterministically
in environments without live AWS (boto3), Azure (azure-mgmt-*), or GCP (google-cloud-*)
packages installed or when running completely offline.
"""
import sys
import types
from unittest.mock import MagicMock


class StubClientError(Exception):
    def __init__(self, error_response, operation_name="Operation"):
        super().__init__(f"{operation_name}: {error_response}")
        self.response = error_response
        self.operation_name = operation_name


class StubNoCredentialsError(Exception):
    pass


class StubAzureError(Exception):
    pass


def install_sdk_stubs():
    if "boto3" not in sys.modules:
        boto3_mod = types.ModuleType("boto3")
        boto3_mod.Session = MagicMock()
        sys.modules["boto3"] = boto3_mod

    if "botocore" not in sys.modules:
        botocore_mod = types.ModuleType("botocore")
        botocore_exc = types.ModuleType("botocore.exceptions")
        botocore_exc.ClientError = StubClientError
        botocore_exc.NoCredentialsError = StubNoCredentialsError
        botocore_cfg = types.ModuleType("botocore.config")
        botocore_cfg.Config = MagicMock()
        sys.modules["botocore"] = botocore_mod
        sys.modules["botocore.exceptions"] = botocore_exc
        sys.modules["botocore.config"] = botocore_cfg

    azure_modules = [
        "azure",
        "azure.identity",
        "azure.mgmt",
        "azure.mgmt.resource",
        "azure.mgmt.storage",
        "azure.mgmt.network",
        "azure.mgmt.compute",
        "azure.storage",
        "azure.storage.blob",
        "azure.core",
        "azure.core.exceptions",
    ]
    for mod_name in azure_modules:
        if mod_name not in sys.modules:
            m = types.ModuleType(mod_name)
            if mod_name == "azure.core.exceptions":
                m.AzureError = StubAzureError
            else:
                m.AzureCliCredential = MagicMock()
                m.DefaultAzureCredential = MagicMock()
                m.SubscriptionClient = MagicMock()
                m.StorageManagementClient = MagicMock()
                m.NetworkManagementClient = MagicMock()
                m.ComputeManagementClient = MagicMock()
                m.ResourceManagementClient = MagicMock()
                m.BlobServiceClient = MagicMock()
            sys.modules[mod_name] = m

    gcp_modules = [
        "google",
        "google.auth",
        "googleapiclient",
        "googleapiclient.discovery",
        "google.cloud",
        "google.cloud.storage",
    ]
    for mod_name in gcp_modules:
        if mod_name not in sys.modules:
            m = types.ModuleType(mod_name)
            if mod_name == "google.auth":
                m.default = MagicMock(return_value=(MagicMock(), "test-gcp-project"))
            else:
                m.build = MagicMock()
                m.Client = MagicMock()
            sys.modules[mod_name] = m
