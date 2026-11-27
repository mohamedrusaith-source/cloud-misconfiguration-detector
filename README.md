# Cloud Misconfiguration Detector

A CLI tool to detect security misconfigurations across AWS, Azure, and GCP using a unified, declarative YAML rule engine.

## Features

- **Multi-Cloud Security Scanning**: Scans AWS, Azure, and GCP for high-impact infrastructure misconfigurations.
- **Accurate, False-Positive-Resistant Checks**:
  - Evaluates both AWS Account-Level and Bucket-Level S3 Block Public Access and effective ACL exposure.
  - Evaluates inbound vs. outbound Security Group and Firewall rules separately on critical ports (`22`, `3389`, database ports, or all-traffic rules).
  - Distinguishes console-enabled IAM users from programmatic-only service accounts when evaluating MFA.
  - Treats API `AccessDenied` / `Forbidden` errors and unverified states as `None` (unknown) rather than reporting false-positive vulnerabilities.
- **Flexible Reporting**: Generates per-provider and combined reports in `json`, `csv`, and `pretty` text formats without file collisions.
- **Offline Automated Test Suite**: Ships with 45 unit and regression tests using mocked cloud SDK responses (`unittest` / `pytest` compatible).

## Installation

1. Clone the repository:
   ```bash
   git clone https://github.com/mohamedrusaith-source/cloud-misconfiguration-detector.git
   cd cloud-misconfiguration-detector
   ```

2. Create and activate a virtual environment:
   ```bash
   python3 -m venv venv
   source venv/bin/activate  # Linux/macOS
   venv\Scripts\activate     # Windows
   ```

3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

## Cloud Credential Setup

### AWS Setup
Attach the AWS-managed `SecurityAudit` (or `ViewOnlyAccess`) policy to an IAM role or user and configure credentials:
```bash
export AWS_ACCESS_KEY_ID=<KEY>
export AWS_SECRET_ACCESS_KEY=<SECRET>
export AWS_DEFAULT_REGION=us-east-1
```

### Azure Setup
Authenticate using the Azure CLI:
```bash
az login
```

### GCP Setup
Provide a service account key via `--gcp-creds` or environment variable, or use Application Default Credentials (ADC):
```bash
export GOOGLE_APPLICATION_CREDENTIALS=/path/to/key.json
# or
gcloud auth application-default login
```

## Usage

Scan all cloud providers:
```bash
python3 main.py --provider all
```

Scan only AWS (or specific AWS services):
```bash
python3 main.py --provider aws --aws-services s3 ec2 iam
```

Scan Azure with specific services and subscription:
```bash
python3 main.py --provider azure --azure-sub <SUBSCRIPTION_ID> --azure-services storage network compute identity
```

Scan GCP with specific project, credentials, and services:
```bash
python3 main.py --provider gcp --gcp-project my-project --gcp-creds /path/to/key.json --gcp-services compute storage iam network
```

Generate reports (`json`, `csv`, or `pretty`):
```bash
python3 main.py --provider all --output json --file findings.json
python3 main.py --provider all --output csv --file report.csv
python3 main.py --provider aws --output pretty --file aws_report.txt
```

## Running Automated Tests

The test suite runs 100% offline using mocked cloud SDK stubs (no live cloud credentials required):
```bash
python3 -m unittest discover -s tests -p "test_*.py" -v
# or if pytest is installed:
pytest -v
```

## Implemented Security Checks (`rules.yaml`)

| Cloud | Service | Rule ID | Description | Severity |
| :--- | :--- | :--- | :--- | :--- |
| **AWS** | S3 | `AWS-S3-001` | Public access block not fully enabled (checks bucket & account levels) | `HIGH` |
| **AWS** | S3 | `AWS-S3-002` | Bucket ACL allows public access (when not blocked by `IgnorePublicAcls`) | `CRITICAL` |
| **AWS** | S3 | `AWS-S3-003` | Bucket encryption disabled | `MEDIUM` |
| **AWS** | IAM | `AWS-IAM-001` | MFA not enabled for IAM user (evaluates users with console login profiles) | `HIGH` |
| **AWS** | EC2 | `AWS-EC2-001` | Security group allows `0.0.0.0/0` or `::/0` inbound on critical ports | `HIGH` |
| **Azure** | Storage | `AZ-STG-001` | Storage account or blob container allows public access | `HIGH` |
| **Azure** | Storage | `AZ-STG-002` | HTTPS not enforced on storage account | `MEDIUM` |
| **Azure** | NSG | `AZ-NSG-001` | NSG inbound `Allow` rule open to internet (`*`, `0.0.0.0/0`, `Internet`) | `HIGH` |
| **Azure** | VM | `AZ-VM-001` | VM has no endpoint protection enabled (when state is explicitly verified) | `MEDIUM` |
| **Azure** | Identity | `AZ-ID-001` | Managed identity / principal has excessive `Owner` privileges | `HIGH` |
| **GCP** | Storage | `GCP-SB-001` | Bucket is publicly accessible (`allUsers` / `allAuthenticatedUsers` IAM binding) | `HIGH` |
| **GCP** | Storage | `GCP-SB-002` | Bucket encryption is not using Customer-Managed Encryption Keys (CMEK) | `MEDIUM` |
| **GCP** | Firewall | `GCP-FW-001` | Enabled ingress firewall rule allows `0.0.0.0/0` or `::/0` on critical ports | `HIGH` |
| **GCP** | Compute | `GCP-VM-001` | Compute Engine VM has external public IP (`natIP`) attached | `MEDIUM` |
| **GCP** | IAM | `GCP-IAM-001` | IAM binding grants primitive `roles/owner` role | `HIGH` |

## Known Limitations

1. **Azure VM Endpoint Protection (`AZ-VM-001`)**: `ComputeManagementClient.virtual_machines.list_all()` does not return live Microsoft Defender for Cloud / MDE agent health unless the property is explicitly populated. Rather than hardcoding `False` (which caused a 100% false-positive rate), unverified VMs set `endpoint_protection = None` (`unknown`) until a Microsoft Defender for Cloud (`azure-mgmt-security`) assessment check is integrated.
2. **S3 Bucket Policies**: `AWS-S3-002` inspects S3 Bucket ACLs and Public Access Block settings; inspecting custom JSON Bucket Policies via `get_bucket_policy_status` is planned for a future rule (`AWS-S3-004`).
