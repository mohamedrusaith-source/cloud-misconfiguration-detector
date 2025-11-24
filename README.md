Cloud Misconfiguration Detector 🔍☁️




A CLI tool to detect security misconfigurations across AWS, Azure, and GCP using a unified rule engine.

Features

🔍 Scans AWS, Azure, and GCP for common misconfigurations

⚠️ Detects issues like public buckets, exposed VMs, open firewalls, weak IAM permissions

📊 Generates detailed reports in JSON and CSV formats

🛡️ Provides remediation guidance for every finding

🚀 Lightweight, fast, and fully rule-driven (via rules.yaml)

Installation

Clone the repository:

git clone https://github.com/<your-username>/cloud-misconfiguration-detector.git
cd cloud-misconfiguration-detector


Create virtual environment:

python -m venv venv
source venv/bin/activate  # Linux/Mac
venv\Scripts\activate    # Windows


Install dependencies:

pip install -r requirements.txt

Cloud Credential Setup
AWS Setup

Create IAM user

Go to AWS IAM

Programmatic access

Attach policy: SecurityAudit

Configure credentials:

export AWS_ACCESS_KEY_ID=<KEY>
export AWS_SECRET_ACCESS_KEY=<SECRET>
export AWS_DEFAULT_REGION=us-east-1

# or
aws configure

Azure Setup

Login using Azure CLI:

az login


You can scan all subscriptions or specify one.

GCP Setup

Provide service account credentials:

export GOOGLE_APPLICATION_CREDENTIALS=/path/to/key.json


Or rely on gcloud auth application-default login and default ADC.

Usage
Scan all cloud providers
python main.py --provider all

Scan only AWS
python main.py --provider aws

Scan Azure with specific services
python main.py --provider azure --azure-services storage network

Scan GCP with specific services
python main.py --provider gcp --gcp-project my-project --gcp-services compute storage

Generate reports
python main.py --provider all --output json --file findings.json
python main.py --provider aws --output csv --file aws_report.csv

Sample Output
Automated Cloud Misconfiguration Scanner
=========================================

=== Running AWS Scanner ===

Cloud Security Scan Results:
======================================================================
Cloud: AWS
Service: S3
Resource: prod-bucket
Severity: CRITICAL
Rule: AWS-S3-002
Issue: Bucket ACL allows public access
Remediation: Remove public access and audit permissions
----------------------------------------------------------------------

Supported Checks (Examples)
Cloud	Service	Rule ID	Description	Severity
AWS	S3	AWS-S3-001	Public access block disabled	Critical
AWS	EC2	AWS-EC2-001	Security group open to world	High
AWS	IAM	AWS-IAM-001	MFA disabled for user	High
Azure	Storage	AZ-ST-001	Public container access enabled	High
Azure	NSG	AZ-NSG-002	Inbound rule open to internet	Critical
GCP	VMs	GCP-VM-001	VM exposes public IP	High
GCP	Firewall	GCP-FW-001	0.0.0.0/0 allowed inbound	Critical
Contributing

Fork this repository

Create a feature branch

Commit changes

Push and open a pull request

License

This project is licensed under the MIT License. See the LICENSE file for details.
