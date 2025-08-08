# Cloud Misconfiguration Detector 🔍☁️

[![Python Version](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

A CLI tool to detect security misconfigurations in cloud environments (AWS, Azure, GCP).

## Features

- 🔍 Scans AWS for common security misconfigurations
- ⚠️ Identifies critical issues like public S3 buckets, open security groups
- 📊 Generates detailed reports in JSON and CSV formats
- 🛡️ Provides remediation guidance for each finding
- 🚀 Lightweight and easy to use

## Installation

1. **Clone the repository**:
   ```bash
   git clone https://github.com/<your-username>/cloud-misconfiguration-detector.git
   cd cloud-misconfiguration-detector
   ```

2. **Create virtual environment**:
   ```bash
   python -m venv venv
   source venv/bin/activate  # Linux/Mac
   venv\Scripts\activate    # Windows
   ```

3. **Install dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

## AWS Setup

1. **Create IAM user**:
   - Go to AWS IAM Console
   - Create user with programmatic access
   - Attach `SecurityAudit` policy

2. **Configure credentials**:
   ```bash
   # Option 1: Environment variables
   export AWS_ACCESS_KEY_ID=<YOUR_KEY>
   export AWS_SECRET_ACCESS_KEY=<YOUR_SECRET>
   export AWS_DEFAULT_REGION=us-east-1
   
   # Option 2: AWS CLI configuration
   aws configure
   ```

## Usage

```bash
# Basic scan (all services)
python cli.py

# Scan specific services
python cli.py --services s3 ec2

# Generate JSON report
python cli.py --output json

# Generate CSV report
python cli.py --output csv
```

## Sample Output

```
Cloud Misconfiguration Detector
Automated Cloud Security Scanner - Detect misconfigurations in your cloud environment
================================================================================

Scanning AWS Environment...

Cloud Security Scan Results:
======================================================================
Cloud: AWS
Service: S3
Resource: my-public-bucket
Severity: CRITICAL
Rule: AWS-S3-002
Issue: Bucket has public ACL
Remediation: Remove public ACLs
----------------------------------------------------------------------
...
```

## Supported Checks

| Service | Rule ID         | Description                           | Severity  |
|---------|-----------------|---------------------------------------|-----------|
| S3      | AWS-S3-001      | Public access block not configured    | Critical  |
| S3      | AWS-S3-002      | Bucket has public ACL                 | Critical  |
| S3      | AWS-S3-003      | Server-side encryption not enabled    | Medium    |
| EC2     | AWS-EC2-001     | Open security group to internet       | High      |
| IAM     | AWS-IAM-001     | MFA not enabled for user              | High      |
| IAM     | AWS-IAM-002     | Old access keys (>90 days)            | Medium    |

## Contributing

Contributions are welcome! Please follow these steps:

1. Fork the repository
2. Create a new branch (`git checkout -b feature/your-feature`)
3. Commit your changes (`git commit -am 'Add some feature'`)
4. Push to the branch (`git push origin feature/your-feature`)
5. Open a pull request

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
