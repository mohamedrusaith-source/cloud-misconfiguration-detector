from cloud_misconfig_detector.aws_scanner import AWSScanner

# Test with dummy data
scanner = AWSScanner()
scanner.add_finding(
    cloud="AWS",
    service="S3",
    resource="test-bucket",
    rule_id="AWS-S3-001",
    severity="CRITICAL",
    message="Public access block not configured",
    remediation="Enable S3 Public Access Block"
)
scanner.print_findings()
