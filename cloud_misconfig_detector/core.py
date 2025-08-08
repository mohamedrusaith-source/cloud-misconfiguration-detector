import json
from datetime import datetime

class CloudScanner:
    SEVERITY_COLORS = {
        "LOW": "\033[93m",       # Yellow
        "MEDIUM": "\033[33m",    # Orange
        "HIGH": "\033[91m",      # Red
        "CRITICAL": "\033[31m",  # Bright Red
        "RESET": "\033[0m"
    }
    
    def __init__(self):
        self.findings = []
        
    def add_finding(self, cloud, service, resource, rule_id, severity, message, remediation):
        self.findings.append({
            "cloud": cloud,
            "service": service,
            "resource": resource,
            "rule_id": rule_id,
            "severity": severity,
            "message": message,
            "remediation": remediation,
            "timestamp": datetime.utcnow().isoformat()
        })
    
    def print_findings(self):
        if not self.findings:
            print("\n\033[92mNo misconfigurations found!\033[0m")
            return

        print("\n\033[1mCloud Security Scan Results:\033[0m")
        print("=" * 70)
        for finding in self.findings:
            color = self.SEVERITY_COLORS.get(finding['severity'], self.SEVERITY_COLORS['RESET'])
            print(f"Cloud: {finding['cloud']}")
            print(f"Service: {finding['service']}")
            print(f"Resource: {finding['resource']}")
            print(f"Severity: {color}{finding['severity']}{self.SEVERITY_COLORS['RESET']}")
            print(f"Rule: {finding['rule_id']}")
            print(f"Issue: {finding['message']}")
            print(f"Remediation: {finding['remediation']}")
            print("-" * 70)

    def generate_report(self, format):
        if not self.findings:
            return

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"cloud_scan_report_{timestamp}"

        if format == "json":
            filename += ".json"
            with open(filename, 'w') as f:
                json.dump(self.findings, f, indent=2)
            print(f"\nReport saved as {filename}")

        elif format == "csv":
            filename += ".csv"
            with open(filename, 'w') as f:
                f.write("Cloud,Service,Resource,Rule ID,Severity,Message,Remediation,Timestamp\n")
                for finding in self.findings:
                    f.write(f"{finding['cloud']},{finding['service']},{finding['resource']},"
                            f"{finding['rule_id']},{finding['severity']},\"{finding['message']}\","
                            f"\"{finding['remediation']}\",{finding['timestamp']}\n")
            print(f"\nReport saved as {filename}")
