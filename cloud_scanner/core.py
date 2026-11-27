# cloud_scanner/core.py
import json
import csv
import logging
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional
from colorama import Fore, Style, init

init(autoreset=True)

logger = logging.getLogger(__name__)

BANNER = f"""
{Fore.BLUE}{Style.BRIGHT}
    _____ _      ____  _    _ _____                          
  / ____| |    / __ \\| |  | |  __ \\                         
 | |    | |   | |  | | |  | | |  | |                        
 | |    | |   | |  | | |  | | |  | |                        
 | |____| |___| |__| | |__| | |__| |                        
  \\_____|______\\____/ \\____/|_____/_   _ ______ _____ _____ 
 |  \\/  |_   _|/ ____|/ ____/ __ \\| \\ | |  ____|_   _/ ____|
 | \\  / | | | | (___ | |   | |  | |  \\| | |__    | || |  __ 
 | |\\/| | | |  \\___ \\| |   | |  | | . ` |  __|   | || | |_ |
 | |  | |_| |_ ____) | |___| |__| | |\\  | |     _| || |__| |
 |_|__|_|_____|_____/_\\_____\\____/|_|_\\_|_|_ __|_____\\_____|
 |  __ \\|  ____|__   __|  ____/ ____|__   __/ __ \\|  __ \\   
 | |  | | |__     | |  | |__ | |       | | | |  | | |__) |  
 | |  | |  __|    | |  |  __|| |       | | | |  | |  _  /   
 | |__| | |____   | |  | |___| |____   | | | |__| | | \\ \\   
 |_____/|______|  |_|  |______\\_____|  |_|  \\____/|_|  \\_\\  
                                                          

{Style.RESET_ALL}
Automated Cloud Misconfiguration Scanner 
=========================================
"""


class CloudScanner:
    CSV_HEADERS = ["cloud", "service", "resource", "rule_id", "severity", "message", "remediation", "timestamp"]

    def __init__(self):
        self.findings: List[Dict[str, Any]] = []

    def add_finding(
        self,
        cloud: str,
        service: str,
        resource: str,
        rule_id: str,
        severity: str,
        message: str,
        remediation: str,
        timestamp: Optional[str] = None,
    ) -> bool:
        """
        Add a finding to self.findings with automatic deduplication on
        (cloud, service, resource, rule_id). Returns True if added, False if duplicate.
        """
        norm_cloud = str(cloud or "UNKNOWN")
        norm_service = str(service or "UNKNOWN")
        norm_resource = str(resource or "unknown")
        norm_rule_id = str(rule_id or "UNKNOWN_RULE")
        norm_severity = str(severity or "LOW").upper()
        norm_message = str(message or "No message provided")
        norm_remediation = str(remediation or "Refer to rule documentation")

        # Prevent duplicate findings across all cloud providers
        for existing in self.findings:
            if (
                existing.get("cloud") == norm_cloud
                and existing.get("service") == norm_service
                and existing.get("resource") == norm_resource
                and existing.get("rule_id") == norm_rule_id
            ):
                logger.debug("Skipping duplicate finding %s:%s:%s:%s", norm_cloud, norm_service, norm_resource, norm_rule_id)
                return False

        if not timestamp:
            timestamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

        self.findings.append({
            "cloud": norm_cloud,
            "service": norm_service,
            "resource": norm_resource,
            "rule_id": norm_rule_id,
            "severity": norm_severity,
            "message": norm_message,
            "remediation": norm_remediation,
            "timestamp": timestamp,
        })
        return True

    def format_pretty_report(self, include_banner: bool = False) -> str:
        """
        Render human-readable text report for terminal or 'pretty' file output.
        """
        lines = []
        if include_banner:
            lines.append("Automated Cloud Misconfiguration Scanner")
            lines.append("=========================================")

        if not self.findings:
            lines.append("No misconfigurations found!")
            return "\n".join(lines) + "\n"

        lines.append("Cloud Security Scan Results:")
        lines.append("=" * 70)
        for f in self.findings:
            lines.append(f"Cloud: {f['cloud']}")
            lines.append(f"Service: {f['service']}")
            lines.append(f"Resource: {f['resource']}")
            lines.append(f"Severity: {f['severity']}")
            lines.append(f"Rule: {f['rule_id']}")
            lines.append(f"Issue: {f['message']}")
            lines.append(f"Remediation: {f['remediation']}")
            lines.append("-" * 70)
        return "\n".join(lines) + "\n"

    def print_findings(self, show_banner: bool = True):
        if show_banner:
            print(BANNER)

        if not self.findings:
            print(f"{Fore.GREEN}No misconfigurations found!")
            return

        print("Cloud Security Scan Results:\n" + "=" * 70)

        for f in self.findings:
            sev = f["severity"]

            if sev == "LOW":
                sev_col = Fore.GREEN + sev
            elif sev == "MEDIUM":
                sev_col = Fore.YELLOW + sev
            elif sev == "HIGH":
                sev_col = Fore.RED + sev
            elif sev == "CRITICAL":
                sev_col = Fore.RED + Style.BRIGHT + sev
            else:
                sev_col = sev

            print(f"{Fore.CYAN}Cloud: {Style.RESET_ALL}{f['cloud']}")
            print(f"{Fore.CYAN}Service: {Style.RESET_ALL}{f['service']}")
            print(f"{Fore.CYAN}Resource: {Style.RESET_ALL}{f['resource']}")
            print(f"{Fore.CYAN}Severity: {Style.RESET_ALL}{sev_col}")
            print(f"{Fore.CYAN}Rule: {Style.RESET_ALL}{f['rule_id']}")
            print(f"{Fore.CYAN}Issue: {Style.RESET_ALL}{f['message']}")
            print(f"{Fore.CYAN}Remediation: {Style.RESET_ALL}{f['remediation']}")
            print("-" * 70)

    def generate_report(self, filename: str, fmt: str = "json"):
        self.write_findings_to_file(self.findings, filename, fmt=fmt)

    @classmethod
    def write_findings_to_file(cls, findings: List[Dict[str, Any]], filename: str, fmt: str = "json"):
        fmt_norm = (fmt or "json").lower()
        if fmt_norm == "json":
            with open(filename, "w", encoding="utf-8") as fh:
                json.dump(findings, fh, indent=2)
        elif fmt_norm == "csv":
            with open(filename, "w", newline="", encoding="utf-8") as fh:
                writer = csv.writer(fh)
                writer.writerow(cls.CSV_HEADERS)
                for f in findings:
                    writer.writerow([
                        f.get("cloud", ""),
                        f.get("service", ""),
                        f.get("resource", ""),
                        f.get("rule_id", ""),
                        f.get("severity", ""),
                        f.get("message", ""),
                        f.get("remediation", ""),
                        f.get("timestamp", ""),
                    ])
        elif fmt_norm == "pretty":
            temp_scanner = cls()
            temp_scanner.findings = list(findings)
            with open(filename, "w", encoding="utf-8") as fh:
                fh.write(temp_scanner.format_pretty_report(include_banner=True))
        else:
            raise ValueError("Unsupported format: " + str(fmt))
