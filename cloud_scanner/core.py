# cloud_scanner/core.py
import json
import csv
import logging
from datetime import datetime
from colorama import Fore, Style, init

init(autoreset=True)

BANNER = f"""
{Fore.BLUE}{Style.BRIGHT}
    _____ _      ____  _    _ _____                          
  / ____| |    / __ \| |  | |  __ \                         
 | |    | |   | |  | | |  | | |  | |                        
 | |    | |   | |  | | |  | | |  | |                        
 | |____| |___| |__| | |__| | |__| |                        
  \_____|______\____/ \____/|_____/_   _ ______ _____ _____ 
 |  \/  |_   _|/ ____|/ ____/ __ \| \ | |  ____|_   _/ ____|
 | \  / | | | | (___ | |   | |  | |  \| | |__    | || |  __ 
 | |\/| | | |  \___ \| |   | |  | | . ` |  __|   | || | |_ |
 | |  | |_| |_ ____) | |___| |__| | |\  | |     _| || |__| |
 |_|__|_|_____|_____/_\_____\____/|_|_\_|_|_ __|_____\_____|
 |  __ \|  ____|__   __|  ____/ ____|__   __/ __ \|  __ \   
 | |  | | |__     | |  | |__ | |       | | | |  | | |__) |  
 | |  | |  __|    | |  |  __|| |       | | | |  | |  _  /   
 | |__| | |____   | |  | |___| |____   | | | |__| | | \ \   
 |_____/|______|  |_|  |______\_____|  |_|  \____/|_|  \_\  
                                                          

{Style.RESET_ALL}
Automated Cloud Misconfiguration Scanner 
=========================================
"""

class CloudScanner:
    def __init__(self):
        self.findings = []

    def add_finding(self, cloud, service, resource, rule_id, severity, message, remediation, timestamp=None):
        timestamp = timestamp or datetime.utcnow().isoformat() + "Z"
        self.findings.append({
            "cloud": cloud,
            "service": service,
            "resource": resource,
            "rule_id": rule_id,
            "severity": severity.upper(),
            "message": message,
            "remediation": remediation,
            "timestamp": timestamp
        })

    def print_findings(self):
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

    def generate_report(self, filename, fmt="json"):
        if fmt == "json":
            with open(filename, "w") as fh:
                json.dump(self.findings, fh, indent=2)
        elif fmt == "csv":
            with open(filename, "w", newline='') as fh:
                writer = csv.writer(fh)
                writer.writerow(["cloud","service","resource","rule_id","severity","message","remediation","timestamp"])
                for f in self.findings:
                    writer.writerow([
                        f["cloud"], f["service"], f["resource"], f["rule_id"],
                        f["severity"], f["message"], f["remediation"], f["timestamp"]
                    ])
        else:
            raise ValueError("Unsupported format: " + fmt)
