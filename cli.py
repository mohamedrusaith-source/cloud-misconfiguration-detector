import argparse
import os
from dotenv import load_dotenv
from cloud_misconfig_detector.aws_scanner import AWSScanner

def main():
    load_dotenv()  # Load environment variables from .env file
    
    parser = argparse.ArgumentParser(
        description="Cloud Misconfiguration Detector",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter
    )
    parser.add_argument(
        "--cloud", 
        choices=["aws"],
        default="aws",
        help="Cloud platform to scan"
    )
    parser.add_argument(
        "--services",
        nargs="+",
        choices=["s3", "ec2", "iam"],
        default=["s3", "ec2", "iam"],
        help="Specific services to scan"
    )
    parser.add_argument(
        "--output", 
        choices=["json", "csv"],
        help="Output format for report"
    )
    
    args = parser.parse_args()
    
    banner = r"""
     ____ _                 _ _               _   _             
    / ___| | ___  _   _  __| | |__   ___  ___| |_(_)_ __   __ _ 
   | |   | |/ _ \| | | |/ _` | '_ \ / _ \/ __| __| | '_ \ / _` |
   | |___| | (_) | |_| | (_| | |_) |  __/\__ \ |_| | | | | (_| |
    \____|_|\___/ \__,_|\__,_|_.__/ \___||___/\__|_|_| |_|\__, |
                                                          |___/ 
    ___        _               _   _                 _       _             
   |_ _|_ __ | |_ _ __ ___   | | | | ___ _ __ _ __ | | __ _| |_ ___  _ __ 
    | || '_ \| __| '__/ _ \  | |_| |/ _ \ '__| '_ \| |/ _` | __/ _ \| '__|
    | || | | | |_| | | (_) | |  _  |  __/ |  | |_) | | (_| | || (_) | |   
   |___|_| |_|\__|_|  \___/  |_| |_|\___|_|  | .__/|_|\__,_|\__\___/|_|   
                                             |_|                           
    """
    print(f"\033[1;36m{banner}\033[0m")
    print("Automated Cloud Security Scanner - Detect misconfigurations in your cloud environment")
    print("=" * 80)
    
    if args.cloud == "aws":
        scanner = AWSScanner()
        scanner.scan(args.services)
        scanner.print_findings()
        if args.output:
            scanner.generate_report(args.output)

if __name__ == "__main__":
    main()
