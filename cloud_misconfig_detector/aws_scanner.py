import boto3
from botocore.exceptions import ClientError
from datetime import datetime, timezone
from .core import CloudScanner

class AWSScanner(CloudScanner):
    def __init__(self):
        super().__init__()
        self.aws_services = {
            "s3": self.scan_s3_buckets,
            "ec2": self.scan_ec2_security_groups,
            "iam": self.scan_iam_users
        }
    
    def scan(self, services=None):
        print("\n\033[1mScanning AWS Environment...\033[0m")
        services_to_scan = services or list(self.aws_services.keys())
        
        for service in services_to_scan:
            if service in self.aws_services:
                self.aws_services[service]()
    
    def scan_s3_buckets(self):
        try:
            s3 = boto3.client('s3')
            buckets = s3.list_buckets()['Buckets']
            
            for bucket in buckets:
                bucket_name = bucket['Name']
                
                # Check public access block
                try:
                    public_access = s3.get_public_access_block(Bucket=bucket_name)
                    block_public = public_access['PublicAccessBlockConfiguration']
                    if not all([block_public['BlockPublicAcls'], 
                               block_public['IgnorePublicAcls'],
                               block_public['BlockPublicPolicy'],
                               block_public['RestrictPublicBuckets']]):
                        self.add_finding(
                            cloud="AWS",
                            service="S3",
                            resource=bucket_name,
                            rule_id="AWS-S3-001",
                            severity="HIGH",
                            message="Public access block not fully enabled",
                            remediation="Enable all settings in S3 Public Access Block"
                        )
                except ClientError as e:
                    if e.response['Error']['Code'] == 'NoSuchPublicAccessBlockConfiguration':
                        self.add_finding(
                            cloud="AWS",
                            service="S3",
                            resource=bucket_name,
                            rule_id="AWS-S3-001",
                            severity="CRITICAL",
                            message="Public access block not configured",
                            remediation="Enable S3 Public Access Block"
                        )
                
                # Check bucket ACLs
                try:
                    acl = s3.get_bucket_acl(Bucket=bucket_name)
                    for grant in acl['Grants']:
                        grantee = grant.get('Grantee', {})
                        if grantee.get('Type') == 'Group' and 'AllUsers' in grantee.get('URI', ''):
                            self.add_finding(
                                cloud="AWS",
                                service="S3",
                                resource=bucket_name,
                                rule_id="AWS-S3-002",
                                severity="CRITICAL",
                                message="Bucket has public ACL",
                                remediation="Remove public ACLs"
                            )
                            break
                except ClientError:
                    continue
                
                # Check bucket encryption
                try:
                    encryption = s3.get_bucket_encryption(Bucket=bucket_name)
                    if not encryption.get('ServerSideEncryptionConfiguration'):
                        self.add_finding(
                            cloud="AWS",
                            service="S3",
                            resource=bucket_name,
                            rule_id="AWS-S3-003",
                            severity="MEDIUM",
                            message="Server-side encryption not enabled",
                            remediation="Enable default encryption for the bucket"
                        )
                except ClientError as e:
                    if e.response['Error']['Code'] == 'ServerSideEncryptionConfigurationNotFoundError':
                        self.add_finding(
                            cloud="AWS",
                            service="S3",
                            resource=bucket_name,
                            rule_id="AWS-S3-003",
                            severity="MEDIUM",
                            message="Server-side encryption not enabled",
                            remediation="Enable default encryption for the bucket"
                        )
        except ClientError as e:
            print(f"Error scanning S3: {e}")
    
    def scan_ec2_security_groups(self):
        try:
            ec2 = boto3.client('ec2')
            security_groups = ec2.describe_security_groups()['SecurityGroups']
            
            for sg in security_groups:
                for perm in sg['IpPermissions']:
                    for ip_range in perm.get('IpRanges', []):
                        if ip_range.get('CidrIp') == '0.0.0.0/0':
                            ports = self._format_ports(perm)
                            self.add_finding(
                                cloud="AWS",
                                service="EC2",
                                resource=sg['GroupId'],
                                rule_id="AWS-EC2-001",
                                severity="HIGH",
                                message=f"Open access to port(s) {ports} from internet",
                                remediation="Restrict CIDR range to specific IPs"
                            )
        except ClientError as e:
            print(f"Error scanning security groups: {e}")
    
    def scan_iam_users(self):
        try:
            iam = boto3.client('iam')
            users = iam.list_users()['Users']
            
            for user in users:
                user_name = user['UserName']
                
                # Check MFA
                mfa = iam.list_mfa_devices(UserName=user_name)['MFADevices']
                if not mfa:
                    self.add_finding(
                        cloud="AWS",
                        service="IAM",
                        resource=user_name,
                        rule_id="AWS-IAM-001",
                        severity="HIGH",
                        message="MFA not enabled for user",
                        remediation="Enable MFA for all IAM users"
                    )
                
                # Check access keys
                keys = iam.list_access_keys(UserName=user_name)['AccessKeyMetadata']
                for key in keys:
                    # Make both datetimes timezone-aware
                    now = datetime.now(key['CreateDate'].tzinfo)
                    key_age = (now - key['CreateDate']).days
                    
                    if key_age > 90:
                        self.add_finding(
                            cloud="AWS",
                            service="IAM",
                            resource=user_name,
                            rule_id="AWS-IAM-002",
                            severity="MEDIUM",
                            message=f"Access key {key['AccessKeyId']} is {key_age} days old",
                            remediation="Rotate access keys every 90 days"
                        )
        except ClientError as e:
            print(f"Error scanning IAM users: {e}")
    
    def _format_ports(self, permission):
        from_port = permission.get('FromPort', '?')
        to_port = permission.get('ToPort', '?')
        if from_port == to_port:
            return str(from_port)
        return f"{from_port}-{to_port}"
