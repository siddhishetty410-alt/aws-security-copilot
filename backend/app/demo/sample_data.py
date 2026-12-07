"""
Realistic sample AWS infrastructure data for Demo Mode.
Represents a typical startup AWS environment with a mix of secure and insecure configurations.
This data is used when APP_MODE=demo and no AWS credentials are present.
"""

DEMO_ACCOUNT = {
    "account_id": "123456789012",
    "arn": "arn:aws:iam::123456789012:user/demo-user",
    "user_id": "AIDAEXAMPLEDEMOUSERID",
    "region": "us-east-1",
    "mode": "demo",
}

# ─── IAM Demo Data ────────────────────────────────────────────────

DEMO_IAM_USERS = [
    {
        "resource_id": "AIDADEMO000000000001",
        "resource_name": "alice",
        "resource_type": "IAM_USER",
        "resource_arn": "arn:aws:iam::123456789012:user/alice",
        "service": "IAM",
        "region": "global",
        "path": "/",
        "created_date": "2023-01-15T10:00:00",
        "attached_policies": [
            {"PolicyName": "AdministratorAccess", "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}
        ],
        "inline_policies": [],
        "groups": ["developers"],
        "access_keys": [
            {"access_key_id": "AKIADEMO000000000001", "status": "Active", "created_date": "2023-01-15"},
            {"access_key_id": "AKIADEMO000000000002", "status": "Active", "created_date": "2023-06-01"},
        ],
        "password_last_used": "2024-01-10",
    },
    {
        "resource_id": "AIDADEMO000000000002",
        "resource_name": "bob",
        "resource_type": "IAM_USER",
        "resource_arn": "arn:aws:iam::123456789012:user/bob",
        "service": "IAM",
        "region": "global",
        "path": "/",
        "created_date": "2023-03-20T09:00:00",
        "attached_policies": [
            {"PolicyName": "ReadOnlyAccess", "PolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}
        ],
        "inline_policies": [],
        "groups": ["developers"],
        "access_keys": [
            {"access_key_id": "AKIADEMO000000000003", "status": "Active", "created_date": "2023-03-20"},
        ],
        "password_last_used": "2024-01-12",
    },
    {
        "resource_id": "AIDADEMO000000000003",
        "resource_name": "ci-service-account",
        "resource_type": "IAM_USER",
        "resource_arn": "arn:aws:iam::123456789012:user/ci-service-account",
        "service": "IAM",
        "region": "global",
        "path": "/service-accounts/",
        "created_date": "2022-11-01T08:00:00",
        "attached_policies": [
            {"PolicyName": "PowerUserAccess", "PolicyArn": "arn:aws:iam::aws:policy/PowerUserAccess"}
        ],
        "inline_policies": [
            {
                "policy_name": "ci-extra-permissions",
                "policy_document": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": "iam:*",
                            "Resource": "*"
                        }
                    ]
                }
            }
        ],
        "groups": [],
        "access_keys": [
            {"access_key_id": "AKIADEMO000000000004", "status": "Active", "created_date": "2022-11-01"},
        ],
        "password_last_used": "Never",
    },
    {
        "resource_id": "AIDADEMO000000000004",
        "resource_name": "carol",
        "resource_type": "IAM_USER",
        "resource_arn": "arn:aws:iam::123456789012:user/carol",
        "service": "IAM",
        "region": "global",
        "path": "/",
        "created_date": "2023-07-10T11:00:00",
        "attached_policies": [
            {"PolicyName": "AmazonS3ReadOnlyAccess", "PolicyArn": "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess"}
        ],
        "inline_policies": [],
        "groups": ["data-analysts"],
        "access_keys": [],
        "password_last_used": "2024-01-13",
    },
]

DEMO_IAM_GROUPS = [
    {
        "resource_id": "AGPADEMO000000000001",
        "resource_name": "developers",
        "resource_type": "IAM_GROUP",
        "resource_arn": "arn:aws:iam::123456789012:group/developers",
        "service": "IAM",
        "region": "global",
        "attached_policies": [
            {"PolicyName": "AmazonEC2FullAccess", "PolicyArn": "arn:aws:iam::aws:policy/AmazonEC2FullAccess"}
        ],
    },
    {
        "resource_id": "AGPADEMO000000000002",
        "resource_name": "data-analysts",
        "resource_type": "IAM_GROUP",
        "resource_arn": "arn:aws:iam::123456789012:group/data-analysts",
        "service": "IAM",
        "region": "global",
        "attached_policies": [
            {"PolicyName": "AmazonAthenaFullAccess", "PolicyArn": "arn:aws:iam::aws:policy/AmazonAthenaFullAccess"}
        ],
    },
]

DEMO_IAM_ROLES = [
    {
        "resource_id": "AROADEMOOOOOOOO000001",
        "resource_name": "app-server-role",
        "resource_type": "IAM_ROLE",
        "resource_arn": "arn:aws:iam::123456789012:role/app-server-role",
        "service": "IAM",
        "region": "global",
        "description": "Role for application EC2 instances",
        "created_date": "2023-02-01T10:00:00",
        "trust_policy": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "ec2.amazonaws.com"},
                    "Action": "sts:AssumeRole"
                }
            ]
        },
        "attached_policies": [
            {"PolicyName": "AdministratorAccess", "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}
        ],
        "inline_policies": [],
        "max_session_duration": 3600,
    },
    {
        "resource_id": "AROADEMOOOOOOOO000002",
        "resource_name": "cross-account-deployment-role",
        "resource_type": "IAM_ROLE",
        "resource_arn": "arn:aws:iam::123456789012:role/cross-account-deployment-role",
        "service": "IAM",
        "region": "global",
        "description": "Cross-account role for deployments",
        "created_date": "2023-04-15T14:00:00",
        "trust_policy": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": "*"},
                    "Action": "sts:AssumeRole"
                }
            ]
        },
        "attached_policies": [
            {"PolicyName": "PowerUserAccess", "PolicyArn": "arn:aws:iam::aws:policy/PowerUserAccess"}
        ],
        "inline_policies": [],
        "max_session_duration": 3600,
    },
    {
        "resource_id": "AROADEMOOOOOOOO000003",
        "resource_name": "lambda-data-processor-role",
        "resource_type": "IAM_ROLE",
        "resource_arn": "arn:aws:iam::123456789012:role/lambda-data-processor-role",
        "service": "IAM",
        "region": "global",
        "description": "Role for Lambda data processing functions",
        "created_date": "2023-06-01T09:00:00",
        "trust_policy": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"
                }
            ]
        },
        "attached_policies": [
            {"PolicyName": "AmazonS3FullAccess", "PolicyArn": "arn:aws:iam::aws:policy/AmazonS3FullAccess"}
        ],
        "inline_policies": [],
        "max_session_duration": 3600,
    },
]

DEMO_IAM_POLICIES = [
    {
        "resource_id": "ANPADEMO000000000001",
        "resource_name": "DevOpsFullAccessPolicy",
        "resource_type": "IAM_POLICY",
        "resource_arn": "arn:aws:iam::123456789012:policy/DevOpsFullAccessPolicy",
        "service": "IAM",
        "region": "global",
        "default_version_id": "v1",
        "attachment_count": 3,
        "policy_document": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "*",
                    "Resource": "*"
                }
            ]
        },
    },
    {
        "resource_id": "ANPADEMO000000000002",
        "resource_name": "S3DataAnalystPolicy",
        "resource_type": "IAM_POLICY",
        "resource_arn": "arn:aws:iam::123456789012:policy/S3DataAnalystPolicy",
        "service": "IAM",
        "region": "global",
        "default_version_id": "v1",
        "attachment_count": 1,
        "policy_document": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["s3:GetObject", "s3:ListBucket"],
                    "Resource": "arn:aws:s3:::demo-data-bucket/*"
                }
            ]
        },
    },
]

# ─── EC2 Demo Data ────────────────────────────────────────────────

DEMO_SECURITY_GROUPS = [
    {
        "resource_id": "sg-demo0000000001",
        "resource_name": "web-server-sg",
        "resource_type": "SECURITY_GROUP",
        "resource_arn": "arn:aws:ec2:us-east-1:123456789012:security-group/sg-demo0000000001",
        "service": "EC2",
        "region": "us-east-1",
        "description": "Security group for web servers",
        "vpc_id": "vpc-demo00000001",
        "inbound_rules": [
            {
                "IpProtocol": "tcp",
                "FromPort": 80,
                "ToPort": 80,
                "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "HTTP from internet"}],
                "Ipv6Ranges": [],
            },
            {
                "IpProtocol": "tcp",
                "FromPort": 443,
                "ToPort": 443,
                "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "HTTPS from internet"}],
                "Ipv6Ranges": [],
            },
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "SSH - INSECURE"}],
                "Ipv6Ranges": [],
            },
        ],
        "outbound_rules": [
            {
                "IpProtocol": "-1",
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                "Ipv6Ranges": [],
            }
        ],
    },
    {
        "resource_id": "sg-demo0000000002",
        "resource_name": "database-sg",
        "resource_type": "SECURITY_GROUP",
        "resource_arn": "arn:aws:ec2:us-east-1:123456789012:security-group/sg-demo0000000002",
        "service": "EC2",
        "region": "us-east-1",
        "description": "Security group for database instances",
        "vpc_id": "vpc-demo00000001",
        "inbound_rules": [
            {
                "IpProtocol": "tcp",
                "FromPort": 3306,
                "ToPort": 3306,
                "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "MySQL from anywhere - INSECURE"}],
                "Ipv6Ranges": [],
            },
        ],
        "outbound_rules": [
            {
                "IpProtocol": "-1",
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                "Ipv6Ranges": [],
            }
        ],
    },
    {
        "resource_id": "sg-demo0000000003",
        "resource_name": "internal-services-sg",
        "resource_type": "SECURITY_GROUP",
        "resource_arn": "arn:aws:ec2:us-east-1:123456789012:security-group/sg-demo0000000003",
        "service": "EC2",
        "region": "us-east-1",
        "description": "Security group for internal services - properly restricted",
        "vpc_id": "vpc-demo00000001",
        "inbound_rules": [
            {
                "IpProtocol": "tcp",
                "FromPort": 8080,
                "ToPort": 8080,
                "IpRanges": [{"CidrIp": "10.0.0.0/8", "Description": "Internal only"}],
                "Ipv6Ranges": [],
            },
        ],
        "outbound_rules": [
            {
                "IpProtocol": "-1",
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                "Ipv6Ranges": [],
            }
        ],
    },
    {
        "resource_id": "sg-demo0000000004",
        "resource_name": "open-all-sg",
        "resource_type": "SECURITY_GROUP",
        "resource_arn": "arn:aws:ec2:us-east-1:123456789012:security-group/sg-demo0000000004",
        "service": "EC2",
        "region": "us-east-1",
        "description": "Wide-open security group - CRITICAL MISCONFIGURATION",
        "vpc_id": "vpc-demo00000001",
        "inbound_rules": [
            {
                "IpProtocol": "-1",
                "FromPort": -1,
                "ToPort": -1,
                "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "All traffic"}],
                "Ipv6Ranges": [],
            },
        ],
        "outbound_rules": [],
    },
]

DEMO_EC2_INSTANCES = [
    {
        "resource_id": "i-demo0000000000001",
        "resource_name": "web-server-prod",
        "resource_type": "EC2_INSTANCE",
        "resource_arn": "arn:aws:ec2:us-east-1:123456789012:instance/i-demo0000000000001",
        "service": "EC2",
        "region": "us-east-1",
        "state": "running",
        "instance_type": "t3.medium",
        "public_ip": "54.210.100.50",
        "private_ip": "10.0.1.10",
        "public_dns": "ec2-54-210-100-50.compute-1.amazonaws.com",
        "vpc_id": "vpc-demo00000001",
        "subnet_id": "subnet-demo00000001",
        "availability_zone": "us-east-1a",
        "security_group_ids": ["sg-demo0000000001"],
        "security_group_names": ["web-server-sg"],
        "iam_profile_arn": "arn:aws:iam::123456789012:instance-profile/app-server-role",
        "iam_profile_id": "AIPADEMO000000000001",
        "launch_time": "2023-10-01T08:00:00",
        "platform": "linux",
        "tags": [{"Key": "Name", "Value": "web-server-prod"}, {"Key": "Environment", "Value": "production"}],
    },
    {
        "resource_id": "i-demo0000000000002",
        "resource_name": "database-server",
        "resource_type": "EC2_INSTANCE",
        "resource_arn": "arn:aws:ec2:us-east-1:123456789012:instance/i-demo0000000000002",
        "service": "EC2",
        "region": "us-east-1",
        "state": "running",
        "instance_type": "r5.large",
        "public_ip": "54.210.100.51",
        "private_ip": "10.0.2.10",
        "public_dns": "ec2-54-210-100-51.compute-1.amazonaws.com",
        "vpc_id": "vpc-demo00000001",
        "subnet_id": "subnet-demo00000002",
        "availability_zone": "us-east-1b",
        "security_group_ids": ["sg-demo0000000002"],
        "security_group_names": ["database-sg"],
        "iam_profile_arn": None,
        "iam_profile_id": None,
        "launch_time": "2023-09-15T12:00:00",
        "platform": "linux",
        "tags": [{"Key": "Name", "Value": "database-server"}, {"Key": "Environment", "Value": "production"}],
    },
    {
        "resource_id": "i-demo0000000000003",
        "resource_name": "dev-workstation",
        "resource_type": "EC2_INSTANCE",
        "resource_arn": "arn:aws:ec2:us-east-1:123456789012:instance/i-demo0000000000003",
        "service": "EC2",
        "region": "us-east-1",
        "state": "running",
        "instance_type": "t3.small",
        "public_ip": "54.210.100.52",
        "private_ip": "10.0.3.10",
        "public_dns": "ec2-54-210-100-52.compute-1.amazonaws.com",
        "vpc_id": "vpc-demo00000001",
        "subnet_id": "subnet-demo00000003",
        "availability_zone": "us-east-1a",
        "security_group_ids": ["sg-demo0000000004"],
        "security_group_names": ["open-all-sg"],
        "iam_profile_arn": "arn:aws:iam::123456789012:instance-profile/app-server-role",
        "iam_profile_id": "AIPADEMO000000000002",
        "launch_time": "2023-11-20T16:00:00",
        "platform": "linux",
        "tags": [{"Key": "Name", "Value": "dev-workstation"}, {"Key": "Environment", "Value": "development"}],
    },
    {
        "resource_id": "i-demo0000000000004",
        "resource_name": "internal-api-server",
        "resource_type": "EC2_INSTANCE",
        "resource_arn": "arn:aws:ec2:us-east-1:123456789012:instance/i-demo0000000000004",
        "service": "EC2",
        "region": "us-east-1",
        "state": "running",
        "instance_type": "t3.medium",
        "public_ip": None,
        "private_ip": "10.0.4.10",
        "public_dns": None,
        "vpc_id": "vpc-demo00000001",
        "subnet_id": "subnet-demo00000004",
        "availability_zone": "us-east-1b",
        "security_group_ids": ["sg-demo0000000003"],
        "security_group_names": ["internal-services-sg"],
        "iam_profile_arn": None,
        "iam_profile_id": None,
        "launch_time": "2023-12-01T10:00:00",
        "platform": "linux",
        "tags": [{"Key": "Name", "Value": "internal-api-server"}],
    },
]

# ─── S3 Demo Data ─────────────────────────────────────────────────

DEMO_S3_BUCKETS = [
    {
        "resource_id": "demo-public-data-bucket",
        "resource_name": "demo-public-data-bucket",
        "resource_type": "S3_BUCKET",
        "resource_arn": "arn:aws:s3:::demo-public-data-bucket",
        "service": "S3",
        "region": "us-east-1",
        "created_date": "2022-08-15",
        "public_access_block": {},  # No public access block = CRITICAL
        "is_public": True,
        "bucket_policy": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::demo-public-data-bucket/*"
                }
            ]
        },
        "encryption": None,  # No encryption
        "versioning_status": "Disabled",
        "mfa_delete": "Disabled",
        "logging_enabled": False,
        "logging_target": None,
    },
    {
        "resource_id": "demo-app-assets-bucket",
        "resource_name": "demo-app-assets-bucket",
        "resource_type": "S3_BUCKET",
        "resource_arn": "arn:aws:s3:::demo-app-assets-bucket",
        "service": "S3",
        "region": "us-east-1",
        "created_date": "2023-01-10",
        "public_access_block": {
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": False,  # Disabled
            "RestrictPublicBuckets": False,  # Disabled
        },
        "is_public": True,
        "bucket_policy": None,
        "encryption": {
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
        },
        "versioning_status": "Disabled",
        "mfa_delete": "Disabled",
        "logging_enabled": False,
        "logging_target": None,
    },
    {
        "resource_id": "demo-logs-bucket",
        "resource_name": "demo-logs-bucket",
        "resource_type": "S3_BUCKET",
        "resource_arn": "arn:aws:s3:::demo-logs-bucket",
        "service": "S3",
        "region": "us-east-1",
        "created_date": "2022-05-20",
        "public_access_block": {
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
        "is_public": False,
        "bucket_policy": None,
        "encryption": {
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": "alias/aws/s3"}}]
        },
        "versioning_status": "Enabled",
        "mfa_delete": "Disabled",
        "logging_enabled": True,
        "logging_target": "demo-logs-bucket",
    },
    {
        "resource_id": "demo-data-warehouse-bucket",
        "resource_name": "demo-data-warehouse-bucket",
        "resource_type": "S3_BUCKET",
        "resource_arn": "arn:aws:s3:::demo-data-warehouse-bucket",
        "service": "S3",
        "region": "us-east-1",
        "created_date": "2023-04-01",
        "public_access_block": {
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
        "is_public": False,
        "bucket_policy": None,
        "encryption": None,  # Missing encryption
        "versioning_status": "Suspended",
        "mfa_delete": "Disabled",
        "logging_enabled": False,
        "logging_target": None,
    },
    {
        "resource_id": "demo-backup-bucket",
        "resource_name": "demo-backup-bucket",
        "resource_type": "S3_BUCKET",
        "resource_arn": "arn:aws:s3:::demo-backup-bucket",
        "service": "S3",
        "region": "us-east-1",
        "created_date": "2022-12-01",
        "public_access_block": {
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
        "is_public": False,
        "bucket_policy": None,
        "encryption": {
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
        },
        "versioning_status": "Enabled",
        "mfa_delete": "Enabled",
        "logging_enabled": True,
        "logging_target": "demo-logs-bucket",
    },
]


def get_all_demo_resources() -> dict:
    """Return all demo resources structured for the security engine."""
    return {
        "iam": {
            "users": DEMO_IAM_USERS,
            "groups": DEMO_IAM_GROUPS,
            "roles": DEMO_IAM_ROLES,
            "policies": DEMO_IAM_POLICIES,
        },
        "ec2": {
            "instances": DEMO_EC2_INSTANCES,
            "security_groups": DEMO_SECURITY_GROUPS,
        },
        "s3": {
            "buckets": DEMO_S3_BUCKETS,
        },
    }


def get_resource_counts(resources: dict) -> dict:
    """Return summary counts of all resource types."""
    iam = resources.get("iam", {})
    ec2 = resources.get("ec2", {})
    s3 = resources.get("s3", {})
    return {
        "iam_users": len(iam.get("users", [])),
        "iam_groups": len(iam.get("groups", [])),
        "iam_roles": len(iam.get("roles", [])),
        "iam_policies": len(iam.get("policies", [])),
        "ec2_instances": len(ec2.get("instances", [])),
        "security_groups": len(ec2.get("security_groups", [])),
        "s3_buckets": len(s3.get("buckets", [])),
    }
