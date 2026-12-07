"""
AWS CLI remediation command generator.
Converts security findings into reviewable AWS CLI commands.
Generated commands are NEVER executed automatically.
"""

from app.utils.logger import get_logger

logger = get_logger(__name__)


def generate(finding: dict) -> str:
    """
    Generate AWS CLI commands for a given security finding.
    Returns a string of commented CLI commands, or empty string if no template matches.
    """
    title = finding.get("title", "").lower()
    service = finding.get("service", "")
    resource_name = finding.get("resource_name", "unknown")
    resource_id = finding.get("resource_id", "unknown")

    header = (
        f"# AWS CLI Remediation Commands\n"
        f"# Finding: {finding.get('title', 'Unknown')}\n"
        f"# Resource: {resource_name}\n"
        f"# Severity: {finding.get('severity', 'Unknown')}\n"
        f"#\n"
        f"# ⚠️  REVIEW BEFORE EXECUTING. These commands modify AWS resources.\n"
        f"# Run in a test environment first. Verify the resource identifiers.\n\n"
    )

    if service == "S3":
        if "public access block" in title or "no public access block" in title:
            return header + _s3_block_public_access_cli(resource_name)
        if "encryption" in title:
            return header + _s3_encryption_cli(resource_name)
        if "versioning" in title:
            return header + _s3_versioning_cli(resource_name)
        if "logging" in title:
            return header + _s3_logging_cli(resource_name)
        if "policy" in title and "public" in title:
            return header + _s3_delete_policy_cli(resource_name)

    if service == "IAM":
        if "administratoraccess" in title or "admin" in title:
            return header + _iam_remove_admin_cli(resource_name, title)
        if "trust policy" in title or "any principal" in title:
            return header + _iam_trust_policy_cli(resource_name)
        if "wildcard" in title or "inline" in title:
            return header + _iam_delete_inline_policy_cli(resource_name, finding)

    if service == "EC2":
        if "ssh" in title:
            return header + _ec2_revoke_ssh_cli(resource_id)
        if "rdp" in title:
            return header + _ec2_revoke_rdp_cli(resource_id)
        if "all inbound" in title or "all traffic" in title:
            return header + _ec2_revoke_all_traffic_cli(resource_id)

    return (
        header
        + f"# No pre-built CLI template for this finding type.\n"
        + f"# Refer to the AWS documentation for {service} security best practices.\n"
        + f"# AWS CLI Reference: https://docs.aws.amazon.com/cli/latest/reference/\n"
    )


# ─── S3 CLI ───────────────────────────────────────────────────────

def _s3_block_public_access_cli(bucket: str) -> str:
    return f"""# Enable all S3 Block Public Access settings
aws s3api put-public-access-block \\
  --bucket {bucket} \\
  --public-access-block-configuration \\
    "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"

# Verify the change
aws s3api get-public-access-block --bucket {bucket}
"""


def _s3_encryption_cli(bucket: str) -> str:
    return f"""# Enable default SSE-S3 encryption
aws s3api put-bucket-encryption \\
  --bucket {bucket} \\
  --server-side-encryption-configuration '{{
    "Rules": [{{
      "ApplyServerSideEncryptionByDefault": {{
        "SSEAlgorithm": "AES256"
      }},
      "BucketKeyEnabled": true
    }}]
  }}'

# Verify encryption is enabled
aws s3api get-bucket-encryption --bucket {bucket}
"""


def _s3_versioning_cli(bucket: str) -> str:
    return f"""# Enable S3 versioning
aws s3api put-bucket-versioning \\
  --bucket {bucket} \\
  --versioning-configuration Status=Enabled

# Verify versioning status
aws s3api get-bucket-versioning --bucket {bucket}
"""


def _s3_logging_cli(bucket: str) -> str:
    return f"""# Enable S3 access logging
# Replace YOUR_LOGGING_BUCKET with your designated log bucket
aws s3api put-bucket-logging \\
  --bucket {bucket} \\
  --bucket-logging-status '{{
    "LoggingEnabled": {{
      "TargetBucket": "YOUR_LOGGING_BUCKET",
      "TargetPrefix": "s3-access-logs/{bucket}/"
    }}
  }}'

# Verify logging configuration
aws s3api get-bucket-logging --bucket {bucket}
"""


def _s3_delete_policy_cli(bucket: str) -> str:
    return f"""# CAUTION: This deletes the current bucket policy entirely.
# Download and review the current policy first.
aws s3api get-bucket-policy --bucket {bucket} > current-policy-backup.json

# Delete the existing public bucket policy
aws s3api delete-bucket-policy --bucket {bucket}

# Then enable public access block to prevent future policy-based public access
aws s3api put-public-access-block \\
  --bucket {bucket} \\
  --public-access-block-configuration \\
    "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"
"""


# ─── IAM CLI ──────────────────────────────────────────────────────

def _iam_remove_admin_cli(resource_name: str, title: str) -> str:
    is_role = "role" in title
    if is_role:
        return f"""# Remove AdministratorAccess from IAM Role
# Step 1: Detach the managed policy
aws iam detach-role-policy \\
  --role-name {resource_name} \\
  --policy-arn arn:aws:iam::aws:policy/AdministratorAccess

# Step 2: Verify the policy was detached
aws iam list-attached-role-policies --role-name {resource_name}

# Step 3: Create and attach a least-privilege policy
# (Use IAM Access Analyzer to generate a minimal policy based on CloudTrail history)
aws accessanalyzer create-access-preview ...
"""
    else:
        return f"""# Remove AdministratorAccess from IAM User
# Step 1: Detach the managed policy
aws iam detach-user-policy \\
  --user-name {resource_name} \\
  --policy-arn arn:aws:iam::aws:policy/AdministratorAccess

# Step 2: Verify the policy was detached
aws iam list-attached-user-policies --user-name {resource_name}

# Step 3: Attach a least-privilege replacement policy
# aws iam attach-user-policy \\
#   --user-name {resource_name} \\
#   --policy-arn arn:aws:iam::YOUR_ACCOUNT:policy/YOUR_LEAST_PRIVILEGE_POLICY
"""


def _iam_trust_policy_cli(role_name: str) -> str:
    return f"""# Update IAM Role Trust Policy to restrict who can assume it
# Step 1: Review current trust policy
aws iam get-role --role-name {role_name} --query 'Role.AssumeRolePolicyDocument'

# Step 2: Create a restricted trust policy file
cat > restricted-trust-policy.json << 'EOF'
{{
  "Version": "2012-10-17",
  "Statement": [
    {{
      "Effect": "Allow",
      "Principal": {{
        "AWS": "arn:aws:iam::TRUSTED_ACCOUNT_ID:root"
      }},
      "Action": "sts:AssumeRole"
    }}
  ]
}}
EOF

# Step 3: Apply the restricted trust policy
# REVIEW the restricted-trust-policy.json file before running this command
aws iam update-assume-role-policy \\
  --role-name {role_name} \\
  --policy-document file://restricted-trust-policy.json

# Step 4: Verify the change
aws iam get-role --role-name {role_name} --query 'Role.AssumeRolePolicyDocument'
"""


def _iam_delete_inline_policy_cli(resource_name: str, finding: dict) -> str:
    evidence = finding.get("evidence", {})
    policy_name = evidence.get("inline_policy_name", "INLINE_POLICY_NAME") if isinstance(evidence, dict) else "INLINE_POLICY_NAME"
    return f"""# Delete or replace the insecure inline IAM policy
# Step 1: Review the current inline policy
aws iam get-user-policy \\
  --user-name {resource_name} \\
  --policy-name {policy_name}

# Step 2: Delete the inline policy
aws iam delete-user-policy \\
  --user-name {resource_name} \\
  --policy-name {policy_name}

# For roles, use:
# aws iam delete-role-policy --role-name {resource_name} --policy-name {policy_name}

# Step 3: Create and attach a least-privilege managed policy instead
# aws iam create-policy --policy-name least-privilege-{resource_name} --policy-document file://policy.json
# aws iam attach-user-policy --user-name {resource_name} --policy-arn arn:aws:iam::ACCOUNT_ID:policy/least-privilege-{resource_name}
"""


# ─── EC2 CLI ──────────────────────────────────────────────────────

def _ec2_revoke_ssh_cli(sg_id: str) -> str:
    return f"""# Remove unrestricted SSH access from Security Group
# Step 1: Review current rules
aws ec2 describe-security-group-rules \\
  --filters Name=group-id,Values={sg_id}

# Step 2: Revoke the unrestricted SSH rule
aws ec2 revoke-security-group-ingress \\
  --group-id {sg_id} \\
  --protocol tcp \\
  --port 22 \\
  --cidr 0.0.0.0/0

# Step 3: Add a restricted rule (replace YOUR_IP with your actual IP)
aws ec2 authorize-security-group-ingress \\
  --group-id {sg_id} \\
  --protocol tcp \\
  --port 22 \\
  --cidr YOUR_IP/32

# RECOMMENDED: Use AWS Systems Manager Session Manager instead
# This eliminates the need for port 22:
# aws ssm start-session --target INSTANCE_ID
"""


def _ec2_revoke_rdp_cli(sg_id: str) -> str:
    return f"""# Remove unrestricted RDP access from Security Group
# Step 1: Revoke the unrestricted RDP rule
aws ec2 revoke-security-group-ingress \\
  --group-id {sg_id} \\
  --protocol tcp \\
  --port 3389 \\
  --cidr 0.0.0.0/0

# Step 2: Add a restricted rule (replace YOUR_IP with your actual IP)
aws ec2 authorize-security-group-ingress \\
  --group-id {sg_id} \\
  --protocol tcp \\
  --port 3389 \\
  --cidr YOUR_IP/32
"""


def _ec2_revoke_all_traffic_cli(sg_id: str) -> str:
    return f"""# Remove allow-all inbound rule from Security Group
# CAUTION: This may disrupt running services. Test during maintenance window.

# Step 1: Review all current inbound rules
aws ec2 describe-security-group-rules \\
  --filters Name=group-id,Values={sg_id}

# Step 2: Revoke the allow-all rule
aws ec2 revoke-security-group-ingress \\
  --group-id {sg_id} \\
  --ip-permissions '[{{"IpProtocol": "-1", "IpRanges": [{{"CidrIp": "0.0.0.0/0"}}]}}]'

# Step 3: Add back only the required specific rules
# Example: Allow HTTPS only
# aws ec2 authorize-security-group-ingress \\
#   --group-id {sg_id} \\
#   --protocol tcp \\
#   --port 443 \\
#   --cidr 0.0.0.0/0
"""
