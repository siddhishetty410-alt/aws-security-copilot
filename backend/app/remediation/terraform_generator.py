"""
Terraform HCL remediation code generator.
Converts security findings into reviewable Terraform configurations.
Generated code is NEVER executed automatically.
"""

from app.utils.logger import get_logger

logger = get_logger(__name__)


def generate(finding: dict) -> str:
    """
    Generate Terraform HCL for a given security finding.
    Returns a Terraform code string, or an empty string if no template matches.
    """
    title = finding.get("title", "").lower()
    service = finding.get("service", "")
    resource_name = finding.get("resource_name", "unknown")
    resource_id = finding.get("resource_id", "unknown")

    # Normalize resource name for Terraform identifiers
    tf_name = resource_name.replace("-", "_").replace(".", "_").lower()

    # ── S3 findings ───────────────────────────────────────────────
    if service == "S3":
        if "public access block" in title or "no public access block" in title:
            return _s3_block_public_access(resource_name, tf_name)
        if "encryption" in title:
            return _s3_enable_encryption(resource_name, tf_name)
        if "versioning" in title:
            return _s3_enable_versioning(resource_name, tf_name)
        if "logging" in title:
            return _s3_enable_logging(resource_name, tf_name)
        if "policy" in title and "public" in title:
            return _s3_remove_public_policy(resource_name, tf_name)

    # ── IAM findings ──────────────────────────────────────────────
    if service == "IAM":
        if "administratoraccess" in title or "admin" in title:
            return _iam_remove_admin_policy(resource_name, tf_name)
        if "trust policy" in title and "wildcard" in title or "any principal" in title:
            return _iam_restrict_trust_policy(resource_name, tf_name, resource_id)
        if "wildcard" in title:
            return _iam_least_privilege_policy(resource_name, tf_name)

    # ── EC2 findings ──────────────────────────────────────────────
    if service == "EC2":
        if "ssh" in title:
            return _ec2_restrict_ssh(resource_name, tf_name, resource_id)
        if "rdp" in title:
            return _ec2_restrict_rdp(resource_name, tf_name, resource_id)
        if "all inbound" in title or "all traffic" in title:
            return _ec2_remove_open_sg(resource_name, tf_name, resource_id)
        if "exposed" in title or "public" in title:
            return _ec2_restrict_sg(resource_name, tf_name, resource_id)

    return f"# No Terraform template available for finding: {finding.get('title', 'Unknown')}\n# Review the finding description and apply manual remediation."


# ─── S3 Terraform templates ───────────────────────────────────────

def _s3_block_public_access(bucket_name: str, tf_name: str) -> str:
    return f'''# Terraform: Enable S3 Public Access Block
# Finding: S3 Bucket Has No Public Access Block Configuration
# Resource: {bucket_name}
# 
# REVIEW BEFORE APPLYING: This will prevent all public access to this bucket.
# Verify that no applications depend on public access before applying.

resource "aws_s3_bucket_public_access_block" "fix_{tf_name}" {{
  bucket = "{bucket_name}"

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}}
'''


def _s3_enable_encryption(bucket_name: str, tf_name: str) -> str:
    return f'''# Terraform: Enable S3 Default Encryption
# Finding: S3 Bucket Does Not Have Server-Side Encryption Enabled
# Resource: {bucket_name}
#
# REVIEW BEFORE APPLYING: Objects uploaded after this change will be encrypted.
# Existing objects are not automatically re-encrypted.

resource "aws_s3_bucket_server_side_encryption_configuration" "fix_{tf_name}" {{
  bucket = "{bucket_name}"

  rule {{
    apply_server_side_encryption_by_default {{
      # Using SSE-S3 (AES-256). Change to aws:kms for KMS-managed encryption.
      sse_algorithm = "AES256"
    }}
    bucket_key_enabled = true
  }}
}}
'''


def _s3_enable_versioning(bucket_name: str, tf_name: str) -> str:
    return f'''# Terraform: Enable S3 Versioning
# Finding: S3 Bucket Versioning Is Not Enabled
# Resource: {bucket_name}
#
# REVIEW BEFORE APPLYING: Versioning increases storage costs.
# Configure a lifecycle policy to manage version retention.

resource "aws_s3_bucket_versioning" "fix_{tf_name}" {{
  bucket = "{bucket_name}"

  versioning_configuration {{
    status = "Enabled"
  }}
}}

# Optional: Add a lifecycle rule to expire old versions after 30 days
resource "aws_s3_bucket_lifecycle_configuration" "fix_{tf_name}_lifecycle" {{
  bucket = "{bucket_name}"

  rule {{
    id     = "expire-old-versions"
    status = "Enabled"

    noncurrent_version_expiration {{
      noncurrent_days = 30
    }}
  }}
}}
'''


def _s3_enable_logging(bucket_name: str, tf_name: str) -> str:
    return f'''# Terraform: Enable S3 Access Logging
# Finding: S3 Bucket Access Logging Is Not Enabled
# Resource: {bucket_name}
#
# REVIEW BEFORE APPLYING: Create a dedicated logging bucket first if one does not exist.

resource "aws_s3_bucket_logging" "fix_{tf_name}" {{
  bucket = "{bucket_name}"

  # Change this to the ARN of your designated logging bucket
  target_bucket = "your-access-logs-bucket"
  target_prefix = "s3-logs/{bucket_name}/"
}}
'''


def _s3_remove_public_policy(bucket_name: str, tf_name: str) -> str:
    return f'''# Terraform: Remove Public Bucket Policy
# Finding: S3 Bucket Policy Grants Public Access
# Resource: {bucket_name}
#
# REVIEW BEFORE APPLYING: This removes the existing public bucket policy.
# Ensure that all required access is provided through IAM or pre-signed URLs.

resource "aws_s3_bucket_policy" "fix_{tf_name}" {{
  bucket = "{bucket_name}"

  # This policy denies all public access.
  # Modify to include any required authenticated-only access rules.
  policy = jsonencode({{
    Version = "2012-10-17"
    Statement = [
      {{
        Sid       = "DenyPublicAccess"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource = [
          "arn:aws:s3:::{bucket_name}",
          "arn:aws:s3:::{bucket_name}/*"
        ]
        Condition = {{
          Bool = {{
            "aws:SecureTransport" = "false"
          }}
        }}
      }}
    ]
  }})
}}

resource "aws_s3_bucket_public_access_block" "fix_{tf_name}_pab" {{
  bucket = "{bucket_name}"

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}}
'''


# ─── IAM Terraform templates ──────────────────────────────────────

def _iam_remove_admin_policy(resource_name: str, tf_name: str) -> str:
    return f'''# Terraform: Remove AdministratorAccess and Apply Least Privilege
# Finding: IAM Resource Has AdministratorAccess Policy
# Resource: {resource_name}
#
# REVIEW BEFORE APPLYING: Determine the minimum permissions required and update the policy below.

# Step 1: Detach AdministratorAccess from the user/role
# (This is handled by removing it from your Terraform state and replacing with below)

# Step 2: Create a least-privilege policy
resource "aws_iam_policy" "least_privilege_{tf_name}" {{
  name        = "least-privilege-{resource_name}"
  description = "Least privilege policy replacing AdministratorAccess for {resource_name}"

  policy = jsonencode({{
    Version = "2012-10-17"
    Statement = [
      {{
        # TODO: Replace these actions with the minimum required actions.
        # Use IAM Access Analyzer or CloudTrail to identify actual usage.
        Sid    = "RequiredPermissions"
        Effect = "Allow"
        Action = [
          # Add specific required actions here, for example:
          # "s3:GetObject",
          # "s3:PutObject",
          # "ec2:DescribeInstances"
        ]
        Resource = "*"
      }}
    ]
  }})
}}

# Step 3: Attach the new policy to the user or role
# For a user:
# resource "aws_iam_user_policy_attachment" "fix_{tf_name}" {{
#   user       = "{resource_name}"
#   policy_arn = aws_iam_policy.least_privilege_{tf_name}.arn
# }}

# For a role:
# resource "aws_iam_role_policy_attachment" "fix_{tf_name}" {{
#   role       = "{resource_name}"
#   policy_arn = aws_iam_policy.least_privilege_{tf_name}.arn
# }}
'''


def _iam_restrict_trust_policy(resource_name: str, tf_name: str, role_id: str) -> str:
    return f'''# Terraform: Restrict IAM Role Trust Policy
# Finding: IAM Role Trust Policy Allows Any Principal
# Resource: {resource_name}
#
# REVIEW BEFORE APPLYING: Identify the specific AWS accounts or services that need to assume this role.
# Replace TRUSTED_ACCOUNT_ID with the actual account ID.

resource "aws_iam_role" "fix_trust_{tf_name}" {{
  name = "{resource_name}"

  # Restricted trust policy - only allows specific accounts/principals
  assume_role_policy = jsonencode({{
    Version = "2012-10-17"
    Statement = [
      {{
        Effect = "Allow"
        Principal = {{
          AWS = "arn:aws:iam::TRUSTED_ACCOUNT_ID:root"
          # Or use a specific IAM user/role ARN:
          # AWS = "arn:aws:iam::123456789012:role/specific-role"
        }}
        Action = "sts:AssumeRole"
        Condition = {{
          StringEquals = {{
            # Optional: Add a condition for additional security
            # "sts:ExternalId" = "your-external-id"
          }}
        }}
      }}
    ]
  }})

  # Preserve existing lifecycle settings
  lifecycle {{
    ignore_changes = [inline_policy, managed_policy_arns]
  }}
}}
'''


def _iam_least_privilege_policy(resource_name: str, tf_name: str) -> str:
    return f'''# Terraform: Replace Wildcard Policy with Least Privilege
# Finding: IAM Resource Has Wildcard Action Policy
# Resource: {resource_name}

resource "aws_iam_policy" "least_privilege_{tf_name}" {{
  name        = "least-privilege-{resource_name}"
  description = "Least privilege replacement for wildcard policy on {resource_name}"

  policy = jsonencode({{
    Version = "2012-10-17"
    Statement = [
      {{
        # TODO: Replace wildcards with specific required actions
        # Review CloudTrail logs to identify actually used actions
        Sid    = "RequiredPermissions"
        Effect = "Allow"
        Action = [
          # Specify exact actions required:
          # "s3:GetObject",
          # "ec2:DescribeInstances"
        ]
        Resource = [
          # Specify exact resource ARNs:
          # "arn:aws:s3:::my-bucket/*"
          # "*"  # Only use * when truly necessary
        ]
      }}
    ]
  }})
}}
'''


# ─── EC2 Terraform templates ──────────────────────────────────────

def _ec2_restrict_ssh(sg_name: str, tf_name: str, sg_id: str) -> str:
    return f'''# Terraform: Restrict SSH Access in Security Group
# Finding: Security Group Allows Unrestricted SSH Access
# Resource: {sg_name} ({sg_id})
#
# REVIEW BEFORE APPLYING: Replace YOUR_ADMIN_IP_CIDR with your actual IP range.

resource "aws_security_group_rule" "restrict_ssh_{tf_name}" {{
  type              = "ingress"
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = ["YOUR_ADMIN_IP_CIDR/32"]  # Replace with your IP
  security_group_id = "{sg_id}"
  description       = "Restricted SSH access - admins only"
}}

# RECOMMENDED: Use AWS Systems Manager Session Manager instead of SSH
# This eliminates the need for port 22 entirely.
# 
# 1. Attach the AmazonSSMManagedInstanceCore policy to the instance role
# 2. Remove all SSH inbound rules from the security group
# 3. Connect via: aws ssm start-session --target INSTANCE_ID
'''


def _ec2_restrict_rdp(sg_name: str, tf_name: str, sg_id: str) -> str:
    return f'''# Terraform: Restrict RDP Access in Security Group
# Finding: Security Group Allows Unrestricted RDP Access
# Resource: {sg_name} ({sg_id})
#
# REVIEW BEFORE APPLYING: Replace YOUR_ADMIN_IP_CIDR with your actual IP range.

resource "aws_security_group_rule" "restrict_rdp_{tf_name}" {{
  type              = "ingress"
  from_port         = 3389
  to_port           = 3389
  protocol          = "tcp"
  cidr_blocks       = ["YOUR_ADMIN_IP_CIDR/32"]  # Replace with your IP
  security_group_id = "{sg_id}"
  description       = "Restricted RDP access - admins only"
}}
'''


def _ec2_remove_open_sg(sg_name: str, tf_name: str, sg_id: str) -> str:
    return f'''# Terraform: Remove All-Inbound Rule from Security Group
# Finding: Security Group Allows All Inbound Traffic
# Resource: {sg_name} ({sg_id})
#
# REVIEW BEFORE APPLYING: This removes the allow-all rule.
# Add specific required inbound rules after removing the wildcard.

resource "aws_security_group" "fix_{tf_name}" {{
  name        = "{sg_name}"
  description = "Restricted security group - replace open rules"
  vpc_id      = "YOUR_VPC_ID"  # Replace with actual VPC ID

  # Remove the allow-all rule and add specific rules only:
  ingress {{
    description = "HTTPS from internet"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }}

  # Add other specific required ports here

  egress {{
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }}

  lifecycle {{
    create_before_destroy = true
  }}
}}
'''


def _ec2_restrict_sg(sg_name: str, tf_name: str, sg_id: str) -> str:
    return f'''# Terraform: Restrict Security Group Access
# Finding: EC2 Instance Publicly Exposed with Permissive Security Group
# Resource: {sg_name} ({sg_id})

resource "aws_security_group" "fix_{tf_name}" {{
  name        = "{sg_name}-restricted"
  description = "Restricted security group for {sg_name}"
  vpc_id      = "YOUR_VPC_ID"

  # Only allow necessary inbound traffic
  ingress {{
    description = "HTTPS only"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }}

  egress {{
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }}
}}
'''
