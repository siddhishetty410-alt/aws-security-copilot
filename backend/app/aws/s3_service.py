"""
AWS S3 service wrapper.
Collects bucket configurations including public access, encryption, versioning, and policies.
All operations are read-only.
"""

import json
from botocore.exceptions import BotoCoreError, ClientError
from app.aws.aws_client import get_client
from app.utils.logger import get_logger

logger = get_logger(__name__)


def get_buckets() -> list[dict]:
    """Return all S3 buckets with their security-relevant configurations."""
    client = get_client("s3", region="us-east-1")  # list_buckets is global
    buckets = []
    try:
        response = client.list_buckets()
        for b in response.get("Buckets", []):
            bucket_name = b["Name"]

            # Bucket region
            try:
                loc = client.get_bucket_location(Bucket=bucket_name)
                region = loc.get("LocationConstraint") or "us-east-1"
            except ClientError:
                region = "unknown"

            # Public access block
            try:
                pab_resp = client.get_public_access_block(Bucket=bucket_name)
                public_access_block = pab_resp.get("PublicAccessBlockConfiguration", {})
            except ClientError:
                public_access_block = {}

            # Bucket policy
            try:
                policy_resp = client.get_bucket_policy(Bucket=bucket_name)
                bucket_policy = json.loads(policy_resp.get("Policy", "{}"))
            except ClientError:
                bucket_policy = None

            # Encryption
            try:
                enc_resp = client.get_bucket_encryption(Bucket=bucket_name)
                encryption = enc_resp.get("ServerSideEncryptionConfiguration", {})
            except ClientError:
                encryption = None

            # Versioning
            try:
                ver_resp = client.get_bucket_versioning(Bucket=bucket_name)
                versioning_status = ver_resp.get("Status", "Disabled")
                mfa_delete = ver_resp.get("MFADelete", "Disabled")
            except ClientError:
                versioning_status = "Unknown"
                mfa_delete = "Unknown"

            # Logging
            try:
                log_resp = client.get_bucket_logging(Bucket=bucket_name)
                logging_enabled = "LoggingEnabled" in log_resp
                logging_target = log_resp.get("LoggingEnabled", {}).get("TargetBucket")
            except ClientError:
                logging_enabled = False
                logging_target = None

            # Determine overall public accessibility
            is_public = _is_bucket_public(public_access_block, bucket_policy)

            buckets.append({
                "resource_id": bucket_name,
                "resource_name": bucket_name,
                "resource_type": "S3_BUCKET",
                "resource_arn": f"arn:aws:s3:::{bucket_name}",
                "service": "S3",
                "region": region,
                "created_date": b.get("CreationDate", "").isoformat()
                if hasattr(b.get("CreationDate", ""), "isoformat") else str(b.get("CreationDate", "")),
                "public_access_block": public_access_block,
                "is_public": is_public,
                "bucket_policy": bucket_policy,
                "encryption": encryption,
                "versioning_status": versioning_status,
                "mfa_delete": mfa_delete,
                "logging_enabled": logging_enabled,
                "logging_target": logging_target,
                "raw_data": b,
            })
        logger.info("Collected %d S3 buckets.", len(buckets))
    except (BotoCoreError, ClientError) as exc:
        logger.error("Error collecting S3 buckets: %s", exc)
    return buckets


def _is_bucket_public(public_access_block: dict, bucket_policy: dict | None) -> bool:
    """
    Determine whether a bucket is likely publicly accessible.
    Returns True if any public access block setting is disabled (False or missing).
    """
    if not public_access_block:
        return True  # No block config = potentially public
    block_public_acls = public_access_block.get("BlockPublicAcls", False)
    ignore_public_acls = public_access_block.get("IgnorePublicAcls", False)
    block_public_policy = public_access_block.get("BlockPublicPolicy", False)
    restrict_public_buckets = public_access_block.get("RestrictPublicBuckets", False)
    return not all([block_public_acls, ignore_public_acls, block_public_policy, restrict_public_buckets])


def collect_all() -> dict:
    """Collect all S3 resources."""
    return {"buckets": get_buckets()}
