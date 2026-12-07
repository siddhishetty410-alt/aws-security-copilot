"""
S3 Security Analyzer.
Checks bucket public access, encryption, versioning, and logging configuration.
"""

import json
from datetime import datetime, timezone
from app.utils.helpers import generate_id
from app.utils.logger import get_logger

logger = get_logger(__name__)

CRITICAL = "CRITICAL"
HIGH = "HIGH"
MEDIUM = "MEDIUM"
LOW = "LOW"


def _make_finding(title, service, severity, resource_id, resource_name, resource_arn,
                  description, evidence, risk_explanation, remediation) -> dict:
    return {
        "finding_id": generate_id("FND"),
        "title": title,
        "service": service,
        "severity": severity,
        "resource_id": resource_id,
        "resource_name": resource_name,
        "resource_arn": resource_arn or "",
        "description": description,
        "evidence": evidence,
        "risk_explanation": risk_explanation,
        "remediation": remediation,
        "detected_at": datetime.now(timezone.utc).isoformat(),
    }


def check_public_access_block(bucket: dict) -> dict | None:
    """Detect buckets that do not have all four public access block settings enabled."""
    pab = bucket.get("public_access_block", {})
    if not pab:
        return _make_finding(
            title="S3 Bucket Has No Public Access Block Configuration",
            service="S3",
            severity=CRITICAL,
            resource_id=bucket["resource_id"],
            resource_name=bucket["resource_name"],
            resource_arn=bucket.get("resource_arn", ""),
            description=(
                f"S3 bucket '{bucket['resource_name']}' has no public access block "
                "configuration, meaning any bucket policy or ACL can make it publicly accessible."
            ),
            evidence={"public_access_block": None},
            risk_explanation=(
                "Without public access block, bucket policies or ACLs can expose objects "
                "to the internet. This is the leading cause of S3 data breaches."
            ),
            remediation=(
                "Enable all four public access block settings: BlockPublicAcls, "
                "IgnorePublicAcls, BlockPublicPolicy, and RestrictPublicBuckets."
            ),
        )

    disabled_settings = []
    for setting in ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"]:
        if not pab.get(setting, False):
            disabled_settings.append(setting)

    if disabled_settings:
        return _make_finding(
            title="S3 Bucket Public Access Block Settings Are Incomplete",
            service="S3",
            severity=HIGH,
            resource_id=bucket["resource_id"],
            resource_name=bucket["resource_name"],
            resource_arn=bucket.get("resource_arn", ""),
            description=(
                f"S3 bucket '{bucket['resource_name']}' has these public access block "
                f"settings disabled: {', '.join(disabled_settings)}."
            ),
            evidence={"public_access_block": pab, "disabled_settings": disabled_settings},
            risk_explanation=(
                "Incomplete public access block settings leave pathways through which bucket "
                "policies or ACLs can still expose objects publicly."
            ),
            remediation=(
                f"Enable the following settings: {', '.join(disabled_settings)}."
            ),
        )
    return None


def check_encryption(bucket: dict) -> dict | None:
    """Detect buckets without server-side encryption configured."""
    if not bucket.get("encryption"):
        return _make_finding(
            title="S3 Bucket Does Not Have Server-Side Encryption Enabled",
            service="S3",
            severity=HIGH,
            resource_id=bucket["resource_id"],
            resource_name=bucket["resource_name"],
            resource_arn=bucket.get("resource_arn", ""),
            description=(
                f"S3 bucket '{bucket['resource_name']}' does not have a default server-side "
                "encryption configuration. Objects may be stored unencrypted."
            ),
            evidence={"encryption": None},
            risk_explanation=(
                "Without default encryption, objects uploaded without explicit encryption "
                "parameters will be stored in plaintext."
            ),
            remediation=(
                "Enable default SSE-S3 or SSE-KMS encryption on the bucket using "
                "PutBucketEncryption. Use KMS for additional key management control."
            ),
        )
    return None


def check_versioning(bucket: dict) -> dict | None:
    """Detect buckets without versioning enabled."""
    status = bucket.get("versioning_status", "Disabled")
    if status not in ("Enabled",):
        return _make_finding(
            title="S3 Bucket Versioning Is Not Enabled",
            service="S3",
            severity=MEDIUM,
            resource_id=bucket["resource_id"],
            resource_name=bucket["resource_name"],
            resource_arn=bucket.get("resource_arn", ""),
            description=(
                f"S3 bucket '{bucket['resource_name']}' has versioning status: '{status}'. "
                "Without versioning, overwritten or deleted objects cannot be recovered."
            ),
            evidence={"versioning_status": status},
            risk_explanation=(
                "Accidental deletion, ransomware, or malicious overwrites will result in "
                "permanent data loss if versioning is disabled."
            ),
            remediation=(
                "Enable versioning on the bucket with PutBucketVersioning. "
                "Configure a lifecycle policy to manage version retention costs."
            ),
        )
    return None


def check_logging(bucket: dict) -> dict | None:
    """Detect buckets without access logging enabled."""
    if not bucket.get("logging_enabled", False):
        return _make_finding(
            title="S3 Bucket Access Logging Is Not Enabled",
            service="S3",
            severity=LOW,
            resource_id=bucket["resource_id"],
            resource_name=bucket["resource_name"],
            resource_arn=bucket.get("resource_arn", ""),
            description=(
                f"S3 bucket '{bucket['resource_name']}' does not have server access logging "
                "enabled. Access requests will not be recorded."
            ),
            evidence={"logging_enabled": False},
            risk_explanation=(
                "Without access logging, there is no audit trail for object-level access, "
                "making it difficult to investigate unauthorized access or data exfiltration."
            ),
            remediation=(
                "Enable server access logging using PutBucketLogging and direct logs "
                "to a separate dedicated logging bucket."
            ),
        )
    return None


def check_bucket_policy_public(bucket: dict) -> dict | None:
    """Detect bucket policies that grant public (anonymous) access."""
    policy = bucket.get("bucket_policy")
    if not policy:
        return None

    stmts = policy.get("Statement", [])
    if isinstance(stmts, dict):
        stmts = [stmts]

    for stmt in stmts:
        effect = stmt.get("Effect", "").lower()
        principal = stmt.get("Principal", "")
        if effect == "allow" and (principal == "*" or principal == {"AWS": "*"}):
            return _make_finding(
                title="S3 Bucket Policy Grants Public Access",
                service="S3",
                severity=CRITICAL,
                resource_id=bucket["resource_id"],
                resource_name=bucket["resource_name"],
                resource_arn=bucket.get("resource_arn", ""),
                description=(
                    f"S3 bucket '{bucket['resource_name']}' has a bucket policy that allows "
                    "access from any principal (*), making the bucket publicly accessible."
                ),
                evidence={"statement": stmt},
                risk_explanation=(
                    "A bucket policy with Principal:* allows unauthenticated read or write "
                    "access from the internet, risking data exposure or unauthorized uploads."
                ),
                remediation=(
                    "Remove the Allow * principal statement from the bucket policy. "
                    "If public access is required, use CloudFront with OAC instead."
                ),
            )
    return None


# ─── Orchestrator ────────────────────────────────────────────────

def analyze(s3_data: dict) -> list[dict]:
    """Run all S3 security checks. Returns a flat list of findings."""
    findings = []

    for bucket in s3_data.get("buckets", []):
        f = check_public_access_block(bucket)
        if f:
            findings.append(f)
        f = check_encryption(bucket)
        if f:
            findings.append(f)
        f = check_versioning(bucket)
        if f:
            findings.append(f)
        f = check_logging(bucket)
        if f:
            findings.append(f)
        f = check_bucket_policy_public(bucket)
        if f:
            findings.append(f)

    logger.info("S3 analysis complete. %d findings.", len(findings))
    return findings
