"""
Context Retriever.
Selects relevant findings and resource information to inject into the AI prompt.
"""

import json
from app.utils.logger import get_logger

logger = get_logger(__name__)

# Maximum number of findings to include in context to stay within token limits
MAX_FINDINGS_IN_CONTEXT = 10
MAX_RESOURCES_IN_CONTEXT = 8


def retrieve_context(message: str, findings: list[dict], resources: dict, attack_paths: list[dict]) -> str:
    """
    Build a context string relevant to the user's message.

    Args:
        message: User's question.
        findings: List of security finding dicts.
        resources: Dict with 'iam', 'ec2', 's3' sub-dicts.
        attack_paths: List of attack path dicts.

    Returns:
        A formatted context string to prepend to the AI prompt.
    """
    sections = []

    # ── Finding context ──────────────────────────────────────────
    relevant_findings = _select_relevant_findings(message, findings)
    if relevant_findings:
        finding_lines = []
        for f in relevant_findings[:MAX_FINDINGS_IN_CONTEXT]:
            finding_lines.append(
                f"- [{f['severity']}] {f['title']} | Resource: {f['resource_name']} | {f['description'][:150]}"
            )
        sections.append("SECURITY FINDINGS:\n" + "\n".join(finding_lines))

    # ── Severity summary ─────────────────────────────────────────
    if findings:
        counts = {sev: sum(1 for f in findings if f["severity"] == sev)
                  for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]}
        sections.append(
            f"FINDING SUMMARY: {len(findings)} total | "
            f"Critical: {counts['CRITICAL']} | High: {counts['HIGH']} | "
            f"Medium: {counts['MEDIUM']} | Low: {counts['LOW']}"
        )

    # ── Resource counts ──────────────────────────────────────────
    iam = resources.get("iam", {})
    ec2 = resources.get("ec2", {})
    s3 = resources.get("s3", {})
    sections.append(
        f"RESOURCE INVENTORY: "
        f"IAM Users: {len(iam.get('users', []))}, "
        f"IAM Roles: {len(iam.get('roles', []))}, "
        f"EC2 Instances: {len(ec2.get('instances', []))}, "
        f"S3 Buckets: {len(s3.get('buckets', []))}"
    )

    # ── Attack paths ─────────────────────────────────────────────
    if attack_paths:
        path_lines = []
        for p in attack_paths[:5]:
            path_lines.append(f"- [{p['risk_level']}] {p['title']}")
        sections.append("ATTACK PATHS:\n" + "\n".join(path_lines))

    # ── Specific resource details based on message keywords ──────
    if any(kw in message.lower() for kw in ["iam", "user", "role", "policy", "permission"]):
        user_names = [u["resource_name"] for u in iam.get("users", [])]
        role_names = [r["resource_name"] for r in iam.get("roles", [])]
        sections.append(
            f"IAM RESOURCES: Users: {', '.join(user_names[:8])} | Roles: {', '.join(role_names[:8])}"
        )

    if any(kw in message.lower() for kw in ["s3", "bucket", "storage", "public"]):
        bucket_info = []
        for b in s3.get("buckets", [])[:MAX_RESOURCES_IN_CONTEXT]:
            public_str = "PUBLIC" if b.get("is_public") else "private"
            enc_str = "encrypted" if b.get("encryption") else "unencrypted"
            bucket_info.append(f"{b['resource_name']} ({public_str}, {enc_str})")
        sections.append("S3 BUCKETS:\n" + "\n".join(f"- {b}" for b in bucket_info))

    if any(kw in message.lower() for kw in ["ec2", "instance", "server", "security group"]):
        inst_info = []
        for inst in ec2.get("instances", [])[:MAX_RESOURCES_IN_CONTEXT]:
            pub_str = f"public IP: {inst['public_ip']}" if inst.get("public_ip") else "private only"
            inst_info.append(f"{inst['resource_name']} ({inst.get('state', 'unknown')}, {pub_str})")
        sections.append("EC2 INSTANCES:\n" + "\n".join(f"- {i}" for i in inst_info))

    return "\n\n".join(sections) if sections else "No resource data available. Please run a scan first."


def _select_relevant_findings(message: str, findings: list[dict]) -> list[dict]:
    """Return findings most relevant to the user's message."""
    if not findings:
        return []

    message_lower = message.lower()

    # Score each finding by keyword relevance
    scored = []
    for f in findings:
        score = 0
        text = f"{f.get('title', '')} {f.get('description', '')} {f.get('service', '')} {f.get('resource_name', '')}".lower()

        for word in message_lower.split():
            if len(word) > 3 and word in text:
                score += 1

        # Boost by severity
        severity_boost = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
        score += severity_boost.get(f.get("severity", "LOW"), 0)

        scored.append((score, f))

    # Return top findings sorted by score
    scored.sort(key=lambda x: x[0], reverse=True)
    return [f for _, f in scored if _ > 0] or [f for _, f in scored[:5]]
