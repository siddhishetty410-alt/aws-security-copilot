"""
IAM Security Analyzer.
Each check is a pure function: takes a resource dict, returns a Finding dict or None.
"""

import json
from datetime import datetime, timezone
from app.utils.helpers import generate_id
from app.utils.logger import get_logger

logger = get_logger(__name__)

# ─── Severity constants ──────────────────────────────────────────
CRITICAL = "CRITICAL"
HIGH = "HIGH"
MEDIUM = "MEDIUM"
LOW = "LOW"


def _make_finding(
    title: str,
    service: str,
    severity: str,
    resource_id: str,
    resource_name: str,
    resource_arn: str,
    description: str,
    evidence: dict,
    risk_explanation: str,
    remediation: str,
) -> dict:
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


# ─── Policy document inspection helpers ─────────────────────────

def _get_policy_statements(policy_document: dict) -> list:
    """Extract statements from a policy document."""
    if not policy_document:
        return []
    stmts = policy_document.get("Statement", [])
    return stmts if isinstance(stmts, list) else [stmts]


def _stmt_is_allow(stmt: dict) -> bool:
    return stmt.get("Effect", "").lower() == "allow"


def _has_wildcard_action(stmt: dict) -> bool:
    actions = stmt.get("Action", [])
    if isinstance(actions, str):
        actions = [actions]
    return "*" in actions or "iam:*" in actions or "s3:*" in actions or "ec2:*" in actions


def _has_wildcard_resource(stmt: dict) -> bool:
    resources = stmt.get("Resource", [])
    if isinstance(resources, str):
        resources = [resources]
    return "*" in resources


def _has_no_condition(stmt: dict) -> bool:
    return not stmt.get("Condition")


def _policy_has_admin_access(policy_document: dict) -> tuple[bool, list]:
    """
    Returns (True, [evidence_statements]) if the policy grants admin-equivalent access.
    Admin = Allow * on *.
    """
    for stmt in _get_policy_statements(policy_document):
        if (
            _stmt_is_allow(stmt)
            and _has_wildcard_action(stmt)
            and _has_wildcard_resource(stmt)
            and _has_no_condition(stmt)
        ):
            return True, [stmt]
    return False, []


def _policy_has_broad_wildcard(policy_document: dict) -> tuple[bool, list]:
    """Returns (True, [statements]) if the policy allows wildcard actions on any resource."""
    risky_stmts = []
    for stmt in _get_policy_statements(policy_document):
        if _stmt_is_allow(stmt) and _has_wildcard_action(stmt):
            risky_stmts.append(stmt)
    return bool(risky_stmts), risky_stmts


# ─── IAM User checks ─────────────────────────────────────────────

def check_user_admin_policy(user: dict) -> list[dict]:
    """Detect users with AdministratorAccess or equivalent admin policies attached."""
    findings = []

    # Check attached managed policies by name
    for policy in user.get("attached_policies", []):
        pname = policy.get("PolicyName", "")
        if pname == "AdministratorAccess":
            findings.append(_make_finding(
                title="IAM User Has AdministratorAccess Policy",
                service="IAM",
                severity=CRITICAL,
                resource_id=user["resource_id"],
                resource_name=user["resource_name"],
                resource_arn=user.get("resource_arn", ""),
                description=(
                    f"IAM user '{user['resource_name']}' has the AWS managed "
                    "AdministratorAccess policy attached, granting full access to all AWS services."
                ),
                evidence={"attached_policy": policy},
                risk_explanation=(
                    "AdministratorAccess grants allow:* on *, meaning the user can perform "
                    "any action on any resource. This violates the principle of least privilege "
                    "and represents a critical security risk."
                ),
                remediation=(
                    "Remove the AdministratorAccess policy and replace it with a least-privilege "
                    "policy that grants only the specific permissions required for the user's role."
                ),
            ))

    # Check inline policies
    for inline in user.get("inline_policies", []):
        is_admin, evidence_stmts = _policy_has_admin_access(inline.get("policy_document", {}))
        if is_admin:
            findings.append(_make_finding(
                title="IAM User Has Inline Admin Policy",
                service="IAM",
                severity=CRITICAL,
                resource_id=user["resource_id"],
                resource_name=user["resource_name"],
                resource_arn=user.get("resource_arn", ""),
                description=(
                    f"IAM user '{user['resource_name']}' has an inline policy "
                    f"'{inline['policy_name']}' that grants wildcard Allow on all resources."
                ),
                evidence={"inline_policy_name": inline["policy_name"], "statements": evidence_stmts},
                risk_explanation=(
                    "An inline policy with Allow:* on * is functionally equivalent to "
                    "AdministratorAccess and should be replaced with scoped permissions."
                ),
                remediation=(
                    "Delete the inline policy and create a managed policy that follows "
                    "the principle of least privilege."
                ),
            ))
    return findings


def check_user_multiple_access_keys(user: dict) -> dict | None:
    """Detect users with more than one active access key."""
    active_keys = [k for k in user.get("access_keys", []) if k.get("status") == "Active"]
    if len(active_keys) > 1:
        return _make_finding(
            title="IAM User Has Multiple Active Access Keys",
            service="IAM",
            severity=MEDIUM,
            resource_id=user["resource_id"],
            resource_name=user["resource_name"],
            resource_arn=user.get("resource_arn", ""),
            description=(
                f"IAM user '{user['resource_name']}' has {len(active_keys)} active access keys. "
                "Best practice is to have at most one active key at a time."
            ),
            evidence={"active_key_count": len(active_keys), "keys": active_keys},
            risk_explanation=(
                "Multiple active access keys increase the attack surface. "
                "If one key is compromised, there is no immediate need to rotate it."
            ),
            remediation=(
                "Deactivate and delete any access keys that are not in use. "
                "Rotate the remaining key regularly."
            ),
        )
    return None


# ─── IAM Role checks ─────────────────────────────────────────────

def check_role_admin_policy(role: dict) -> list[dict]:
    """Detect roles with admin policies."""
    findings = []
    for policy in role.get("attached_policies", []):
        if policy.get("PolicyName") == "AdministratorAccess":
            findings.append(_make_finding(
                title="IAM Role Has AdministratorAccess Policy",
                service="IAM",
                severity=CRITICAL,
                resource_id=role["resource_id"],
                resource_name=role["resource_name"],
                resource_arn=role.get("resource_arn", ""),
                description=(
                    f"IAM role '{role['resource_name']}' has AdministratorAccess attached."
                ),
                evidence={"attached_policy": policy},
                risk_explanation=(
                    "Any service or principal that can assume this role gains full AWS access."
                ),
                remediation=(
                    "Replace AdministratorAccess with a least-privilege policy scoped to the "
                    "specific services and actions this role requires."
                ),
            ))
    return findings


def check_role_trust_policy_wildcard(role: dict) -> dict | None:
    """Detect roles with trust policies allowing any principal to assume them."""
    trust = role.get("trust_policy", {})
    for stmt in _get_policy_statements(trust):
        if not _stmt_is_allow(stmt):
            continue
        principal = stmt.get("Principal", {})
        # Principal: "*" or {"AWS": "*"}
        if principal == "*":
            risky = True
        elif isinstance(principal, dict):
            aws_principal = principal.get("AWS", "")
            service_principal = principal.get("Service", "")
            risky = aws_principal == "*"
        else:
            risky = False

        if risky and _has_no_condition(stmt):
            return _make_finding(
                title="IAM Role Trust Policy Allows Any Principal",
                service="IAM",
                severity=HIGH,
                resource_id=role["resource_id"],
                resource_name=role["resource_name"],
                resource_arn=role.get("resource_arn", ""),
                description=(
                    f"IAM role '{role['resource_name']}' has a trust policy that allows any "
                    "AWS principal (*) to assume the role without a condition."
                ),
                evidence={"trust_statement": stmt},
                risk_explanation=(
                    "Any authenticated AWS principal in any account can assume this role "
                    "and obtain its permissions. This is a significant privilege escalation risk."
                ),
                remediation=(
                    "Restrict the Principal in the trust policy to specific AWS account ARNs "
                    "or service principals. Add a Condition to further limit assumption."
                ),
            )
    return None


def check_role_inline_wildcard(role: dict) -> list[dict]:
    """Detect roles with inline policies that use wildcard actions."""
    findings = []
    for inline in role.get("inline_policies", []):
        has_broad, stmts = _policy_has_broad_wildcard(inline.get("policy_document", {}))
        if has_broad:
            findings.append(_make_finding(
                title="IAM Role Has Inline Policy With Wildcard Actions",
                service="IAM",
                severity=HIGH,
                resource_id=role["resource_id"],
                resource_name=role["resource_name"],
                resource_arn=role.get("resource_arn", ""),
                description=(
                    f"IAM role '{role['resource_name']}' inline policy "
                    f"'{inline['policy_name']}' uses wildcard (*) actions."
                ),
                evidence={"inline_policy": inline["policy_name"], "statements": stmts},
                risk_explanation=(
                    "Wildcard actions grant permissions beyond what is needed, "
                    "violating the principle of least privilege."
                ),
                remediation=(
                    "Replace wildcard actions with the specific IAM actions this role requires."
                ),
            ))
    return findings


# ─── Customer-managed policy checks ──────────────────────────────

def check_policy_wildcard_actions(policy: dict) -> dict | None:
    """Detect customer-managed policies with broad wildcard actions on all resources."""
    has_admin, stmts = _policy_has_admin_access(policy.get("policy_document", {}))
    if has_admin:
        return _make_finding(
            title="Customer-Managed Policy Grants Admin Access",
            service="IAM",
            severity=CRITICAL,
            resource_id=policy["resource_id"],
            resource_name=policy["resource_name"],
            resource_arn=policy.get("resource_arn", ""),
            description=(
                f"Customer-managed policy '{policy['resource_name']}' allows all actions (*) "
                f"on all resources (*). It is attached to {policy.get('attachment_count', 0)} "
                "principal(s)."
            ),
            evidence={"statements": stmts, "attachment_count": policy.get("attachment_count", 0)},
            risk_explanation=(
                "Any principal with this policy attached has full AWS access. "
                "This is a critical least-privilege violation."
            ),
            remediation=(
                "Rewrite the policy to allow only the specific actions and resources needed. "
                "Use IAM Access Analyzer to generate a least-privilege policy from access activity."
            ),
        )
    return None


# ─── Orchestrator ────────────────────────────────────────────────

def analyze(iam_data: dict) -> list[dict]:
    """
    Run all IAM security checks on collected IAM data.
    Returns a flat list of findings.
    """
    findings = []

    for user in iam_data.get("users", []):
        findings.extend(check_user_admin_policy(user))
        f = check_user_multiple_access_keys(user)
        if f:
            findings.append(f)

    for role in iam_data.get("roles", []):
        findings.extend(check_role_admin_policy(role))
        f = check_role_trust_policy_wildcard(role)
        if f:
            findings.append(f)
        findings.extend(check_role_inline_wildcard(role))

    for policy in iam_data.get("policies", []):
        f = check_policy_wildcard_actions(policy)
        if f:
            findings.append(f)

    logger.info("IAM analysis complete. %d findings.", len(findings))
    return findings
