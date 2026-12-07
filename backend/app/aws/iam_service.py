"""
AWS IAM service wrapper.
Collects users, groups, roles, and policies with full pagination support.
All operations are read-only.
"""

import json
from botocore.exceptions import BotoCoreError, ClientError
from app.aws.aws_client import get_client
from app.utils.logger import get_logger

logger = get_logger(__name__)


def _paginate(client, method: str, result_key: str, **kwargs) -> list:
    """Generic paginator helper."""
    paginator = client.get_paginator(method)
    results = []
    for page in paginator.paginate(**kwargs):
        results.extend(page.get(result_key, []))
    return results


def get_users() -> list[dict]:
    """Return all IAM users with their attached managed and inline policies."""
    client = get_client("iam")
    users = []
    try:
        raw_users = _paginate(client, "list_users", "Users")
        for u in raw_users:
            username = u["UserName"]
            user_arn = u["Arn"]

            # Attached managed policies
            try:
                attached = _paginate(
                    client, "list_attached_user_policies", "AttachedPolicies",
                    UserName=username
                )
            except ClientError:
                attached = []

            # Inline policy names
            try:
                inline_names = _paginate(
                    client, "list_user_policies", "PolicyNames",
                    UserName=username
                )
            except ClientError:
                inline_names = []

            # Inline policy documents
            inline_policies = []
            for policy_name in inline_names:
                try:
                    doc = client.get_user_policy(UserName=username, PolicyName=policy_name)
                    inline_policies.append({
                        "policy_name": policy_name,
                        "policy_document": doc.get("PolicyDocument", {}),
                    })
                except ClientError:
                    pass

            # Group memberships
            try:
                groups = _paginate(
                    client, "list_groups_for_user", "Groups",
                    UserName=username
                )
                group_names = [g["GroupName"] for g in groups]
            except ClientError:
                group_names = []

            # Access keys metadata (no secret keys returned)
            try:
                keys_resp = client.list_access_keys(UserName=username)
                access_keys = [
                    {
                        "access_key_id": k["AccessKeyId"],
                        "status": k["Status"],
                        "created_date": k.get("CreateDate", "").isoformat()
                        if hasattr(k.get("CreateDate", ""), "isoformat") else str(k.get("CreateDate", "")),
                    }
                    for k in keys_resp.get("AccessKeyMetadata", [])
                ]
            except ClientError:
                access_keys = []

            users.append({
                "resource_id": u["UserId"],
                "resource_name": username,
                "resource_type": "IAM_USER",
                "resource_arn": user_arn,
                "service": "IAM",
                "region": "global",
                "path": u.get("Path", "/"),
                "created_date": u.get("CreateDate", "").isoformat()
                if hasattr(u.get("CreateDate", ""), "isoformat") else str(u.get("CreateDate", "")),
                "attached_policies": attached,
                "inline_policies": inline_policies,
                "groups": group_names,
                "access_keys": access_keys,
                "password_last_used": str(u.get("PasswordLastUsed", "Never")),
                "raw_data": u,
            })
        logger.info("Collected %d IAM users.", len(users))
    except (BotoCoreError, ClientError) as exc:
        logger.error("Error collecting IAM users: %s", exc)
    return users


def get_roles() -> list[dict]:
    """Return all IAM roles with trust policies and attached policies."""
    client = get_client("iam")
    roles = []
    try:
        raw_roles = _paginate(client, "list_roles", "Roles")
        for r in raw_roles:
            role_name = r["RoleName"]
            role_arn = r["Arn"]

            # Attached managed policies
            try:
                attached = _paginate(
                    client, "list_attached_role_policies", "AttachedPolicies",
                    RoleName=role_name
                )
            except ClientError:
                attached = []

            # Inline policy names
            try:
                inline_names = _paginate(
                    client, "list_role_policies", "PolicyNames",
                    RoleName=role_name
                )
            except ClientError:
                inline_names = []

            inline_policies = []
            for policy_name in inline_names:
                try:
                    doc = client.get_role_policy(RoleName=role_name, PolicyName=policy_name)
                    inline_policies.append({
                        "policy_name": policy_name,
                        "policy_document": doc.get("PolicyDocument", {}),
                    })
                except ClientError:
                    pass

            trust_policy = r.get("AssumeRolePolicyDocument", {})

            roles.append({
                "resource_id": r["RoleId"],
                "resource_name": role_name,
                "resource_type": "IAM_ROLE",
                "resource_arn": role_arn,
                "service": "IAM",
                "region": "global",
                "path": r.get("Path", "/"),
                "description": r.get("Description", ""),
                "created_date": r.get("CreateDate", "").isoformat()
                if hasattr(r.get("CreateDate", ""), "isoformat") else str(r.get("CreateDate", "")),
                "trust_policy": trust_policy,
                "attached_policies": attached,
                "inline_policies": inline_policies,
                "max_session_duration": r.get("MaxSessionDuration", 3600),
                "raw_data": r,
            })
        logger.info("Collected %d IAM roles.", len(roles))
    except (BotoCoreError, ClientError) as exc:
        logger.error("Error collecting IAM roles: %s", exc)
    return roles


def get_policies() -> list[dict]:
    """Return all customer-managed IAM policies with their default version document."""
    client = get_client("iam")
    policies = []
    try:
        raw_policies = _paginate(
            client, "list_policies", "Policies", Scope="Local"
        )
        for p in raw_policies:
            policy_arn = p["Arn"]
            default_version_id = p.get("DefaultVersionId", "v1")

            # Retrieve the policy document for the default version
            try:
                version_resp = client.get_policy_version(
                    PolicyArn=policy_arn, VersionId=default_version_id
                )
                policy_document = version_resp["PolicyVersion"].get("Document", {})
            except ClientError:
                policy_document = {}

            policies.append({
                "resource_id": p["PolicyId"],
                "resource_name": p["PolicyName"],
                "resource_type": "IAM_POLICY",
                "resource_arn": policy_arn,
                "service": "IAM",
                "region": "global",
                "default_version_id": default_version_id,
                "attachment_count": p.get("AttachmentCount", 0),
                "policy_document": policy_document,
                "created_date": p.get("CreateDate", "").isoformat()
                if hasattr(p.get("CreateDate", ""), "isoformat") else str(p.get("CreateDate", "")),
                "raw_data": p,
            })
        logger.info("Collected %d customer-managed IAM policies.", len(policies))
    except (BotoCoreError, ClientError) as exc:
        logger.error("Error collecting IAM policies: %s", exc)
    return policies


def get_groups() -> list[dict]:
    """Return all IAM groups with their attached policies."""
    client = get_client("iam")
    groups = []
    try:
        raw_groups = _paginate(client, "list_groups", "Groups")
        for g in raw_groups:
            group_name = g["GroupName"]
            try:
                attached = _paginate(
                    client, "list_attached_group_policies", "AttachedPolicies",
                    GroupName=group_name
                )
            except ClientError:
                attached = []

            groups.append({
                "resource_id": g["GroupId"],
                "resource_name": group_name,
                "resource_type": "IAM_GROUP",
                "resource_arn": g["Arn"],
                "service": "IAM",
                "region": "global",
                "attached_policies": attached,
                "raw_data": g,
            })
        logger.info("Collected %d IAM groups.", len(groups))
    except (BotoCoreError, ClientError) as exc:
        logger.error("Error collecting IAM groups: %s", exc)
    return groups


def collect_all() -> dict:
    """Collect all IAM resources and return them as a structured dict."""
    return {
        "users": get_users(),
        "roles": get_roles(),
        "policies": get_policies(),
        "groups": get_groups(),
    }
