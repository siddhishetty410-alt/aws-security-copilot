"""
Graph Builder.
Constructs a NetworkX directed graph from normalized AWS resource data.
"""

import networkx as nx
from app.utils.logger import get_logger

logger = get_logger(__name__)

# Node type constants
NT_ACCOUNT = "aws_account"
NT_USER = "iam_user"
NT_GROUP = "iam_group"
NT_ROLE = "iam_role"
NT_POLICY = "iam_policy"
NT_EC2 = "ec2_instance"
NT_S3 = "s3_bucket"
NT_SG = "security_group"

# Edge type constants
ET_MEMBER_OF = "MEMBER_OF"
ET_HAS_POLICY = "HAS_POLICY"
ET_CAN_ASSUME = "CAN_ASSUME"
ET_ASSOCIATED_WITH = "ASSOCIATED_WITH"
ET_IN_SG = "IN_SECURITY_GROUP"
ET_EXPOSES = "EXPOSES"
ET_GRANTS_ACCESS = "GRANTS_ACCESS"


def build_graph(resources: dict, findings: list[dict] | None = None) -> nx.DiGraph:
    """
    Build a directed graph from AWS resource data.

    Args:
        resources: dict with 'iam', 'ec2', 's3' sub-dicts.
        findings: optional list of security findings used to annotate nodes.

    Returns:
        nx.DiGraph with node and edge attributes.
    """
    G = nx.DiGraph()
    findings = findings or []

    # Build a lookup of risky resource IDs from findings
    risky_resources: dict[str, str] = {}  # resource_id → highest severity
    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    for f in findings:
        rid = f.get("resource_id", "")
        sev = f.get("severity", "LOW")
        if rid not in risky_resources or severity_order.get(sev, 3) < severity_order.get(risky_resources[rid], 3):
            risky_resources[rid] = sev

    def risk_level(resource_id: str) -> str:
        return risky_resources.get(resource_id, "NONE")

    # ── IAM resources ──────────────────────────────────────────────
    iam = resources.get("iam", {})

    for user in iam.get("users", []):
        uid = user["resource_id"]
        G.add_node(uid, type=NT_USER, label=user["resource_name"],
                   service="IAM", risk_level=risk_level(uid),
                   properties=_safe_props(user))

        # User → group edges
        for group_name in user.get("groups", []):
            group_node = f"group:{group_name}"
            if not G.has_node(group_node):
                G.add_node(group_node, type=NT_GROUP, label=group_name,
                           service="IAM", risk_level="NONE", properties={})
            G.add_edge(uid, group_node, relationship=ET_MEMBER_OF,
                       label="member of", evidence="IAM group membership", is_risky=False)

        # User → policy edges
        for pol in user.get("attached_policies", []):
            pid = pol.get("PolicyArn", f"policy:{pol['PolicyName']}")
            if not G.has_node(pid):
                G.add_node(pid, type=NT_POLICY, label=pol["PolicyName"],
                           service="IAM", risk_level="NONE", properties=pol)
            is_risky = pol.get("PolicyName") == "AdministratorAccess"
            G.add_edge(uid, pid, relationship=ET_HAS_POLICY,
                       label="has policy", evidence=pol.get("PolicyName", ""),
                       is_risky=is_risky)

    for group in iam.get("groups", []):
        gid = f"group:{group['resource_name']}"
        if not G.has_node(gid):
            G.add_node(gid, type=NT_GROUP, label=group["resource_name"],
                       service="IAM", risk_level=risk_level(gid),
                       properties=_safe_props(group))
        for pol in group.get("attached_policies", []):
            pid = pol.get("PolicyArn", f"policy:{pol['PolicyName']}")
            if not G.has_node(pid):
                G.add_node(pid, type=NT_POLICY, label=pol["PolicyName"],
                           service="IAM", risk_level="NONE", properties=pol)
            G.add_edge(gid, pid, relationship=ET_HAS_POLICY,
                       label="has policy", evidence=pol.get("PolicyName", ""), is_risky=False)

    for role in iam.get("roles", []):
        rid = role["resource_id"]
        G.add_node(rid, type=NT_ROLE, label=role["resource_name"],
                   service="IAM", risk_level=risk_level(rid),
                   properties=_safe_props(role))

        # Role → policy edges
        for pol in role.get("attached_policies", []):
            pid = pol.get("PolicyArn", f"policy:{pol['PolicyName']}")
            if not G.has_node(pid):
                G.add_node(pid, type=NT_POLICY, label=pol["PolicyName"],
                           service="IAM", risk_level="NONE", properties=pol)
            is_risky = pol.get("PolicyName") == "AdministratorAccess"
            G.add_edge(rid, pid, relationship=ET_HAS_POLICY,
                       label="has policy", evidence=pol.get("PolicyName", ""),
                       is_risky=is_risky)

        # Trust policy: who can assume this role
        for principal_id, principal_label in _extract_trust_principals(role):
            if not G.has_node(principal_id):
                G.add_node(principal_id, type=NT_USER, label=principal_label,
                           service="IAM", risk_level="NONE", properties={})
            is_risky = principal_label == "*"
            G.add_edge(principal_id, rid, relationship=ET_CAN_ASSUME,
                       label="can assume", evidence="trust policy", is_risky=is_risky)

    for policy in iam.get("policies", []):
        pid = policy["resource_arn"] or f"policy:{policy['resource_name']}"
        if not G.has_node(pid):
            G.add_node(pid, type=NT_POLICY, label=policy["resource_name"],
                       service="IAM", risk_level=risk_level(policy["resource_id"]),
                       properties=_safe_props(policy))

    # ── EC2 resources ──────────────────────────────────────────────
    ec2 = resources.get("ec2", {})

    sg_map: dict[str, dict] = {}
    for sg in ec2.get("security_groups", []):
        sg_id = sg["resource_id"]
        sg_map[sg_id] = sg
        G.add_node(sg_id, type=NT_SG, label=sg["resource_name"],
                   service="EC2", risk_level=risk_level(sg_id),
                   properties=_safe_props(sg))

    for inst in ec2.get("instances", []):
        iid = inst["resource_id"]
        G.add_node(iid, type=NT_EC2, label=inst["resource_name"],
                   service="EC2", risk_level=risk_level(iid),
                   properties=_safe_props(inst))

        # Instance → security group edges
        for sg_id in inst.get("security_group_ids", []):
            if not G.has_node(sg_id):
                G.add_node(sg_id, type=NT_SG, label=sg_id,
                           service="EC2", risk_level="NONE", properties={})
            sg = sg_map.get(sg_id, {})
            is_risky = _sg_has_open_rule(sg)
            G.add_edge(iid, sg_id, relationship=ET_IN_SG,
                       label="in security group",
                       evidence=f"Security group {sg_id}",
                       is_risky=is_risky)

        # IAM profile → role edge
        if inst.get("iam_profile_arn"):
            # Find the role associated with this profile
            role_name = _extract_role_from_profile_arn(inst["iam_profile_arn"])
            role_node = _find_role_node_by_name(G, role_name, iam)
            if role_node:
                G.add_edge(iid, role_node, relationship=ET_ASSOCIATED_WITH,
                           label="has IAM role",
                           evidence=inst["iam_profile_arn"],
                           is_risky=False)

    # ── S3 resources ───────────────────────────────────────────────
    s3 = resources.get("s3", {})
    for bucket in s3.get("buckets", []):
        bid = bucket["resource_id"]
        G.add_node(bid, type=NT_S3, label=bucket["resource_name"],
                   service="S3", risk_level=risk_level(bid),
                   properties=_safe_props(bucket))

    logger.info(
        "Graph built: %d nodes, %d edges.",
        G.number_of_nodes(), G.number_of_edges()
    )
    return G


def graph_to_dict(G: nx.DiGraph) -> dict:
    """
    Serialize the graph to a JSON-serializable dict suitable for the API response.
    """
    nodes = []
    for node_id, attrs in G.nodes(data=True):
        nodes.append({
            "id": str(node_id),
            "type": attrs.get("type", "unknown"),
            "label": attrs.get("label", str(node_id)),
            "service": attrs.get("service", ""),
            "risk_level": attrs.get("risk_level", "NONE"),
            "properties": attrs.get("properties", {}),
        })

    edges = []
    for idx, (source, target, attrs) in enumerate(G.edges(data=True)):
        edges.append({
            "id": f"edge-{idx}",
            "source": str(source),
            "target": str(target),
            "relationship": attrs.get("relationship", ""),
            "label": attrs.get("label", ""),
            "evidence": attrs.get("evidence", ""),
            "is_risky": attrs.get("is_risky", False),
        })

    return {"nodes": nodes, "edges": edges}


# ─── Helpers ─────────────────────────────────────────────────────

def _safe_props(resource: dict) -> dict:
    """Return a subset of resource properties safe for graph node storage (no raw boto3 objects)."""
    exclude = {"raw_data", "policy_document", "trust_policy", "bucket_policy"}
    return {k: v for k, v in resource.items() if k not in exclude and isinstance(v, (str, int, float, bool, list, type(None)))}


def _sg_has_open_rule(sg: dict) -> bool:
    """Return True if the security group has any inbound rule open to 0.0.0.0/0."""
    for rule in sg.get("inbound_rules", []):
        for cidr in [r.get("CidrIp", "") for r in rule.get("IpRanges", [])]:
            if cidr == "0.0.0.0/0":
                return True
    return False


def _extract_trust_principals(role: dict) -> list[tuple[str, str]]:
    """Extract (node_id, label) pairs from a role's trust policy."""
    principals = []
    trust = role.get("trust_policy", {})
    stmts = trust.get("Statement", [])
    if isinstance(stmts, dict):
        stmts = [stmts]
    for stmt in stmts:
        principal = stmt.get("Principal", {})
        if principal == "*":
            principals.append(("principal:*", "*"))
        elif isinstance(principal, dict):
            aws = principal.get("AWS", [])
            if isinstance(aws, str):
                aws = [aws]
            for arn in aws:
                label = arn.split("/")[-1] if "/" in arn else arn
                principals.append((f"principal:{arn}", label))
    return principals


def _extract_role_from_profile_arn(profile_arn: str) -> str:
    """Extract role name from an instance profile ARN heuristically."""
    # ARN format: arn:aws:iam::account:instance-profile/role-name
    return profile_arn.split("/")[-1] if "/" in profile_arn else profile_arn


def _find_role_node_by_name(G: nx.DiGraph, role_name: str, iam_data: dict) -> str | None:
    """Find a role node ID in the graph by role name."""
    for role in iam_data.get("roles", []):
        if role["resource_name"] == role_name:
            return role["resource_id"]
    return None
