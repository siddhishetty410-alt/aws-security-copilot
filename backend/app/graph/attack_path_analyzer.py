"""
Attack Path Analyzer.
Identifies potential risk chains in the AWS resource graph using NetworkX traversal.
"""

import networkx as nx
from app.utils.helpers import generate_id
from app.utils.logger import get_logger

logger = get_logger(__name__)

# Node types considered as entry points (attacker-reachable)
ENTRY_NODE_TYPES = {"iam_user", "ec2_instance", "security_group"}

# Node types considered as sensitive targets
TARGET_NODE_TYPES = {"s3_bucket", "iam_role"}

# Nodes are high-value targets if they have CRITICAL or HIGH risk
HIGH_VALUE_RISK_LEVELS = {"CRITICAL", "HIGH"}


def find_attack_paths(G: nx.DiGraph, max_paths: int = 20) -> list[dict]:
    """
    Identify potential attack paths in the graph.

    Strategy:
    1. Find entry nodes: publicly exposed EC2 instances or nodes with HIGH/CRITICAL risk.
    2. Find target nodes: S3 buckets or IAM roles with HIGH/CRITICAL risk.
    3. Find simple paths between entries and targets (max length 6 to keep it tractable).
    4. Score and return the top paths.

    Returns a list of attack path dicts.
    """
    paths = []

    # Identify entry nodes
    entry_nodes = [
        n for n, attrs in G.nodes(data=True)
        if attrs.get("type") in ENTRY_NODE_TYPES
        and attrs.get("risk_level") in HIGH_VALUE_RISK_LEVELS
    ]

    # Identify target nodes
    target_nodes = [
        n for n, attrs in G.nodes(data=True)
        if (attrs.get("type") in TARGET_NODE_TYPES
            or attrs.get("risk_level") in HIGH_VALUE_RISK_LEVELS)
        and n not in entry_nodes
    ]

    logger.info(
        "Attack path analysis: %d entry nodes, %d target nodes.",
        len(entry_nodes), len(target_nodes)
    )

    seen_paths: set[tuple] = set()

    for source in entry_nodes:
        for target in target_nodes:
            if source == target:
                continue
            try:
                # Limit path length to avoid exponential traversal
                for path in nx.all_simple_paths(G, source=source, target=target, cutoff=5):
                    path_key = tuple(path)
                    if path_key in seen_paths:
                        continue
                    seen_paths.add(path_key)

                    path_dict = _build_path_dict(G, path)
                    if path_dict:
                        paths.append(path_dict)
                    if len(paths) >= max_paths * 3:
                        break
            except (nx.NetworkXError, nx.NodeNotFound):
                continue

    # Sort by risk score descending, return top N
    paths.sort(key=lambda p: _risk_score(p["risk_level"]), reverse=True)
    result = paths[:max_paths]
    logger.info("Attack path analysis complete. %d paths identified.", len(result))
    return result


def _build_path_dict(G: nx.DiGraph, path: list) -> dict | None:
    """Build an attack path dict from a node list."""
    if len(path) < 2:
        return None

    # Collect edge data
    edges = []
    max_risk = 0
    has_risky_edge = False

    for i in range(len(path) - 1):
        u, v = path[i], path[i + 1]
        edge_data = G.edges[u, v] if G.has_edge(u, v) else {}
        edges.append({
            "source": str(u),
            "target": str(v),
            "relationship": edge_data.get("relationship", ""),
            "label": edge_data.get("label", ""),
            "evidence": edge_data.get("evidence", ""),
            "is_risky": edge_data.get("is_risky", False),
        })
        if edge_data.get("is_risky"):
            has_risky_edge = True

    # Determine path risk level
    node_risks = [
        G.nodes[n].get("risk_level", "NONE")
        for n in path
    ]
    edge_risks = [1 for e in edges if e["is_risky"]]

    if "CRITICAL" in node_risks:
        risk_level = "CRITICAL"
    elif "HIGH" in node_risks or has_risky_edge:
        risk_level = "HIGH"
    elif "MEDIUM" in node_risks:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    source_node = G.nodes[path[0]]
    end_node = G.nodes[path[-1]]

    title = _generate_path_title(path, G)
    description = _generate_path_description(path, edges, G)

    return {
        "path_id": generate_id("PATH"),
        "title": title,
        "start_node": str(path[0]),
        "end_node": str(path[-1]),
        "path_nodes": [str(n) for n in path],
        "path_edges": edges,
        "risk_level": risk_level,
        "description": description,
        "mitigation": _generate_mitigation(risk_level, path, G),
    }


def _generate_path_title(path: list, G: nx.DiGraph) -> str:
    start_attrs = G.nodes[path[0]]
    end_attrs = G.nodes[path[-1]]
    start_label = start_attrs.get("label", str(path[0]))
    end_label = end_attrs.get("label", str(path[-1]))
    start_type = start_attrs.get("type", "").replace("_", " ").title()
    end_type = end_attrs.get("type", "").replace("_", " ").title()
    return f"{start_type} '{start_label}' → {end_type} '{end_label}'"


def _generate_path_description(path: list, edges: list[dict], G: nx.DiGraph) -> str:
    steps = []
    for i, node_id in enumerate(path):
        attrs = G.nodes[node_id]
        label = attrs.get("label", str(node_id))
        node_type = attrs.get("type", "").replace("_", " ")
        risk = attrs.get("risk_level", "NONE")
        risk_str = f" [{risk}]" if risk != "NONE" else ""
        steps.append(f"{i + 1}. {node_type.title()} '{label}'{risk_str}")
    path_str = "\n".join(steps)
    edge_str = " → ".join(e["label"] for e in edges if e.get("label"))
    return f"Potential risk path ({len(path)} nodes):\n{path_str}\nRelationships: {edge_str}"


def _generate_mitigation(risk_level: str, path: list, G: nx.DiGraph) -> str:
    suggestions = [
        "Review the IAM permissions along this path and apply least privilege.",
        "Verify that all role assumption conditions are appropriately restricted.",
        "Ensure no public exposure exists for resources in this path.",
        "Enable CloudTrail logging to monitor activity along this path.",
    ]
    if risk_level in ("CRITICAL", "HIGH"):
        suggestions.insert(0, "Treat this path as a priority remediation target.")
    return " ".join(suggestions)


def _risk_score(risk_level: str) -> int:
    return {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 0}.get(risk_level, 0)
