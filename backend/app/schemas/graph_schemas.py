from pydantic import BaseModel
from typing import Optional, Any


class GraphNode(BaseModel):
    id: str
    type: str           # node type (iam_user, ec2_instance, etc.)
    label: str
    properties: dict[str, Any] = {}
    risk_level: Optional[str] = None   # CRITICAL/HIGH/MEDIUM/LOW/NONE
    service: str = ""


class GraphEdge(BaseModel):
    id: str
    source: str
    target: str
    relationship: str
    label: str
    evidence: Optional[str] = None
    is_risky: bool = False


class AttackPathResponse(BaseModel):
    path_id: str
    scan_id: str
    title: str
    start_node: str
    end_node: str
    path_nodes: list[str]
    path_edges: list[dict]
    risk_level: str
    description: str
    mitigation: Optional[str] = None

    model_config = {"from_attributes": True}


class GraphResponse(BaseModel):
    nodes: list[GraphNode]
    edges: list[GraphEdge]
    attack_paths: list[AttackPathResponse]
    scan_id: str
