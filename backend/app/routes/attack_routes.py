"""
Attack Path and Graph API routes.
"""

import json
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.attack_path import AttackPath
from app.schemas.graph_schemas import AttackPathResponse, GraphResponse, GraphNode, GraphEdge
from app.utils.helpers import safe_json_loads
from app.utils.logger import get_logger

logger = get_logger(__name__)
router = APIRouter(prefix="/api", tags=["graph"])


def _path_to_response(p: AttackPath) -> AttackPathResponse:
    return AttackPathResponse(
        path_id=p.path_id,
        scan_id=p.scan_id,
        title=p.title,
        start_node=p.start_node,
        end_node=p.end_node,
        path_nodes=safe_json_loads(p.path_nodes, []),
        path_edges=safe_json_loads(p.path_edges, []),
        risk_level=p.risk_level,
        description=p.description,
        mitigation=p.mitigation,
    )


@router.get("/attack-paths")
def list_attack_paths(
    scan_id: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    """Return all attack paths, optionally filtered by scan_id."""
    query = db.query(AttackPath)
    if scan_id:
        query = query.filter(AttackPath.scan_id == scan_id)
    else:
        from app.models.scan import Scan
        latest = db.query(Scan).filter(Scan.status == "completed").order_by(Scan.started_at.desc()).first()
        if latest:
            query = query.filter(AttackPath.scan_id == latest.scan_id)
        else:
            return {"attack_paths": [], "total": 0}

    paths = query.all()
    return {"attack_paths": [_path_to_response(p).model_dump() for p in paths], "total": len(paths)}


@router.get("/attack-paths/{path_id}")
def get_attack_path(path_id: str, db: Session = Depends(get_db)):
    """Return a single attack path by ID."""
    p = db.query(AttackPath).filter(AttackPath.path_id == path_id).first()
    if not p:
        raise HTTPException(status_code=404, detail="Attack path not found.")
    return _path_to_response(p).model_dump()


@router.get("/graph")
def get_graph(scan_id: str | None = Query(default=None)):
    """
    Return the full graph (nodes + edges + attack paths) for visualization.
    Uses in-memory cache from the most recent scan.
    """
    from app.routes.scan_routes import get_scan_cache
    cache = get_scan_cache()

    # Find most recent cached scan
    target_scan_id = scan_id
    if not target_scan_id and cache:
        target_scan_id = list(cache.keys())[-1]

    if not target_scan_id or target_scan_id not in cache:
        # Return empty graph if no scan has been run
        return GraphResponse(nodes=[], edges=[], attack_paths=[], scan_id="none").model_dump()

    cached = cache[target_scan_id]
    graph_data = cached.get("graph", {"nodes": [], "edges": []})
    attack_paths = cached.get("attack_paths", [])

    nodes = [GraphNode(**n) for n in graph_data.get("nodes", [])]
    edges = [GraphEdge(**e) for e in graph_data.get("edges", [])]
    path_responses = []
    for p in attack_paths:
        path_responses.append(AttackPathResponse(
            path_id=p["path_id"],
            scan_id=target_scan_id,
            title=p["title"],
            start_node=p["start_node"],
            end_node=p["end_node"],
            path_nodes=p["path_nodes"],
            path_edges=p["path_edges"],
            risk_level=p["risk_level"],
            description=p["description"],
            mitigation=p.get("mitigation"),
        ))

    return GraphResponse(
        nodes=nodes,
        edges=edges,
        attack_paths=path_responses,
        scan_id=target_scan_id,
    ).model_dump()
