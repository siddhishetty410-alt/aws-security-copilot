"""
Scan API routes.
Handles scan initiation, status, and history.
"""

import json
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.scan import Scan
from app.models.finding import Finding
from app.models.resource import Resource
from app.models.attack_path import AttackPath
from app.schemas.scan_schemas import ScanRequest, ScanSummary, ScanListResponse
from app.analysis.security_engine import run_analysis, count_by_severity
from app.graph.graph_builder import build_graph
from app.graph.attack_path_analyzer import find_attack_paths
from app.config import settings
from app.utils.helpers import generate_id, safe_json_dumps
from app.utils.logger import get_logger

logger = get_logger(__name__)
router = APIRouter(prefix="/api/scan", tags=["scan"])

# In-memory store for the current scan session (last scan data, keyed by scan_id)
_scan_cache: dict = {}


def get_scan_cache() -> dict:
    return _scan_cache


@router.post("", response_model=ScanSummary)
async def trigger_scan(request: ScanRequest, db: Session = Depends(get_db)):
    """
    Trigger a new security scan.
    Mode 'demo' uses sample data. Mode 'live' connects to AWS.
    """
    scan_id = generate_id("SCAN")
    mode = request.mode

    # Create scan record
    scan = Scan(
        scan_id=scan_id,
        mode=mode,
        status="running",
        started_at=datetime.now(timezone.utc),
        region=request.region or settings.aws_region,
    )
    db.add(scan)
    db.commit()

    try:
        # ── Collect resources ───────────────────────────────────────
        if mode == "demo":
            from app.demo.sample_data import get_all_demo_resources, DEMO_ACCOUNT
            resources = get_all_demo_resources()
            scan.account_id = DEMO_ACCOUNT["account_id"]
            scan.account_arn = DEMO_ACCOUNT["arn"]
        else:
            # Live AWS mode
            from app.aws import iam_service, ec2_service, s3_service, sts_service
            account_info = sts_service.get_caller_identity()
            if account_info.get("error"):
                raise HTTPException(status_code=400, detail=f"AWS connection failed: {account_info['error']}")
            scan.account_id = account_info.get("account_id")
            scan.account_arn = account_info.get("arn")

            resources = {
                "iam": iam_service.collect_all(),
                "ec2": ec2_service.collect_all(),
                "s3": s3_service.collect_all(),
            }

        # ── Store resources ─────────────────────────────────────────
        all_resources = []
        for service_key, service_data in resources.items():
            for category, items in service_data.items():
                for item in items:
                    r = Resource(
                        resource_id=item.get("resource_id", generate_id()),
                        scan_id=scan_id,
                        resource_type=item.get("resource_type", "UNKNOWN"),
                        resource_name=item.get("resource_name", ""),
                        resource_arn=item.get("resource_arn"),
                        region=item.get("region"),
                        service=item.get("service", service_key.upper()),
                        raw_data=safe_json_dumps(item),
                    )
                    db.add(r)
                    all_resources.append(item)

        # ── Run security analysis ───────────────────────────────────
        findings = run_analysis(resources)
        for f in findings:
            finding = Finding(
                finding_id=f["finding_id"],
                scan_id=scan_id,
                title=f["title"],
                service=f["service"],
                severity=f["severity"],
                resource_id=f["resource_id"],
                resource_name=f["resource_name"],
                resource_arn=f.get("resource_arn", ""),
                description=f["description"],
                evidence=safe_json_dumps(f.get("evidence", {})),
                risk_explanation=f.get("risk_explanation", ""),
                remediation=f.get("remediation", ""),
                detected_at=datetime.now(timezone.utc),
            )
            db.add(finding)

        # ── Build graph and find attack paths ───────────────────────
        G = build_graph(resources, findings)
        attack_paths = find_attack_paths(G)
        for p in attack_paths:
            ap = AttackPath(
                path_id=p["path_id"],
                scan_id=scan_id,
                title=p["title"],
                start_node=p["start_node"],
                end_node=p["end_node"],
                path_nodes=safe_json_dumps(p["path_nodes"]),
                path_edges=safe_json_dumps(p["path_edges"]),
                risk_level=p["risk_level"],
                description=p["description"],
                mitigation=p.get("mitigation", ""),
            )
            db.add(ap)

        # ── Update scan record ──────────────────────────────────────
        counts = count_by_severity(findings)
        scan.status = "completed"
        scan.completed_at = datetime.now(timezone.utc)
        scan.resource_count = len(all_resources)
        scan.finding_count = counts["total"]
        scan.critical_count = counts["critical"]
        scan.high_count = counts["high"]
        scan.medium_count = counts["medium"]
        scan.low_count = counts["low"]
        db.commit()

        # ── Cache for in-memory fast access ────────────────────────
        from app.graph.graph_builder import graph_to_dict
        _scan_cache[scan_id] = {
            "resources": resources,
            "findings": findings,
            "attack_paths": attack_paths,
            "graph": graph_to_dict(G),
            "mode": mode,
            "account_id": scan.account_id,
            "account_arn": scan.account_arn,
        }
        # Keep only last 5 scans in memory
        while len(_scan_cache) > 5:
            oldest_key = next(iter(_scan_cache))
            del _scan_cache[oldest_key]

        logger.info("Scan %s complete: %d resources, %d findings.", scan_id, len(all_resources), len(findings))

    except HTTPException:
        raise
    except Exception as exc:
        logger.error("Scan %s failed: %s", scan_id, exc)
        scan.status = "failed"
        scan.error_message = str(exc)
        db.commit()
        raise HTTPException(status_code=500, detail=f"Scan failed: {str(exc)}")

    return ScanSummary.model_validate(scan)


@router.get("", response_model=ScanListResponse)
def list_scans(db: Session = Depends(get_db)):
    """Return all scan history records."""
    scans = db.query(Scan).order_by(Scan.started_at.desc()).all()
    return ScanListResponse(scans=[ScanSummary.model_validate(s) for s in scans], total=len(scans))


@router.get("/latest")
def get_latest_scan(db: Session = Depends(get_db)):
    """Return the most recent completed scan."""
    scan = db.query(Scan).filter(Scan.status == "completed").order_by(Scan.started_at.desc()).first()
    if not scan:
        return {"scan_id": None, "message": "No completed scans found."}
    return ScanSummary.model_validate(scan)


@router.get("/{scan_id}", response_model=ScanSummary)
def get_scan(scan_id: str, db: Session = Depends(get_db)):
    """Return a single scan by ID."""
    scan = db.query(Scan).filter(Scan.scan_id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return ScanSummary.model_validate(scan)
