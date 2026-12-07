"""
Security Findings API routes.
"""

import json
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.finding import Finding
from app.schemas.finding_schemas import FindingResponse, FindingsListResponse
from app.utils.helpers import safe_json_loads
from app.utils.logger import get_logger

logger = get_logger(__name__)
router = APIRouter(prefix="/api/findings", tags=["findings"])


def _finding_to_response(f: Finding) -> FindingResponse:
    return FindingResponse(
        finding_id=f.finding_id,
        scan_id=f.scan_id,
        title=f.title,
        service=f.service,
        severity=f.severity,
        resource_id=f.resource_id,
        resource_name=f.resource_name,
        resource_arn=f.resource_arn,
        description=f.description,
        evidence=safe_json_loads(f.evidence, {}),
        risk_explanation=f.risk_explanation,
        remediation=f.remediation,
        detected_at=f.detected_at,
    )


@router.get("", response_model=FindingsListResponse)
def list_findings(
    scan_id: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    service: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    """
    Return security findings.
    Optionally filter by scan_id, severity, or service.
    If no scan_id is given, returns findings from the most recent completed scan.
    """
    query = db.query(Finding)

    if scan_id:
        query = query.filter(Finding.scan_id == scan_id)
    else:
        # Find most recent completed scan
        from app.models.scan import Scan
        latest = db.query(Scan).filter(Scan.status == "completed").order_by(Scan.started_at.desc()).first()
        if latest:
            query = query.filter(Finding.scan_id == latest.scan_id)
        else:
            return FindingsListResponse(findings=[], total=0, critical=0, high=0, medium=0, low=0)

    if severity:
        query = query.filter(Finding.severity == severity.upper())
    if service:
        query = query.filter(Finding.service == service.upper())

    findings = query.order_by(Finding.severity).all()
    responses = [_finding_to_response(f) for f in findings]

    return FindingsListResponse(
        findings=responses,
        total=len(responses),
        critical=sum(1 for f in responses if f.severity == "CRITICAL"),
        high=sum(1 for f in responses if f.severity == "HIGH"),
        medium=sum(1 for f in responses if f.severity == "MEDIUM"),
        low=sum(1 for f in responses if f.severity == "LOW"),
    )


@router.get("/{finding_id}", response_model=FindingResponse)
def get_finding(finding_id: str, db: Session = Depends(get_db)):
    """Return a single finding by ID."""
    f = db.query(Finding).filter(Finding.finding_id == finding_id).first()
    if not f:
        raise HTTPException(status_code=404, detail="Finding not found.")
    return _finding_to_response(f)
