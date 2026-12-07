"""
AWS resource info API routes.
"""

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.scan import Scan
from app.models.resource import Resource
from app.config import settings
from app.utils.helpers import safe_json_loads
from app.utils.logger import get_logger

logger = get_logger(__name__)
router = APIRouter(prefix="/api/aws", tags=["aws"])


def _get_latest_scan_id(db: Session) -> str | None:
    scan = db.query(Scan).filter(Scan.status == "completed").order_by(Scan.started_at.desc()).first()
    return scan.scan_id if scan else None


@router.get("/account")
def get_account_info(db: Session = Depends(get_db)):
    """Return AWS account information from the most recent scan."""
    from app.routes.scan_routes import get_scan_cache
    cache = get_scan_cache()

    scan = db.query(Scan).filter(Scan.status == "completed").order_by(Scan.started_at.desc()).first()
    if scan:
        cached = cache.get(scan.scan_id, {})
        return {
            "account_id": scan.account_id,
            "account_arn": scan.account_arn,
            "region": scan.region or settings.aws_region,
            "mode": scan.mode,
            "last_scan": scan.completed_at.isoformat() if scan.completed_at else None,
            "connected": True,
        }

    if settings.is_demo_mode:
        from app.demo.sample_data import DEMO_ACCOUNT
        return {**DEMO_ACCOUNT, "connected": False, "last_scan": None}

    return {
        "account_id": None,
        "account_arn": None,
        "region": settings.aws_region,
        "mode": settings.app_mode,
        "connected": False,
        "last_scan": None,
    }


@router.get("/resources")
def get_all_resources(
    scan_id: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    """Return all resources from the latest (or specified) scan."""
    sid = scan_id or _get_latest_scan_id(db)
    if not sid:
        return {"resources": [], "total": 0}
    resources = db.query(Resource).filter(Resource.scan_id == sid).all()
    return {
        "resources": [
            {
                "resource_id": r.resource_id,
                "resource_name": r.resource_name,
                "resource_type": r.resource_type,
                "resource_arn": r.resource_arn,
                "service": r.service,
                "region": r.region,
                "data": safe_json_loads(r.raw_data, {}),
            }
            for r in resources
        ],
        "total": len(resources),
    }


@router.get("/iam")
def get_iam_resources(
    scan_id: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    """Return IAM resources from the scan cache."""
    from app.routes.scan_routes import get_scan_cache
    cache = get_scan_cache()
    sid = scan_id or (list(cache.keys())[-1] if cache else None)
    if not sid or sid not in cache:
        return {"users": [], "roles": [], "groups": [], "policies": []}
    return cache[sid].get("resources", {}).get("iam", {})


@router.get("/ec2")
def get_ec2_resources(
    scan_id: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    """Return EC2 resources from the scan cache."""
    from app.routes.scan_routes import get_scan_cache
    cache = get_scan_cache()
    sid = scan_id or (list(cache.keys())[-1] if cache else None)
    if not sid or sid not in cache:
        return {"instances": [], "security_groups": []}
    return cache[sid].get("resources", {}).get("ec2", {})


@router.get("/s3")
def get_s3_resources(
    scan_id: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    """Return S3 resources from the scan cache."""
    from app.routes.scan_routes import get_scan_cache
    cache = get_scan_cache()
    sid = scan_id or (list(cache.keys())[-1] if cache else None)
    if not sid or sid not in cache:
        return {"buckets": []}
    return cache[sid].get("resources", {}).get("s3", {})
