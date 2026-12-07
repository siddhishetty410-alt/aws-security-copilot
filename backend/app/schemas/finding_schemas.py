from pydantic import BaseModel
from typing import Optional, Any
from datetime import datetime


class FindingResponse(BaseModel):
    finding_id: str
    scan_id: str
    title: str
    service: str
    severity: str
    resource_id: str
    resource_name: str
    resource_arn: Optional[str] = None
    description: str
    evidence: Any          # dict parsed from JSON
    risk_explanation: Optional[str] = None
    remediation: Optional[str] = None
    detected_at: datetime

    model_config = {"from_attributes": True}


class FindingsListResponse(BaseModel):
    findings: list[FindingResponse]
    total: int
    critical: int
    high: int
    medium: int
    low: int
