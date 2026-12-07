from pydantic import BaseModel, Field
from typing import Optional
from datetime import datetime


class ScanRequest(BaseModel):
    mode: str = Field(default="demo", pattern="^(demo|live)$")
    region: Optional[str] = None


class ScanSummary(BaseModel):
    scan_id: str
    mode: str
    status: str
    started_at: datetime
    completed_at: Optional[datetime] = None
    account_id: Optional[str] = None
    region: Optional[str] = None
    resource_count: int = 0
    finding_count: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    error_message: Optional[str] = None

    model_config = {"from_attributes": True}


class ScanListResponse(BaseModel):
    scans: list[ScanSummary]
    total: int
