from pydantic import BaseModel
from typing import Optional
from datetime import datetime


class RemediationRequest(BaseModel):
    finding_id: str
    scan_id: str


class RemediationResponse(BaseModel):
    remediation_id: str
    finding_id: str
    scan_id: str
    finding_title: str
    resource_name: str
    severity: str
    terraform_code: Optional[str] = None
    cli_commands: Optional[str] = None
    explanation: Optional[str] = None
    expected_improvement: Optional[str] = None
    verification_steps: Optional[str] = None
    created_at: Optional[datetime] = None

    model_config = {"from_attributes": True}
