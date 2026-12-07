"""
Remediation API routes.
Generates Terraform and CLI code for security findings.
Code is returned for review only - never executed.
"""

from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.finding import Finding
from app.models.remediation import Remediation
from app.schemas.remediation_schemas import RemediationRequest, RemediationResponse
from app.remediation.terraform_generator import generate as generate_terraform
from app.remediation.cli_generator import generate as generate_cli
from app.utils.helpers import generate_id, safe_json_loads
from app.utils.logger import get_logger

logger = get_logger(__name__)
router = APIRouter(prefix="/api/remediation", tags=["remediation"])


@router.post("/generate", response_model=RemediationResponse)
def generate_remediation(request: RemediationRequest, db: Session = Depends(get_db)):
    """
    Generate Terraform and AWS CLI remediation for a security finding.
    Returns reviewable code only. Never executes anything.
    """
    finding = db.query(Finding).filter(Finding.finding_id == request.finding_id).first()
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found.")

    # Build finding dict for generators
    finding_dict = {
        "finding_id": finding.finding_id,
        "title": finding.title,
        "service": finding.service,
        "severity": finding.severity,
        "resource_id": finding.resource_id,
        "resource_name": finding.resource_name,
        "resource_arn": finding.resource_arn,
        "description": finding.description,
        "evidence": safe_json_loads(finding.evidence, {}),
        "risk_explanation": finding.risk_explanation,
        "remediation": finding.remediation,
    }

    terraform_code = generate_terraform(finding_dict)
    cli_commands = generate_cli(finding_dict)

    explanation = (
        f"This remediation addresses the finding: **{finding.title}**\n\n"
        f"{finding.description}\n\n"
        f"**Risk:** {finding.risk_explanation or 'Review the finding description for risk details.'}"
    )
    expected_improvement = finding.remediation or "Applying this remediation will address the identified security misconfiguration."
    verification_steps = (
        "After applying the remediation:\n"
        "1. Re-run a security scan to verify the finding is resolved.\n"
        "2. Review CloudTrail logs to confirm the configuration change.\n"
        "3. Test application functionality to ensure no disruption."
    )

    # Store in DB
    remediation_id = generate_id("REM")
    rem = Remediation(
        remediation_id=remediation_id,
        finding_id=finding.finding_id,
        scan_id=finding.scan_id,
        terraform_code=terraform_code,
        cli_commands=cli_commands,
        explanation=explanation,
        expected_improvement=expected_improvement,
        verification_steps=verification_steps,
        created_at=datetime.now(timezone.utc),
    )
    db.add(rem)
    db.commit()

    return RemediationResponse(
        remediation_id=remediation_id,
        finding_id=finding.finding_id,
        scan_id=finding.scan_id,
        finding_title=finding.title,
        resource_name=finding.resource_name,
        severity=finding.severity,
        terraform_code=terraform_code,
        cli_commands=cli_commands,
        explanation=explanation,
        expected_improvement=expected_improvement,
        verification_steps=verification_steps,
        created_at=rem.created_at,
    )


@router.get("/{finding_id}")
def get_remediation(finding_id: str, db: Session = Depends(get_db)):
    """Return previously generated remediation for a finding."""
    rem = (
        db.query(Remediation)
        .filter(Remediation.finding_id == finding_id)
        .order_by(Remediation.created_at.desc())
        .first()
    )
    if not rem:
        raise HTTPException(status_code=404, detail="No remediation generated for this finding yet.")

    finding = db.query(Finding).filter(Finding.finding_id == finding_id).first()
    return RemediationResponse(
        remediation_id=rem.remediation_id,
        finding_id=rem.finding_id,
        scan_id=rem.scan_id,
        finding_title=finding.title if finding else "Unknown",
        resource_name=finding.resource_name if finding else "Unknown",
        severity=finding.severity if finding else "Unknown",
        terraform_code=rem.terraform_code,
        cli_commands=rem.cli_commands,
        explanation=rem.explanation,
        expected_improvement=rem.expected_improvement,
        verification_steps=rem.verification_steps,
        created_at=rem.created_at,
    )
