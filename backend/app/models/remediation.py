from sqlalchemy import Column, Integer, String, Text, DateTime, ForeignKey
from sqlalchemy.sql import func
from app.database import Base


class Remediation(Base):
    __tablename__ = "remediations"

    id = Column(Integer, primary_key=True, index=True)
    remediation_id = Column(String, unique=True, nullable=False, index=True)
    finding_id = Column(String, ForeignKey("findings.finding_id"), nullable=False)
    scan_id = Column(String, ForeignKey("scans.scan_id"), nullable=False)
    terraform_code = Column(Text, nullable=True)
    cli_commands = Column(Text, nullable=True)
    explanation = Column(Text, nullable=True)
    expected_improvement = Column(Text, nullable=True)
    verification_steps = Column(Text, nullable=True)
    created_at = Column(DateTime, default=func.now())
