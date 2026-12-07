from sqlalchemy import Column, Integer, String, DateTime, Text, ForeignKey
from sqlalchemy.sql import func
from app.database import Base


class Finding(Base):
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, index=True)
    finding_id = Column(String, unique=True, nullable=False, index=True)
    scan_id = Column(String, ForeignKey("scans.scan_id"), nullable=False, index=True)
    title = Column(String, nullable=False)
    service = Column(String, nullable=False)      # 'IAM', 'EC2', 'S3'
    severity = Column(String, nullable=False)     # 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'
    resource_id = Column(String, nullable=False)
    resource_name = Column(String, nullable=False)
    resource_arn = Column(String, nullable=True)
    description = Column(Text, nullable=False)
    evidence = Column(Text, nullable=False)        # JSON string
    risk_explanation = Column(Text, nullable=True)
    remediation = Column(Text, nullable=True)
    detected_at = Column(DateTime, default=func.now())
