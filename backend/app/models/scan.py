from sqlalchemy import Column, Integer, String, DateTime, Boolean
from sqlalchemy.sql import func
from app.database import Base


class Scan(Base):
    __tablename__ = "scans"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(String, unique=True, nullable=False, index=True)
    mode = Column(String, nullable=False)          # 'demo' or 'live'
    status = Column(String, nullable=False)        # 'running', 'completed', 'failed'
    started_at = Column(DateTime, default=func.now())
    completed_at = Column(DateTime, nullable=True)
    account_id = Column(String, nullable=True)
    account_arn = Column(String, nullable=True)
    region = Column(String, nullable=True)
    resource_count = Column(Integer, default=0)
    finding_count = Column(Integer, default=0)
    critical_count = Column(Integer, default=0)
    high_count = Column(Integer, default=0)
    medium_count = Column(Integer, default=0)
    low_count = Column(Integer, default=0)
    error_message = Column(String, nullable=True)
