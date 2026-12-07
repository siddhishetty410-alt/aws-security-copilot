from sqlalchemy import Column, Integer, String, Text, ForeignKey
from app.database import Base


class Resource(Base):
    __tablename__ = "resources"

    id = Column(Integer, primary_key=True, index=True)
    resource_id = Column(String, nullable=False, index=True)
    scan_id = Column(String, ForeignKey("scans.scan_id"), nullable=False, index=True)
    resource_type = Column(String, nullable=False)
    resource_name = Column(String, nullable=False)
    resource_arn = Column(String, nullable=True)
    region = Column(String, nullable=True)
    service = Column(String, nullable=False)
    raw_data = Column(Text, nullable=False)        # JSON
