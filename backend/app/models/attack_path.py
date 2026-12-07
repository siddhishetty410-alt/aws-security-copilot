from sqlalchemy import Column, Integer, String, Text, ForeignKey
from app.database import Base


class AttackPath(Base):
    __tablename__ = "attack_paths"

    id = Column(Integer, primary_key=True, index=True)
    path_id = Column(String, unique=True, nullable=False, index=True)
    scan_id = Column(String, ForeignKey("scans.scan_id"), nullable=False, index=True)
    title = Column(String, nullable=False)
    start_node = Column(String, nullable=False)
    end_node = Column(String, nullable=False)
    path_nodes = Column(Text, nullable=False)      # JSON array
    path_edges = Column(Text, nullable=False)      # JSON array
    risk_level = Column(String, nullable=False)
    description = Column(Text, nullable=False)
    mitigation = Column(Text, nullable=True)
