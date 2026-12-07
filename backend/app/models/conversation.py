from sqlalchemy import Column, Integer, String, Text, Boolean, DateTime, ForeignKey
from sqlalchemy.sql import func
from app.database import Base


class Conversation(Base):
    __tablename__ = "conversations"

    id = Column(Integer, primary_key=True, index=True)
    session_id = Column(String, nullable=False, index=True)
    scan_id = Column(String, nullable=True)
    role = Column(String, nullable=False)          # 'user' or 'assistant'
    content = Column(Text, nullable=False)
    is_demo = Column(Boolean, default=False)
    created_at = Column(DateTime, default=func.now())
