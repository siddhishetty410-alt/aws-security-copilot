from pydantic import BaseModel, Field
from typing import Optional
from datetime import datetime


class ChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=2000)
    session_id: str
    scan_id: Optional[str] = None


class ChatMessage(BaseModel):
    role: str               # 'user' or 'assistant'
    content: str
    is_demo: bool = False
    created_at: Optional[datetime] = None


class ChatResponse(BaseModel):
    response: str
    session_id: str
    is_demo: bool
    scan_id: Optional[str] = None


class ConversationHistory(BaseModel):
    session_id: str
    messages: list[ChatMessage]
