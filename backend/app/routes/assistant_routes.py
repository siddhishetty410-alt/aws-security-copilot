"""
AI Assistant API routes.
"""

from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.conversation import Conversation
from app.schemas.assistant_schemas import ChatRequest, ChatResponse, ConversationHistory, ChatMessage
from app.ai.assistant import answer
from app.utils.logger import get_logger

logger = get_logger(__name__)
router = APIRouter(prefix="/api/assistant", tags=["assistant"])


def _get_current_scan_data(scan_id: str | None, db: Session) -> tuple[list, dict, list]:
    """
    Load findings, resources, and attack paths for the assistant context.
    Returns (findings, resources, attack_paths).
    """
    from app.routes.scan_routes import get_scan_cache
    cache = get_scan_cache()

    # Try to get from in-memory cache (fastest)
    target_id = scan_id
    if not target_id and cache:
        target_id = list(cache.keys())[-1]

    if target_id and target_id in cache:
        cached = cache[target_id]
        return (
            cached.get("findings", []),
            cached.get("resources", {}),
            cached.get("attack_paths", []),
        )

    return [], {}, []


def _get_conversation_history(session_id: str, db: Session) -> list[dict]:
    messages = (
        db.query(Conversation)
        .filter(Conversation.session_id == session_id)
        .order_by(Conversation.created_at.asc())
        .limit(10)
        .all()
    )
    return [{"role": m.role, "content": m.content} for m in messages]


@router.post("/chat", response_model=ChatResponse)
def chat(request: ChatRequest, db: Session = Depends(get_db)):
    """Send a message to the AI security assistant."""
    findings, resources, attack_paths = _get_current_scan_data(request.scan_id, db)
    history = _get_conversation_history(request.session_id, db)

    # Store user message
    db.add(Conversation(
        session_id=request.session_id,
        scan_id=request.scan_id,
        role="user",
        content=request.message,
        is_demo=False,
        created_at=datetime.now(timezone.utc),
    ))
    db.commit()

    # Generate response
    response_text, is_demo = answer(
        message=request.message,
        findings=findings,
        resources=resources,
        attack_paths=attack_paths,
        conversation_history=history,
    )

    # Store assistant response
    db.add(Conversation(
        session_id=request.session_id,
        scan_id=request.scan_id,
        role="assistant",
        content=response_text,
        is_demo=is_demo,
        created_at=datetime.now(timezone.utc),
    ))
    db.commit()

    return ChatResponse(
        response=response_text,
        session_id=request.session_id,
        is_demo=is_demo,
        scan_id=request.scan_id,
    )


@router.get("/history/{session_id}", response_model=ConversationHistory)
def get_history(session_id: str, db: Session = Depends(get_db)):
    """Return conversation history for a session."""
    messages = (
        db.query(Conversation)
        .filter(Conversation.session_id == session_id)
        .order_by(Conversation.created_at.asc())
        .all()
    )
    return ConversationHistory(
        session_id=session_id,
        messages=[
            ChatMessage(
                role=m.role,
                content=m.content,
                is_demo=m.is_demo,
                created_at=m.created_at,
            )
            for m in messages
        ],
    )
