"""General utility helpers."""

import uuid
import json
from datetime import datetime


def generate_id(prefix: str = "") -> str:
    """Generate a unique ID with an optional prefix."""
    uid = str(uuid.uuid4()).replace("-", "")[:16]
    return f"{prefix}-{uid}" if prefix else uid


def now_iso() -> str:
    """Return current UTC time as ISO 8601 string."""
    return datetime.utcnow().isoformat() + "Z"


def safe_json_loads(text: str, default=None):
    """Parse JSON without raising. Returns default on failure."""
    try:
        return json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return default


def safe_json_dumps(obj, default="{}") -> str:
    """Serialize to JSON string without raising."""
    try:
        return json.dumps(obj, default=str)
    except (TypeError, ValueError):
        return default


def truncate(text: str, max_len: int = 200) -> str:
    """Truncate a string to max_len characters."""
    if not text:
        return ""
    return text if len(text) <= max_len else text[:max_len] + "..."
