"""
AWS Security Copilot – FastAPI application entry point.
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager
import logging

from app.config import settings
from app.database import init_db
from app.utils.logger import get_logger

logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize database on startup."""
    logger.info("AWS Security Copilot starting up...")
    logger.info("Mode: %s | Region: %s", settings.app_mode.upper(), settings.aws_region)
    logger.info("Bedrock enabled: %s", settings.bedrock_enabled)
    init_db()
    yield
    logger.info("AWS Security Copilot shutting down.")


app = FastAPI(
    title="AWS Security Copilot",
    description="AI-Powered Cloud Security Analysis and Remediation Platform",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/api/docs",
    redoc_url="/api/redoc",
    openapi_url="/api/openapi.json",
)

# CORS – allow the React frontend to communicate with the backend
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── Register routers ─────────────────────────────────────────────
from app.routes.aws_routes import router as aws_router
from app.routes.scan_routes import router as scan_router
from app.routes.findings_routes import router as findings_router
from app.routes.attack_routes import router as attack_router
from app.routes.assistant_routes import router as assistant_router
from app.routes.remediation_routes import router as remediation_router

app.include_router(aws_router)
app.include_router(scan_router)
app.include_router(findings_router)
app.include_router(attack_router)
app.include_router(assistant_router)
app.include_router(remediation_router)


# ── Health and status endpoints ─────────────────────────────────
@app.get("/api/health", tags=["system"])
def health():
    return {"status": "healthy", "service": "aws-security-copilot"}


@app.get("/api/status", tags=["system"])
def status():
    from app.ai.bedrock_client import is_bedrock_available
    return {
        "status": "running",
        "mode": settings.app_mode,
        "region": settings.aws_region,
        "bedrock_enabled": settings.bedrock_enabled,
        "bedrock_available": is_bedrock_available(),
        "version": "1.0.0",
    }
