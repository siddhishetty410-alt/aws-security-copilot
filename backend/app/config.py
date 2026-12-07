"""
Application configuration loaded from environment variables.
Uses pydantic-settings for type-safe, validated configuration.
"""

from pydantic_settings import BaseSettings
from pydantic import field_validator
from typing import List
import os


class Settings(BaseSettings):
    """All application settings with defaults for local development."""

    # Application
    app_env: str = "development"
    app_host: str = "0.0.0.0"
    app_port: int = 8000
    cors_origins: str = "http://localhost:5173,http://localhost:3000"

    # Mode: 'demo' or 'live'
    app_mode: str = "demo"

    # AWS
    aws_region: str = "us-east-1"
    aws_profile: str | None = None

    # Amazon Bedrock
    bedrock_enabled: bool = False
    bedrock_region: str = "us-east-1"
    bedrock_model_id: str = "anthropic.claude-3-sonnet-20240229-v1:0"
    bedrock_max_tokens: int = 2048

    # Database
    database_url: str = "sqlite:///./aws_security_copilot.db"

    # Logging
    log_level: str = "INFO"

    @property
    def cors_origins_list(self) -> List[str]:
        """Return CORS origins as a list."""
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def is_demo_mode(self) -> bool:
        return self.app_mode.lower() == "demo"

    @property
    def is_live_mode(self) -> bool:
        return self.app_mode.lower() == "live"

    model_config = {"env_file": ".env", "env_file_encoding": "utf-8", "extra": "ignore"}


# Single shared instance – import this everywhere.
settings = Settings()
