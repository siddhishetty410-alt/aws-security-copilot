"""
Amazon Bedrock client wrapper.
Wraps the LangChain Bedrock integration with availability detection.
"""

from app.config import settings
from app.utils.logger import get_logger

logger = get_logger(__name__)


def get_bedrock_llm():
    """
    Return a LangChain Bedrock LLM if Bedrock is configured and available.
    Returns None if unavailable, so callers can fall back to demo mode.
    """
    if not settings.bedrock_enabled:
        logger.info("Bedrock is disabled via BEDROCK_ENABLED=false.")
        return None

    try:
        from langchain_aws import BedrockLLM
        import boto3

        bedrock_client = boto3.client(
            "bedrock-runtime",
            region_name=settings.bedrock_region,
        )

        llm = BedrockLLM(
            client=bedrock_client,
            model_id=settings.bedrock_model_id,
            model_kwargs={
                "max_tokens_to_sample": settings.bedrock_max_tokens,
                "temperature": 0.3,
                "top_p": 0.9,
            },
        )
        logger.info("Bedrock LLM initialized: model=%s", settings.bedrock_model_id)
        return llm

    except ImportError as exc:
        logger.warning("langchain-aws not installed: %s", exc)
        return None
    except Exception as exc:
        logger.warning("Bedrock initialization failed: %s", exc)
        return None


def is_bedrock_available() -> bool:
    """Quick check: returns True only if Bedrock is enabled and importable."""
    if not settings.bedrock_enabled:
        return False
    try:
        import langchain_aws  # noqa: F401
        import boto3
        client = boto3.client("bedrock-runtime", region_name=settings.bedrock_region)
        # We don't actually call the API here — just verify the client can be constructed.
        return True
    except Exception:
        return False
