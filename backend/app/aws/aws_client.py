"""
AWS client factory.
Creates boto3 clients using the standard credential chain.
Never accepts or stores credentials directly.
"""

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from app.config import settings
from app.utils.logger import get_logger

logger = get_logger(__name__)

# Boto3 retry configuration
_RETRY_CONFIG = Config(
    retries={"max_attempts": 3, "mode": "adaptive"},
    connect_timeout=10,
    read_timeout=30,
)


def get_session() -> boto3.Session:
    """
    Return a boto3 Session.
    Uses AWS_PROFILE if set, otherwise relies on the default credential chain:
    environment variables → ~/.aws/credentials → IAM instance profile.
    """
    if settings.aws_profile:
        logger.debug("Using AWS profile: %s", settings.aws_profile)
        return boto3.Session(profile_name=settings.aws_profile, region_name=settings.aws_region)
    return boto3.Session(region_name=settings.aws_region)


def get_client(service: str, region: str | None = None):
    """
    Return a boto3 client for the given service.
    Region defaults to settings.aws_region.
    """
    session = get_session()
    return session.client(
        service,
        region_name=region or settings.aws_region,
        config=_RETRY_CONFIG,
    )


def test_connection() -> dict:
    """
    Attempt a lightweight AWS API call to verify credentials.
    Returns a dict with 'connected' bool and optional 'error' string.
    """
    try:
        client = get_client("sts")
        identity = client.get_caller_identity()
        return {
            "connected": True,
            "account_id": identity["Account"],
            "arn": identity["Arn"],
            "user_id": identity["UserId"],
        }
    except (BotoCoreError, ClientError) as exc:
        logger.warning("AWS connection test failed: %s", exc)
        return {"connected": False, "error": str(exc)}
