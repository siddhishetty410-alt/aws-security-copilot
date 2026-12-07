"""
AWS STS service wrapper.
Retrieves caller identity to identify the connected AWS account.
"""

from botocore.exceptions import BotoCoreError, ClientError
from app.aws.aws_client import get_client
from app.utils.logger import get_logger

logger = get_logger(__name__)


def get_caller_identity() -> dict:
    """
    Call STS GetCallerIdentity and return normalized account information.
    Returns a dict with account_id, arn, user_id, or an error.
    """
    try:
        client = get_client("sts")
        response = client.get_caller_identity()
        result = {
            "account_id": response["Account"],
            "arn": response["Arn"],
            "user_id": response["UserId"],
            "error": None,
        }
        logger.info("STS identity: account=%s arn=%s", result["account_id"], result["arn"])
        return result
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        logger.error("STS ClientError [%s]: %s", code, exc)
        return {"account_id": None, "arn": None, "user_id": None, "error": str(exc)}
    except BotoCoreError as exc:
        logger.error("STS BotoCoreError: %s", exc)
        return {"account_id": None, "arn": None, "user_id": None, "error": str(exc)}
