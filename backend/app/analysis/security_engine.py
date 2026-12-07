"""
Security Engine orchestrator.
Coordinates all analyzers and returns a consolidated finding list.
"""

from app.analysis import iam_analyzer, ec2_analyzer, s3_analyzer
from app.utils.logger import get_logger

logger = get_logger(__name__)


def run_analysis(resources: dict) -> list[dict]:
    """
    Run all security analyzers on the collected resource data.

    Args:
        resources: dict with keys 'iam', 'ec2', 's3', each containing
                   the normalized resource collections from the service modules.

    Returns:
        Flat list of finding dicts sorted by severity (Critical first).
    """
    findings = []

    # IAM analysis
    iam_data = resources.get("iam", {})
    if iam_data:
        try:
            findings.extend(iam_analyzer.analyze(iam_data))
        except Exception as exc:
            logger.error("IAM analyzer error: %s", exc)

    # EC2 analysis
    ec2_data = resources.get("ec2", {})
    if ec2_data:
        try:
            findings.extend(ec2_analyzer.analyze(ec2_data))
        except Exception as exc:
            logger.error("EC2 analyzer error: %s", exc)

    # S3 analysis
    s3_data = resources.get("s3", {})
    if s3_data:
        try:
            findings.extend(s3_analyzer.analyze(s3_data))
        except Exception as exc:
            logger.error("S3 analyzer error: %s", exc)

    # Sort: CRITICAL → HIGH → MEDIUM → LOW
    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda f: severity_order.get(f.get("severity", "LOW"), 4))

    logger.info(
        "Security engine complete. Total findings: %d (C:%d H:%d M:%d L:%d)",
        len(findings),
        sum(1 for f in findings if f["severity"] == "CRITICAL"),
        sum(1 for f in findings if f["severity"] == "HIGH"),
        sum(1 for f in findings if f["severity"] == "MEDIUM"),
        sum(1 for f in findings if f["severity"] == "LOW"),
    )
    return findings


def count_by_severity(findings: list[dict]) -> dict:
    """Return a dict with counts per severity level."""
    return {
        "critical": sum(1 for f in findings if f["severity"] == "CRITICAL"),
        "high": sum(1 for f in findings if f["severity"] == "HIGH"),
        "medium": sum(1 for f in findings if f["severity"] == "MEDIUM"),
        "low": sum(1 for f in findings if f["severity"] == "LOW"),
        "total": len(findings),
    }
