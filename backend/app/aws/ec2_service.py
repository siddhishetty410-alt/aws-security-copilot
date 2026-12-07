"""
AWS EC2 service wrapper.
Collects instances, security groups, and VPC information.
All operations are read-only.
"""

from botocore.exceptions import BotoCoreError, ClientError
from app.aws.aws_client import get_client
from app.config import settings
from app.utils.logger import get_logger

logger = get_logger(__name__)


def get_instances() -> list[dict]:
    """Return all EC2 instances across all reservations."""
    client = get_client("ec2")
    instances = []
    try:
        paginator = client.get_paginator("describe_instances")
        for page in paginator.paginate():
            for reservation in page.get("Reservations", []):
                for inst in reservation.get("Instances", []):
                    # Extract the Name tag if present
                    name = next(
                        (t["Value"] for t in inst.get("Tags", []) if t["Key"] == "Name"),
                        inst["InstanceId"],
                    )

                    # Security group associations
                    sg_ids = [sg["GroupId"] for sg in inst.get("SecurityGroups", [])]
                    sg_names = [sg["GroupName"] for sg in inst.get("SecurityGroups", [])]

                    # IAM instance profile
                    iam_profile = inst.get("IamInstanceProfile", {})

                    instances.append({
                        "resource_id": inst["InstanceId"],
                        "resource_name": name,
                        "resource_type": "EC2_INSTANCE",
                        "resource_arn": f"arn:aws:ec2:{settings.aws_region}:unknown:instance/{inst['InstanceId']}",
                        "service": "EC2",
                        "region": settings.aws_region,
                        "state": inst.get("State", {}).get("Name", "unknown"),
                        "instance_type": inst.get("InstanceType", ""),
                        "public_ip": inst.get("PublicIpAddress"),
                        "private_ip": inst.get("PrivateIpAddress"),
                        "public_dns": inst.get("PublicDnsName"),
                        "vpc_id": inst.get("VpcId"),
                        "subnet_id": inst.get("SubnetId"),
                        "availability_zone": inst.get("Placement", {}).get("AvailabilityZone"),
                        "security_group_ids": sg_ids,
                        "security_group_names": sg_names,
                        "iam_profile_arn": iam_profile.get("Arn"),
                        "iam_profile_id": iam_profile.get("Id"),
                        "launch_time": inst.get("LaunchTime", "").isoformat()
                        if hasattr(inst.get("LaunchTime", ""), "isoformat") else str(inst.get("LaunchTime", "")),
                        "platform": inst.get("Platform", "linux"),
                        "tags": inst.get("Tags", []),
                        "raw_data": inst,
                    })
        logger.info("Collected %d EC2 instances.", len(instances))
    except (BotoCoreError, ClientError) as exc:
        logger.error("Error collecting EC2 instances: %s", exc)
    return instances


def get_security_groups() -> list[dict]:
    """Return all EC2 security groups with inbound and outbound rules."""
    client = get_client("ec2")
    security_groups = []
    try:
        paginator = client.get_paginator("describe_security_groups")
        for page in paginator.paginate():
            for sg in page.get("SecurityGroups", []):
                security_groups.append({
                    "resource_id": sg["GroupId"],
                    "resource_name": sg.get("GroupName", sg["GroupId"]),
                    "resource_type": "SECURITY_GROUP",
                    "resource_arn": f"arn:aws:ec2:{settings.aws_region}:unknown:security-group/{sg['GroupId']}",
                    "service": "EC2",
                    "region": settings.aws_region,
                    "description": sg.get("Description", ""),
                    "vpc_id": sg.get("VpcId"),
                    "inbound_rules": sg.get("IpPermissions", []),
                    "outbound_rules": sg.get("IpPermissionsEgress", []),
                    "tags": sg.get("Tags", []),
                    "raw_data": sg,
                })
        logger.info("Collected %d security groups.", len(security_groups))
    except (BotoCoreError, ClientError) as exc:
        logger.error("Error collecting security groups: %s", exc)
    return security_groups


def collect_all() -> dict:
    """Collect all EC2 resources."""
    return {
        "instances": get_instances(),
        "security_groups": get_security_groups(),
    }
