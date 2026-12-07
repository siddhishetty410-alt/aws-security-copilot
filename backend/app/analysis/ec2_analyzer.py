"""
EC2 Security Analyzer.
Checks security group rules and instance exposure indicators.
"""

from datetime import datetime, timezone
from app.utils.helpers import generate_id
from app.utils.logger import get_logger

logger = get_logger(__name__)

CRITICAL = "CRITICAL"
HIGH = "HIGH"
MEDIUM = "MEDIUM"
LOW = "LOW"

# Ports that are considered sensitive when exposed to the internet
SENSITIVE_PORTS = {
    22: "SSH",
    3389: "RDP",
    3306: "MySQL",
    5432: "PostgreSQL",
    1433: "MSSQL",
    27017: "MongoDB",
    6379: "Redis",
    9200: "Elasticsearch",
    8080: "HTTP-alt",
    8443: "HTTPS-alt",
}


def _make_finding(title, service, severity, resource_id, resource_name, resource_arn,
                  description, evidence, risk_explanation, remediation) -> dict:
    return {
        "finding_id": generate_id("FND"),
        "title": title,
        "service": service,
        "severity": severity,
        "resource_id": resource_id,
        "resource_name": resource_name,
        "resource_arn": resource_arn or "",
        "description": description,
        "evidence": evidence,
        "risk_explanation": risk_explanation,
        "remediation": remediation,
        "detected_at": datetime.now(timezone.utc).isoformat(),
    }


def _rule_allows_all_traffic(rule: dict) -> bool:
    """Return True if the rule allows all traffic from 0.0.0.0/0 or ::/0."""
    cidr_ranges = [r.get("CidrIp", "") for r in rule.get("IpRanges", [])]
    ipv6_ranges = [r.get("CidrIpv6", "") for r in rule.get("Ipv6Ranges", [])]
    all_cidrs = cidr_ranges + ipv6_ranges
    return "0.0.0.0/0" in all_cidrs or "::/0" in all_cidrs


def _rule_port_range(rule: dict) -> tuple[int, int]:
    """Return (from_port, to_port) for a rule, defaulting to (-1, -1) for all traffic."""
    return rule.get("FromPort", -1), rule.get("ToPort", -1)


def check_sg_unrestricted_ssh(sg: dict) -> dict | None:
    """Detect security groups allowing SSH (port 22) from 0.0.0.0/0."""
    for rule in sg.get("inbound_rules", []):
        if not _rule_allows_all_traffic(rule):
            continue
        from_port, to_port = _rule_port_range(rule)
        # Protocol -1 = all; check if port 22 is in range
        if from_port == -1 or (from_port <= 22 <= to_port):
            return _make_finding(
                title="Security Group Allows Unrestricted SSH Access",
                service="EC2",
                severity=HIGH,
                resource_id=sg["resource_id"],
                resource_name=sg["resource_name"],
                resource_arn=sg.get("resource_arn", ""),
                description=(
                    f"Security group '{sg['resource_name']}' allows inbound SSH (port 22) "
                    "from any IP address (0.0.0.0/0 or ::/0)."
                ),
                evidence={"rule": rule, "port": 22},
                risk_explanation=(
                    "Unrestricted SSH access exposes instances to brute-force and credential "
                    "stuffing attacks from the entire internet."
                ),
                remediation=(
                    "Restrict SSH access to specific known IP addresses or CIDR ranges. "
                    "Consider using AWS Systems Manager Session Manager instead of SSH."
                ),
            )
    return None


def check_sg_unrestricted_rdp(sg: dict) -> dict | None:
    """Detect security groups allowing RDP (port 3389) from 0.0.0.0/0."""
    for rule in sg.get("inbound_rules", []):
        if not _rule_allows_all_traffic(rule):
            continue
        from_port, to_port = _rule_port_range(rule)
        if from_port == -1 or (from_port <= 3389 <= to_port):
            return _make_finding(
                title="Security Group Allows Unrestricted RDP Access",
                service="EC2",
                severity=HIGH,
                resource_id=sg["resource_id"],
                resource_name=sg["resource_name"],
                resource_arn=sg.get("resource_arn", ""),
                description=(
                    f"Security group '{sg['resource_name']}' allows inbound RDP (port 3389) "
                    "from any IP address."
                ),
                evidence={"rule": rule, "port": 3389},
                risk_explanation=(
                    "Unrestricted RDP access is one of the most exploited attack vectors "
                    "for ransomware and unauthorized access to Windows instances."
                ),
                remediation=(
                    "Restrict RDP access to specific known IP ranges. "
                    "Use a VPN or bastion host for remote management."
                ),
            )
    return None


def check_sg_unrestricted_all_traffic(sg: dict) -> dict | None:
    """Detect security groups allowing all inbound traffic from 0.0.0.0/0."""
    for rule in sg.get("inbound_rules", []):
        from_port, to_port = _rule_port_range(rule)
        protocol = rule.get("IpProtocol", "")
        if protocol == "-1" and _rule_allows_all_traffic(rule):
            return _make_finding(
                title="Security Group Allows All Inbound Traffic",
                service="EC2",
                severity=CRITICAL,
                resource_id=sg["resource_id"],
                resource_name=sg["resource_name"],
                resource_arn=sg.get("resource_arn", ""),
                description=(
                    f"Security group '{sg['resource_name']}' allows all inbound traffic "
                    "on all ports from any IP address."
                ),
                evidence={"rule": rule},
                risk_explanation=(
                    "This configuration provides no network-level access control and exposes "
                    "all ports and protocols of associated instances to the internet."
                ),
                remediation=(
                    "Define specific inbound rules for only the ports and protocols required. "
                    "Remove the Allow All rule."
                ),
            )
    return None


def check_sg_sensitive_port_exposed(sg: dict) -> list[dict]:
    """Detect security groups that expose database or admin ports to 0.0.0.0/0."""
    findings = []
    for rule in sg.get("inbound_rules", []):
        if not _rule_allows_all_traffic(rule):
            continue
        from_port, to_port = _rule_port_range(rule)
        for port, service_name in SENSITIVE_PORTS.items():
            if port in (22, 3389):
                continue  # Already covered by dedicated checks
            if from_port == -1 or (from_port <= port <= to_port):
                findings.append(_make_finding(
                    title=f"Security Group Exposes {service_name} Port to Internet",
                    service="EC2",
                    severity=HIGH,
                    resource_id=sg["resource_id"],
                    resource_name=sg["resource_name"],
                    resource_arn=sg.get("resource_arn", ""),
                    description=(
                        f"Security group '{sg['resource_name']}' allows inbound access on "
                        f"port {port} ({service_name}) from any IP address."
                    ),
                    evidence={"rule": rule, "port": port, "service": service_name},
                    risk_explanation=(
                        f"Exposing {service_name} directly to the internet allows "
                        "unauthenticated access attempts from anywhere."
                    ),
                    remediation=(
                        f"Restrict port {port} access to specific trusted IP ranges or "
                        "place the resource in a private subnet behind a load balancer."
                    ),
                ))
    return findings


def check_instance_public_exposure(instance: dict, security_groups: list[dict]) -> dict | None:
    """Detect running instances with a public IP and an associated permissive security group."""
    if instance.get("state") != "running":
        return None
    if not instance.get("public_ip"):
        return None

    # Check if any associated SG has an open inbound rule
    sg_id_to_sg = {sg["resource_id"]: sg for sg in security_groups}
    risky_sgs = []
    for sg_id in instance.get("security_group_ids", []):
        sg = sg_id_to_sg.get(sg_id)
        if not sg:
            continue
        for rule in sg.get("inbound_rules", []):
            if _rule_allows_all_traffic(rule):
                risky_sgs.append(sg["resource_name"])
                break

    if risky_sgs:
        return _make_finding(
            title="EC2 Instance Publicly Exposed with Permissive Security Group",
            service="EC2",
            severity=HIGH,
            resource_id=instance["resource_id"],
            resource_name=instance["resource_name"],
            resource_arn=instance.get("resource_arn", ""),
            description=(
                f"EC2 instance '{instance['resource_name']}' ({instance['resource_id']}) "
                f"has a public IP address ({instance['public_ip']}) and is associated with "
                f"security group(s) that allow unrestricted inbound access: {', '.join(risky_sgs)}."
            ),
            evidence={
                "public_ip": instance["public_ip"],
                "risky_security_groups": risky_sgs,
            },
            risk_explanation=(
                "A publicly accessible instance with permissive security group rules is "
                "directly reachable from the internet on the exposed ports."
            ),
            remediation=(
                "Restrict security group rules to specific IP ranges. "
                "Move the instance to a private subnet and use a load balancer "
                "or NAT gateway for external access."
            ),
        )
    return None


# ─── Orchestrator ────────────────────────────────────────────────

def analyze(ec2_data: dict) -> list[dict]:
    """Run all EC2 security checks. Returns a flat list of findings."""
    findings = []
    security_groups = ec2_data.get("security_groups", [])

    for sg in security_groups:
        f = check_sg_unrestricted_ssh(sg)
        if f:
            findings.append(f)
        f = check_sg_unrestricted_rdp(sg)
        if f:
            findings.append(f)
        f = check_sg_unrestricted_all_traffic(sg)
        if f:
            findings.append(f)
        findings.extend(check_sg_sensitive_port_exposed(sg))

    for instance in ec2_data.get("instances", []):
        f = check_instance_public_exposure(instance, security_groups)
        if f:
            findings.append(f)

    logger.info("EC2 analysis complete. %d findings.", len(findings))
    return findings
