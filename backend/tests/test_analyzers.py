"""
Unit tests for the security analyzers.
Tests all analysis rules using static fixture data.
No AWS credentials or live AWS calls required.
"""

import pytest
import sys
import os

# Add backend to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.analysis.iam_analyzer import (
    check_user_admin_policy,
    check_user_multiple_access_keys,
    check_role_admin_policy,
    check_role_trust_policy_wildcard,
    check_role_inline_wildcard,
    check_policy_wildcard_actions,
    analyze as analyze_iam,
)
from app.analysis.ec2_analyzer import (
    check_sg_unrestricted_ssh,
    check_sg_unrestricted_rdp,
    check_sg_unrestricted_all_traffic,
    check_instance_public_exposure,
    analyze as analyze_ec2,
)
from app.analysis.s3_analyzer import (
    check_public_access_block,
    check_encryption,
    check_versioning,
    check_logging,
    check_bucket_policy_public,
    analyze as analyze_s3,
)
from app.analysis.security_engine import run_analysis, count_by_severity


# ─── Fixtures ──────────────────────────────────────────────────────

def make_user(name="testuser", policies=None, inline=None, keys=None, groups=None):
    return {
        "resource_id": f"UID-{name}",
        "resource_name": name,
        "resource_arn": f"arn:aws:iam::123456789012:user/{name}",
        "attached_policies": policies or [],
        "inline_policies": inline or [],
        "access_keys": keys or [],
        "groups": groups or [],
    }

def make_role(name="testrole", policies=None, inline=None, trust=None):
    return {
        "resource_id": f"RID-{name}",
        "resource_name": name,
        "resource_arn": f"arn:aws:iam::123456789012:role/{name}",
        "attached_policies": policies or [],
        "inline_policies": inline or [],
        "trust_policy": trust or {"Version": "2012-10-17", "Statement": []},
    }

def make_sg(sg_id="sg-123", name="test-sg", inbound=None):
    return {
        "resource_id": sg_id,
        "resource_name": name,
        "resource_arn": f"arn:aws:ec2:us-east-1:123456789012:security-group/{sg_id}",
        "inbound_rules": inbound or [],
    }

def make_bucket(name="test-bucket", pab=None, encryption=None, versioning="Disabled", logging_enabled=False, policy=None):
    return {
        "resource_id": name,
        "resource_name": name,
        "resource_arn": f"arn:aws:s3:::{name}",
        "public_access_block": pab,
        "is_public": pab is None or not all([
            pab.get("BlockPublicAcls"), pab.get("IgnorePublicAcls"),
            pab.get("BlockPublicPolicy"), pab.get("RestrictPublicBuckets"),
        ]),
        "encryption": encryption,
        "versioning_status": versioning,
        "logging_enabled": logging_enabled,
        "bucket_policy": policy,
    }


# ─── IAM Tests ─────────────────────────────────────────────────────

class TestIAMAnalyzer:
    def test_admin_policy_on_user_produces_critical_finding(self):
        user = make_user(policies=[{"PolicyName": "AdministratorAccess", "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}])
        findings = check_user_admin_policy(user)
        assert len(findings) == 1
        assert findings[0]["severity"] == "CRITICAL"
        assert "AdministratorAccess" in findings[0]["title"]

    def test_non_admin_policy_no_finding(self):
        user = make_user(policies=[{"PolicyName": "ReadOnlyAccess", "PolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}])
        findings = check_user_admin_policy(user)
        assert len(findings) == 0

    def test_inline_admin_policy_produces_critical(self):
        inline = [{
            "policy_name": "bad-inline",
            "policy_document": {
                "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
            }
        }]
        user = make_user(inline=inline)
        findings = check_user_admin_policy(user)
        assert len(findings) == 1
        assert findings[0]["severity"] == "CRITICAL"

    def test_multiple_active_keys(self):
        keys = [
            {"access_key_id": "KEY1", "status": "Active"},
            {"access_key_id": "KEY2", "status": "Active"},
        ]
        user = make_user(keys=keys)
        f = check_user_multiple_access_keys(user)
        assert f is not None
        assert f["severity"] == "MEDIUM"

    def test_single_active_key_no_finding(self):
        keys = [{"access_key_id": "KEY1", "status": "Active"}]
        user = make_user(keys=keys)
        f = check_user_multiple_access_keys(user)
        assert f is None

    def test_role_trust_wildcard_principal(self):
        role = make_role(trust={
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"AWS": "*"},
                "Action": "sts:AssumeRole",
            }]
        })
        f = check_role_trust_policy_wildcard(role)
        assert f is not None
        assert f["severity"] == "HIGH"

    def test_role_trust_specific_principal_no_finding(self):
        role = make_role(trust={
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "ec2.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }]
        })
        f = check_role_trust_policy_wildcard(role)
        assert f is None

    def test_role_inline_wildcard_action(self):
        inline = [{
            "policy_name": "wild-inline",
            "policy_document": {
                "Statement": [{"Effect": "Allow", "Action": "iam:*", "Resource": "arn:aws:iam::*"}]
            }
        }]
        role = make_role(inline=inline)
        findings = check_role_inline_wildcard(role)
        assert len(findings) == 1
        assert findings[0]["severity"] == "HIGH"

    def test_customer_policy_admin_access_critical(self):
        policy = {
            "resource_id": "PID-1",
            "resource_name": "DevOpsPolicy",
            "resource_arn": "arn:aws:iam::123456789012:policy/DevOpsPolicy",
            "attachment_count": 2,
            "policy_document": {
                "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
            }
        }
        f = check_policy_wildcard_actions(policy)
        assert f is not None
        assert f["severity"] == "CRITICAL"

    def test_full_iam_analyze_returns_findings(self):
        from app.demo.sample_data import get_all_demo_resources
        resources = get_all_demo_resources()
        findings = analyze_iam(resources["iam"])
        assert len(findings) > 0
        assert all(f["service"] == "IAM" for f in findings)
        severities = {f["severity"] for f in findings}
        assert "CRITICAL" in severities


# ─── EC2 Tests ─────────────────────────────────────────────────────

class TestEC2Analyzer:
    def _open_rule(self, port_from, port_to, protocol="tcp"):
        return {
            "IpProtocol": protocol,
            "FromPort": port_from,
            "ToPort": port_to,
            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            "Ipv6Ranges": [],
        }

    def test_unrestricted_ssh_finding(self):
        sg = make_sg(inbound=[self._open_rule(22, 22)])
        f = check_sg_unrestricted_ssh(sg)
        assert f is not None
        assert f["severity"] == "HIGH"
        assert "SSH" in f["title"]

    def test_restricted_ssh_no_finding(self):
        sg = make_sg(inbound=[{
            "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
            "IpRanges": [{"CidrIp": "10.0.0.0/8"}], "Ipv6Ranges": []
        }])
        f = check_sg_unrestricted_ssh(sg)
        assert f is None

    def test_unrestricted_rdp_finding(self):
        sg = make_sg(inbound=[self._open_rule(3389, 3389)])
        f = check_sg_unrestricted_rdp(sg)
        assert f is not None
        assert "RDP" in f["title"]

    def test_allow_all_traffic_critical(self):
        sg = make_sg(inbound=[{
            "IpProtocol": "-1", "FromPort": -1, "ToPort": -1,
            "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": []
        }])
        f = check_sg_unrestricted_all_traffic(sg)
        assert f is not None
        assert f["severity"] == "CRITICAL"

    def test_public_instance_with_open_sg_finding(self):
        sg = make_sg(inbound=[self._open_rule(22, 22)])
        instance = {
            "resource_id": "i-123",
            "resource_name": "web-server",
            "resource_arn": "arn:aws:ec2:us-east-1:123:instance/i-123",
            "state": "running",
            "public_ip": "1.2.3.4",
            "security_group_ids": ["sg-123"],
        }
        f = check_instance_public_exposure(instance, [sg])
        assert f is not None
        assert f["severity"] == "HIGH"

    def test_private_instance_no_finding(self):
        sg = make_sg(inbound=[self._open_rule(22, 22)])
        instance = {
            "resource_id": "i-456",
            "resource_name": "internal",
            "resource_arn": "",
            "state": "running",
            "public_ip": None,
            "security_group_ids": ["sg-123"],
        }
        f = check_instance_public_exposure(instance, [sg])
        assert f is None

    def test_full_ec2_analyze_returns_findings(self):
        from app.demo.sample_data import get_all_demo_resources
        resources = get_all_demo_resources()
        findings = analyze_ec2(resources["ec2"])
        assert len(findings) > 0
        assert all(f["service"] == "EC2" for f in findings)


# ─── S3 Tests ──────────────────────────────────────────────────────

class TestS3Analyzer:
    def test_no_pab_config_critical(self):
        bucket = make_bucket(pab=None)
        f = check_public_access_block(bucket)
        assert f is not None
        assert f["severity"] == "CRITICAL"

    def test_incomplete_pab_high(self):
        pab = {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": False, "RestrictPublicBuckets": False}
        bucket = make_bucket(pab=pab)
        f = check_public_access_block(bucket)
        assert f is not None
        assert f["severity"] == "HIGH"

    def test_full_pab_no_finding(self):
        pab = {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True}
        bucket = make_bucket(pab=pab)
        f = check_public_access_block(bucket)
        assert f is None

    def test_missing_encryption_high(self):
        pab = {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True}
        bucket = make_bucket(pab=pab, encryption=None)
        f = check_encryption(bucket)
        assert f is not None
        assert f["severity"] == "HIGH"

    def test_with_encryption_no_finding(self):
        pab = {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True}
        bucket = make_bucket(pab=pab, encryption={"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]})
        f = check_encryption(bucket)
        assert f is None

    def test_disabled_versioning_medium(self):
        bucket = make_bucket(versioning="Disabled")
        f = check_versioning(bucket)
        assert f is not None
        assert f["severity"] == "MEDIUM"

    def test_enabled_versioning_no_finding(self):
        bucket = make_bucket(versioning="Enabled")
        f = check_versioning(bucket)
        assert f is None

    def test_missing_logging_low(self):
        bucket = make_bucket(logging_enabled=False)
        f = check_logging(bucket)
        assert f is not None
        assert f["severity"] == "LOW"

    def test_public_bucket_policy_critical(self):
        policy = {
            "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::test-bucket/*",
            }]
        }
        bucket = make_bucket(policy=policy)
        f = check_bucket_policy_public(bucket)
        assert f is not None
        assert f["severity"] == "CRITICAL"

    def test_private_bucket_policy_no_finding(self):
        policy = {
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"AWS": "arn:aws:iam::123456789012:role/my-role"},
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::test-bucket/*",
            }]
        }
        bucket = make_bucket(policy=policy)
        f = check_bucket_policy_public(bucket)
        assert f is None

    def test_full_s3_analyze_returns_findings(self):
        from app.demo.sample_data import get_all_demo_resources
        resources = get_all_demo_resources()
        findings = analyze_s3(resources["s3"])
        assert len(findings) > 0
        assert all(f["service"] == "S3" for f in findings)


# ─── Security Engine Tests ─────────────────────────────────────────

class TestSecurityEngine:
    def test_full_engine_on_demo_data(self):
        from app.demo.sample_data import get_all_demo_resources
        resources = get_all_demo_resources()
        findings = run_analysis(resources)
        counts = count_by_severity(findings)

        assert counts["total"] > 0
        assert counts["critical"] > 0
        assert counts["high"] > 0

        # Verify sort order
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        for i in range(len(findings) - 1):
            assert severity_order[findings[i]["severity"]] <= severity_order[findings[i+1]["severity"]]

    def test_engine_with_empty_resources(self):
        resources = {"iam": {}, "ec2": {}, "s3": {}}
        findings = run_analysis(resources)
        assert findings == []

    def test_all_findings_have_required_fields(self):
        from app.demo.sample_data import get_all_demo_resources
        resources = get_all_demo_resources()
        findings = run_analysis(resources)

        required_fields = ["finding_id", "title", "service", "severity",
                           "resource_id", "resource_name", "description",
                           "evidence", "detected_at"]
        for f in findings:
            for field in required_fields:
                assert field in f, f"Missing field '{field}' in finding: {f.get('title', 'unknown')}"


# ─── Graph Engine Tests ────────────────────────────────────────────

class TestGraphEngine:
    def test_graph_builds_from_demo_data(self):
        from app.demo.sample_data import get_all_demo_resources
        from app.graph.graph_builder import build_graph, graph_to_dict
        from app.analysis.security_engine import run_analysis

        resources = get_all_demo_resources()
        findings = run_analysis(resources)
        G = build_graph(resources, findings)

        assert G.number_of_nodes() > 0
        assert G.number_of_edges() > 0

        graph_dict = graph_to_dict(G)
        assert len(graph_dict["nodes"]) == G.number_of_nodes()
        assert len(graph_dict["edges"]) == G.number_of_edges()

    def test_attack_path_analyzer(self):
        from app.demo.sample_data import get_all_demo_resources
        from app.graph.graph_builder import build_graph
        from app.graph.attack_path_analyzer import find_attack_paths
        from app.analysis.security_engine import run_analysis

        resources = get_all_demo_resources()
        findings = run_analysis(resources)
        G = build_graph(resources, findings)
        paths = find_attack_paths(G)

        # Paths list may be empty or non-empty; validate structure if present
        for path in paths:
            assert "path_id" in path
            assert "title" in path
            assert "risk_level" in path
            assert path["risk_level"] in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
            assert len(path["path_nodes"]) >= 2


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
