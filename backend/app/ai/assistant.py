"""
AI Security Assistant orchestrator.
Routes messages to Bedrock when available, otherwise returns demo responses.
All demo responses are clearly labelled.
"""

import re
from app.ai.bedrock_client import get_bedrock_llm, is_bedrock_available
from app.ai.context_retriever import retrieve_context
from app.config import settings
from app.utils.logger import get_logger

logger = get_logger(__name__)

DEMO_LABEL = "\n\n---\n⚠️ **DEMO RESPONSE** – Amazon Bedrock is not configured. This is a pre-written demonstration response. Configure `BEDROCK_ENABLED=true` and valid AWS credentials to enable the live AI assistant."

SYSTEM_PROMPT = """You are AWS Security Copilot, an expert cloud security assistant.
You analyze AWS infrastructure security configurations, identify vulnerabilities, explain risks, and suggest remediations.

IMPORTANT RULES:
- Only reference resources and findings from the CONTEXT section below.
- Do not invent resources, findings, or attack paths that are not in the context.
- If context is empty or insufficient, clearly ask the user to run a scan first.
- When generating Terraform or CLI remediation code, use actual resource names from context.
- Always explain the security risk in plain language.
- Format code blocks with appropriate markdown.
- Be concise but complete.

CONTEXT:
{context}
"""


def answer(
    message: str,
    findings: list[dict],
    resources: dict,
    attack_paths: list[dict],
    conversation_history: list[dict] | None = None,
) -> tuple[str, bool]:
    """
    Generate a response to the user's security question.

    Returns:
        (response_text, is_demo) where is_demo=True when Bedrock is not used.
    """
    context = retrieve_context(message, findings, resources, attack_paths)
    has_data = bool(findings or resources.get("iam") or resources.get("ec2") or resources.get("s3"))

    if not has_data:
        return (
            "I don't have any AWS infrastructure data to analyze yet. "
            "Please click **Start Scan** to run a security scan first, or load demo data to explore the application.",
            False,
        )

    # Try Bedrock first
    if is_bedrock_available():
        try:
            response = _call_bedrock(message, context, conversation_history or [])
            return response, False
        except Exception as exc:
            logger.error("Bedrock call failed: %s", exc)
            # Fall through to demo mode

    # Demo mode fallback
    response = _demo_response(message, findings, resources, attack_paths, context)
    return response + DEMO_LABEL, True


def _call_bedrock(message: str, context: str, history: list[dict]) -> str:
    """Call the Bedrock LLM via LangChain."""
    llm = get_bedrock_llm()
    if not llm:
        raise RuntimeError("Bedrock LLM unavailable.")

    # Build history string
    history_str = ""
    for msg in history[-6:]:  # Last 3 turns
        role = "Human" if msg.get("role") == "user" else "Assistant"
        history_str += f"{role}: {msg.get('content', '')}\n"

    prompt = SYSTEM_PROMPT.format(context=context)
    full_prompt = f"{prompt}\n{history_str}\nHuman: {message}\nAssistant:"

    result = llm.invoke(full_prompt)
    return result.strip() if isinstance(result, str) else str(result)


def _demo_response(
    message: str,
    findings: list[dict],
    resources: dict,
    attack_paths: list[dict],
    context: str,
) -> str:
    """
    Return a pre-written expert response based on keyword matching.
    Used when Bedrock is not configured. All responses are factually grounded in the context.
    """
    msg_lower = message.lower()

    # Count findings by severity
    critical = [f for f in findings if f["severity"] == "CRITICAL"]
    high = [f for f in findings if f["severity"] == "HIGH"]
    iam_findings = [f for f in findings if f["service"] == "IAM"]
    s3_findings = [f for f in findings if f["service"] == "S3"]
    ec2_findings = [f for f in findings if f["service"] == "EC2"]

    # ── Greeting / general overview ──────────────────────────────
    if any(kw in msg_lower for kw in ["hello", "hi", "help", "what can", "capabilities"]):
        return (
            "👋 I'm **AWS Security Copilot**, your AI-powered cloud security assistant.\n\n"
            "I can help you:\n"
            "- 🔍 **Analyze** your AWS infrastructure for security misconfigurations\n"
            "- ⚠️ **Explain** security findings and their risks\n"
            "- 🗺️ **Identify** potential attack paths in your environment\n"
            "- 🔧 **Generate** Terraform and AWS CLI remediation code\n"
            "- 📋 **Summarize** your security posture\n\n"
            "Try asking:\n"
            "- \"Summarize my security findings\"\n"
            "- \"Which IAM policies have wildcard permissions?\"\n"
            "- \"Are my S3 buckets publicly accessible?\"\n"
            "- \"Generate Terraform to fix the public S3 bucket\""
        )

    # ── Overall infrastructure summary ───────────────────────────
    if any(kw in msg_lower for kw in ["analyze", "summary", "overview", "infrastructure", "summarize", "findings"]):
        iam = resources.get("iam", {})
        ec2 = resources.get("ec2", {})
        s3 = resources.get("s3", {})

        critical_items = "\n".join(f"  - {f['title']} ({f['resource_name']})" for f in critical[:3])
        high_items = "\n".join(f"  - {f['title']} ({f['resource_name']})" for f in high[:3])

        return (
            f"## AWS Security Analysis Summary\n\n"
            f"**Infrastructure Inventory:**\n"
            f"- IAM Users: {len(iam.get('users', []))}\n"
            f"- IAM Roles: {len(iam.get('roles', []))}\n"
            f"- EC2 Instances: {len(ec2.get('instances', []))}\n"
            f"- S3 Buckets: {len(s3.get('buckets', []))}\n\n"
            f"**Security Findings:** {len(findings)} total\n"
            f"- 🔴 Critical: {len(critical)}\n"
            f"- 🟠 High: {len(high)}\n"
            f"- 🟡 Medium: {sum(1 for f in findings if f['severity'] == 'MEDIUM')}\n"
            f"- 🟢 Low: {sum(1 for f in findings if f['severity'] == 'LOW')}\n\n"
            + (f"**Critical Issues Requiring Immediate Attention:**\n{critical_items}\n\n" if critical_items else "")
            + (f"**High Priority Issues:**\n{high_items}\n\n" if high_items else "")
            + f"**Recommendation:** Address all Critical and High findings before deploying to production. "
              f"Use the Remediation Center to generate fix code for each finding."
        )

    # ── IAM-specific questions ────────────────────────────────────
    if any(kw in msg_lower for kw in ["iam", "permission", "policy", "wildcard", "admin", "role", "user"]):
        iam = resources.get("iam", {})
        admin_users = [u for u in iam.get("users", [])
                       if any(p.get("PolicyName") == "AdministratorAccess"
                              for p in u.get("attached_policies", []))]
        wildcard_findings = [f for f in iam_findings
                             if "wildcard" in f["title"].lower() or "admin" in f["title"].lower()]

        response = f"## IAM Security Analysis\n\n"
        response += f"**IAM Resources:** {len(iam.get('users', []))} users, {len(iam.get('roles', []))} roles, {len(iam.get('policies', []))} customer-managed policies\n\n"
        response += f"**IAM Findings:** {len(iam_findings)} total\n\n"

        if admin_users:
            response += f"**⚠️ Users with AdministratorAccess:**\n"
            for u in admin_users:
                response += f"- `{u['resource_name']}` – This user has full AWS access.\n"
            response += "\n"

        if wildcard_findings:
            response += f"**🔴 Wildcard / Admin Policy Findings:**\n"
            for f in wildcard_findings[:5]:
                response += f"- [{f['severity']}] {f['title']} – `{f['resource_name']}`\n"
            response += "\n"

        response += (
            "**Recommended Actions:**\n"
            "1. Remove AdministratorAccess from human users. Use IAM Identity Center with permission sets instead.\n"
            "2. Replace wildcard action policies with scoped least-privilege policies.\n"
            "3. Use IAM Access Analyzer to generate policies from actual access activity.\n"
            "4. Enable MFA for all human IAM users."
        )
        return response

    # ── S3-specific questions ─────────────────────────────────────
    if any(kw in msg_lower for kw in ["s3", "bucket", "storage", "public", "encryption", "versioning"]):
        s3 = resources.get("s3", {})
        public_buckets = [b for b in s3.get("buckets", []) if b.get("is_public")]
        unencrypted = [b for b in s3.get("buckets", []) if not b.get("encryption")]

        response = f"## S3 Security Analysis\n\n"
        response += f"**Total Buckets:** {len(s3.get('buckets', []))}\n"
        response += f"**Public Buckets:** {len(public_buckets)} ⚠️\n"
        response += f"**Unencrypted Buckets:** {len(unencrypted)}\n\n"

        if public_buckets:
            response += "**🔴 Publicly Accessible Buckets:**\n"
            for b in public_buckets:
                response += f"- `{b['resource_name']}` – Public access block is not fully enabled.\n"
            response += "\n"

        if unencrypted:
            response += "**🟠 Buckets Without Encryption:**\n"
            for b in unencrypted:
                response += f"- `{b['resource_name']}` – No default SSE configuration.\n"
            response += "\n"

        response += (
            "**Recommended Actions:**\n"
            "1. Enable all four S3 Block Public Access settings at the account level.\n"
            "2. Enable SSE-S3 or SSE-KMS default encryption on all buckets.\n"
            "3. Enable versioning for critical data buckets.\n"
            "4. Remove public-read ACLs and use pre-signed URLs for temporary access."
        )
        return response

    # ── EC2-specific questions ────────────────────────────────────
    if any(kw in msg_lower for kw in ["ec2", "instance", "server", "security group", "ssh", "rdp", "port"]):
        ec2 = resources.get("ec2", {})
        public_instances = [i for i in ec2.get("instances", []) if i.get("public_ip")]
        open_sgs = [sg for sg in ec2.get("security_groups", [])
                    if any(
                        any(r.get("CidrIp") == "0.0.0.0/0" for r in rule.get("IpRanges", []))
                        for rule in sg.get("inbound_rules", [])
                    )]

        response = f"## EC2 Security Analysis\n\n"
        response += f"**Instances:** {len(ec2.get('instances', []))} total, {len(public_instances)} with public IPs\n"
        response += f"**Security Groups with Open Rules:** {len(open_sgs)}\n\n"

        if open_sgs:
            response += "**⚠️ Security Groups Allowing Unrestricted Access:**\n"
            for sg in open_sgs[:5]:
                response += f"- `{sg['resource_name']}` ({sg['resource_id']})\n"
            response += "\n"

        response += (
            "**Recommended Actions:**\n"
            "1. Remove 0.0.0.0/0 inbound rules for SSH (22) and RDP (3389).\n"
            "2. Use AWS Systems Manager Session Manager instead of direct SSH.\n"
            "3. Move database instances to private subnets.\n"
            "4. Implement Security Hub and GuardDuty for ongoing monitoring."
        )
        return response

    # ── Attack paths ─────────────────────────────────────────────
    if any(kw in msg_lower for kw in ["attack", "path", "risk chain", "privilege escalation"]):
        if not attack_paths:
            return "No attack paths have been identified in the current scan. This may mean the graph has no high-risk chains, or a scan has not been completed yet."

        response = f"## Potential Attack Paths\n\n"
        response += f"**{len(attack_paths)} potential risk paths identified.**\n\n"

        for path in attack_paths[:3]:
            response += f"### [{path['risk_level']}] {path['title']}\n"
            response += f"{path['description'][:300]}\n"
            response += f"**Mitigation:** {path.get('mitigation', 'Review permissions along this path.')}\n\n"

        response += (
            "⚠️ These are potential risk paths based on configuration analysis. "
            "Exploitability depends on additional runtime conditions. "
            "Review each path and apply the suggested mitigations."
        )
        return response

    # ── Terraform remediation ─────────────────────────────────────
    if any(kw in msg_lower for kw in ["terraform", "fix", "remediat", "generate code"]):
        return (
            "To generate Terraform remediation code for a specific finding:\n\n"
            "1. Navigate to the **Security Findings** page\n"
            "2. Click on a finding to open its details\n"
            "3. Click **Generate Remediation** to open the Remediation Center\n"
            "4. The Remediation Center will show Terraform HCL and AWS CLI commands\n\n"
            "You can also ask me to generate code for a specific issue. For example:\n"
            "- \"Generate Terraform to block public access on the demo-public-data-bucket\"\n"
            "- \"Give me the AWS CLI command to enable S3 encryption\""
        )

    # ── Generic Terraform for S3 ──────────────────────────────────
    if "terraform" in msg_lower and ("s3" in msg_lower or "bucket" in msg_lower):
        s3 = resources.get("s3", {})
        public_buckets = [b for b in s3.get("buckets", []) if b.get("is_public")]
        bucket_name = public_buckets[0]["resource_name"] if public_buckets else "your-bucket-name"

        return (
            f"## Terraform: Block Public Access on S3 Bucket\n\n"
            f"```hcl\n"
            f'resource "aws_s3_bucket_public_access_block" "fix_{bucket_name.replace("-", "_")}" {{\n'
            f'  bucket = "{bucket_name}"\n\n'
            f"  block_public_acls       = true\n"
            f"  block_public_policy     = true\n"
            f"  ignore_public_acls      = true\n"
            f"  restrict_public_buckets = true\n"
            f"}}\n```\n\n"
            f"**Review before applying.** This will block all public access to `{bucket_name}`.\n"
            f"Verify no applications depend on public bucket access before applying."
        )

    # ── Default response ──────────────────────────────────────────
    if findings:
        top_finding = findings[0]  # Already sorted by severity
        return (
            f"Based on your current scan, I found **{len(findings)} security findings**.\n\n"
            f"**Most Critical Finding:**\n"
            f"🔴 **{top_finding['title']}**\n"
            f"Resource: `{top_finding['resource_name']}`\n"
            f"Severity: {top_finding['severity']}\n\n"
            f"{top_finding['description']}\n\n"
            f"**Risk:** {top_finding.get('risk_explanation', '')}\n\n"
            f"**Recommended Fix:** {top_finding.get('remediation', 'See the Remediation Center for details.')}\n\n"
            f"Ask me about specific services (IAM, EC2, S3), attack paths, or remediation to dive deeper."
        )

    return (
        "I'm ready to analyze your AWS security posture. "
        "Please run a scan first, then ask me about:\n"
        "- Security findings and risks\n"
        "- IAM permissions analysis\n"
        "- S3 bucket security\n"
        "- EC2 exposure analysis\n"
        "- Attack path identification\n"
        "- Remediation recommendations"
    )
