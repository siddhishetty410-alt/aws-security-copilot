# AWS Security Copilot – Requirements Specification

## 1. Project Objectives

AWS Security Copilot is an AI-powered cloud security analysis and remediation platform that helps engineers identify, understand, and remediate security misconfigurations in AWS environments. It combines traditional rule-based security checks with AI-powered explanations and graph-based attack path analysis.

## 2. Functional Requirements

### 2.1 AWS Resource Discovery

FR-001: The system SHALL connect to AWS using Boto3 and retrieve IAM users, groups, roles, and policies.
FR-002: The system SHALL retrieve EC2 instance configurations, security groups, VPC associations, and IAM instance profiles.
FR-003: The system SHALL retrieve S3 bucket configurations including public access settings, encryption, versioning, and bucket policies.
FR-004: The system SHALL use AWS STS GetCallerIdentity to identify the connected account, identity ARN, and user ID.
FR-005: The system SHALL support pagination for all AWS API calls that return paginated results.
FR-006: The system SHALL handle AWS API permission errors gracefully without crashing.
FR-007: The system SHALL never hardcode AWS access keys or secret keys anywhere in the codebase.

### 2.2 Security Analysis Engine

FR-008: The system SHALL analyze IAM policies and detect overly broad permissions including wildcard actions and wildcard resources.
FR-009: The system SHALL detect IAM users and roles with administrator-level access.
FR-010: The system SHALL detect risky IAM role trust policies that allow unrestricted assumption.
FR-011: The system SHALL analyze EC2 security groups and detect rules that allow unrestricted inbound access (0.0.0.0/0).
FR-012: The system SHALL detect EC2 instances with public IP addresses associated with permissive security groups.
FR-013: The system SHALL detect S3 buckets with public access block disabled.
FR-014: The system SHALL detect S3 buckets missing server-side encryption.
FR-015: The system SHALL detect S3 buckets missing versioning.
FR-016: The system SHALL classify every finding with one of four severity levels: Critical, High, Medium, Low.
FR-017: The system SHALL assign each finding a unique ID, title, affected resource, description, evidence, and remediation recommendation.
FR-018: The system SHALL record the detection timestamp for every finding.

### 2.3 Graph-Based Attack Path Analysis

FR-019: The system SHALL build a directed graph of AWS resource relationships using NetworkX.
FR-020: Graph nodes SHALL represent: IAM Users, IAM Roles, IAM Policies, EC2 Instances, S3 Buckets, Security Groups, AWS Accounts.
FR-021: Graph edges SHALL represent: policy attachments, role assumptions, EC2-to-role associations, EC2-to-security-group associations, and policy-to-resource grants.
FR-022: The system SHALL identify potential attack paths by traversing the graph from low-privilege resources toward sensitive targets.
FR-023: Every identified path SHALL include a starting node, intermediate nodes, target node, edge relationships, risk level, and recommended mitigation.
FR-024: The system SHALL distinguish between confirmed configuration findings and potential risk paths.
FR-025: The graph engine SHALL NOT claim a path is exploitable without supporting configuration evidence.

### 2.4 AI-Powered Security Assistant

FR-026: The system SHALL provide a natural-language chat interface powered by Amazon Bedrock and LangChain.
FR-027: The assistant SHALL answer questions about collected AWS resource configurations.
FR-028: The assistant SHALL reference actual security findings in its responses.
FR-029: The assistant SHALL reference actual graph-based attack paths in its responses.
FR-030: The assistant SHALL generate Terraform remediation code when asked.
FR-031: The assistant SHALL generate AWS CLI remediation commands when asked.
FR-032: The assistant SHALL clearly indicate when responding from demo data versus live AWS data.
FR-033: The assistant SHALL fall back to deterministic demo responses when Amazon Bedrock is unavailable and SHALL clearly label these responses as demo mode.
FR-034: The assistant SHALL NOT invent resources, findings, or attack paths that do not exist in the collected data.

### 2.5 Remediation Generator

FR-035: The system SHALL generate Terraform HCL configurations for identified security findings.
FR-036: The system SHALL generate AWS CLI commands for identified security findings.
FR-037: Generated remediation code SHALL reference actual resource identifiers where available.
FR-038: The system SHALL NEVER automatically execute generated remediation commands or Terraform configurations.
FR-039: Generated remediation SHALL include an explanation, expected security improvement, and verification steps.
FR-040: The system SHALL provide copy-to-clipboard functionality for all generated code.

### 2.6 Frontend Dashboard

FR-041: The dashboard SHALL display AWS account information, connected identity, and last scan timestamp.
FR-042: The dashboard SHALL display resource counts for IAM users, roles, EC2 instances, and S3 buckets.
FR-043: The dashboard SHALL display finding counts by severity (Critical, High, Medium, Low).
FR-044: The dashboard SHALL provide an interactive React Flow graph of AWS resource relationships.
FR-045: The graph visualization SHALL allow users to click nodes to inspect resource details.
FR-046: The dashboard SHALL provide a security findings page with filtering by severity and service.
FR-047: The dashboard SHALL provide an AI assistant chat interface.
FR-048: The dashboard SHALL provide a remediation center showing generated code with copy functionality.
FR-049: The dashboard SHALL display scan history with timestamps and finding summaries.
FR-050: The dashboard SHALL show a clear indicator of whether Demo Mode or Live AWS Mode is active.

### 2.7 Demo Mode

FR-051: The system SHALL operate fully in Demo Mode without any AWS credentials.
FR-052: Demo Mode SHALL use pre-built realistic sample data representing a typical AWS environment with known security issues.
FR-053: Demo Mode SHALL generate security findings from sample data using the same analysis engine as Live Mode.
FR-054: Demo Mode SHALL construct an attack path graph from sample data relationships.
FR-055: The system SHALL clearly label all demo data throughout the interface.
FR-056: Demo data and live AWS data SHALL never be mixed in the same scan session.

### 2.8 Database

FR-057: The system SHALL store scan history in a SQLite database using SQLAlchemy.
FR-058: The system SHALL associate security findings with the scan that produced them.
FR-059: The system SHALL store AWS resource snapshots with each scan.
FR-060: The system SHALL store AI assistant conversation history.
FR-061: The system SHALL store generated remediation suggestions.
FR-062: The database schema SHALL be designed to support future migration to PostgreSQL.

## 3. Non-Functional Requirements

NFR-001: The backend API SHALL respond to health check requests within 500ms.
NFR-002: AWS resource discovery SHALL complete within 60 seconds for a typical account with fewer than 500 resources.
NFR-003: Security analysis SHALL complete within 10 seconds after resource discovery.
NFR-004: Graph construction SHALL complete within 5 seconds for typical resource counts.
NFR-005: The frontend SHALL load within 3 seconds on a standard broadband connection.
NFR-006: The application SHALL handle AWS API errors without crashing the backend server.
NFR-007: The application SHALL run on Windows, macOS, and Linux.
NFR-008: The application SHALL require Python 3.10+ and Node.js 18+.

## 4. Security Requirements

SR-001: AWS credentials SHALL only be provided through environment variables or AWS credential profiles.
SR-002: The backend SHALL use read-only IAM permissions for all AWS resource discovery operations.
SR-003: AWS credentials SHALL never be transmitted to or stored in the frontend.
SR-004: The backend SHALL validate all incoming API request inputs using Pydantic.
SR-005: CORS SHALL be configured to restrict access to known frontend origins in production.
SR-006: Generated remediation code SHALL be presented for review only and SHALL never execute automatically.
SR-007: The AI assistant SHALL treat AWS resource names, tags, and policy content as untrusted data to prevent prompt injection.
SR-008: Error responses SHALL not expose internal stack traces or sensitive configuration details.
SR-009: The application SHALL not use eval() or arbitrary shell execution anywhere.
SR-010: The .gitignore SHALL exclude .env files, AWS credential files, and all secrets.

## 5. Acceptance Criteria

AC-001: The React frontend starts without errors using `npm run dev`.
AC-002: The FastAPI backend starts without errors using `uvicorn`.
AC-003: The frontend and backend communicate successfully through the defined REST API.
AC-004: Demo Mode loads sample data and displays resources, findings, and graph without AWS credentials.
AC-005: Security findings are generated from sample data with correct severity classifications.
AC-006: The NetworkX graph is constructed correctly from resource relationships.
AC-007: React Flow renders the graph with interactive nodes and edges.
AC-008: The AI assistant responds to questions using available security context.
AC-009: Terraform and AWS CLI remediation code is generated for identified findings.
AC-010: Scan history is stored in the database and displayed in the UI.
AC-011: Automated backend tests pass using mocked AWS clients.
AC-012: No AWS credentials appear anywhere in the codebase or committed files.
