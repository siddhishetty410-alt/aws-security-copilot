# AWS Security Copilot

> AI-Powered Cloud Security Analysis and Remediation Platform

[![Python](https://img.shields.io/badge/Python-3.10+-3776AB?logo=python)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.111-009688?logo=fastapi)](https://fastapi.tiangolo.com)
[![React](https://img.shields.io/badge/React-18-61DAFB?logo=react)](https://react.dev)
[![License](https://img.shields.io/badge/License-MIT-green)](LICENSE)

---

## What is this?

AWS Security Copilot is a full-stack application that connects to your AWS account, discovers resource configurations, and uses AI + graph analysis to identify security misconfigurations, map attack paths, and generate remediation code.

It works without AWS credentials in **Demo Mode**, which loads a realistic pre-built environment with intentional security issues so you can explore every feature.

---

## Problem Statement

Cloud security teams face three major challenges:

1. **Volume**: AWS environments have hundreds of IAM policies, EC2 instances, and S3 buckets — manually reviewing them is impractical.
2. **Complexity**: Security risks often arise from chains of relationships (a user has a policy that allows assuming a role that has access to a bucket), not from individual misconfigurations.
3. **Actionability**: Identifying a risk is only half the work — generating the correct remediation code takes additional effort.

AWS Security Copilot addresses all three through automated discovery, graph-based path analysis, and AI-generated remediation.

---

## Key Features

| Feature | Description |
|---------|-------------|
| **AWS Resource Discovery** | Collects IAM users, roles, policies, EC2 instances, security groups, and S3 buckets via Boto3 |
| **Security Analysis Engine** | 20+ rule-based checks covering IAM, EC2, and S3 misconfigurations |
| **Graph-Based Attack Paths** | NetworkX directed graph maps resource relationships and identifies risk chains |
| **AI Security Assistant** | Amazon Bedrock + LangChain answers natural-language security questions |
| **Terraform Remediation** | Generates reviewed Terraform HCL for every finding category |
| **AWS CLI Remediation** | Generates step-by-step AWS CLI commands for each finding |
| **React Dashboard** | Professional cybersecurity UI with React Flow graph visualization |
| **Demo Mode** | Fully functional without any AWS credentials |
| **Scan History** | SQLite database stores all scans for comparison |

---

## System Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     React Frontend (Vite)                   │
│  Overview │ Resources │ Findings │ Graph │ AI │ Remediation │
└──────────────────────────┬──────────────────────────────────┘
                           │ HTTP REST (JSON)
┌──────────────────────────▼──────────────────────────────────┐
│                   FastAPI Backend (Python)                   │
│                                                             │
│  Routes → Services → Analysis → Graph → AI → Remediation   │
│                                                             │
│  ┌──────────┐  ┌───────────┐  ┌──────────┐  ┌──────────┐  │
│  │  Boto3   │  │ NetworkX  │  │LangChain │  │SQLAlchemy│  │
│  │  AWS SDK │  │  Graph    │  │ Bedrock  │  │  SQLite  │  │
│  └──────────┘  └───────────┘  └──────────┘  └──────────┘  │
└──────────────────────────────────────────────────────────────┘
         │
┌────────▼────────────────────────────────┐
│     AWS Services (optional / live mode)  │
│     IAM │ EC2 │ S3 │ STS                │
└──────────────────────────────────────────┘
```

---

## Module Breakdown

### 1. AWS Resource Discovery (`backend/app/aws/`)
Boto3 wrappers for IAM, EC2, S3, and STS. All calls are **read-only**. Supports pagination and handles permission errors gracefully. Never stores credentials.

### 2. Security Analysis Engine (`backend/app/analysis/`)
Rule-based checks organized by service. Each check is a pure Python function:  
`resource_dict → Finding | None`

**IAM checks:** Admin policies, wildcard actions, trust policy wildcards, multiple access keys  
**EC2 checks:** SSH/RDP/all-traffic open to 0.0.0.0/0, public instances with permissive SGs  
**S3 checks:** Public access block, encryption, versioning, logging, public bucket policies

### 3. Graph Attack Path Engine (`backend/app/graph/`)
Builds a NetworkX directed graph with:
- **Nodes:** IAM users, roles, policies, EC2 instances, S3 buckets, security groups
- **Edges:** Policy attachments, role assumptions, EC2-role associations, security group memberships

Attack path finder uses `nx.all_simple_paths` to traverse from risky entry nodes to sensitive targets, scores paths by risk level, and returns the top N paths.

### 4. AI Security Assistant (`backend/app/ai/`)
LangChain + Amazon Bedrock integration. The context retriever pulls relevant findings and resource data into the prompt. Falls back to pre-written expert responses (clearly labelled) when Bedrock is not configured.

### 5. Remediation Generator (`backend/app/remediation/`)
Template-based Terraform HCL and AWS CLI command generator. Uses actual resource names from findings. Never executes generated code — returns it for human review only.

### 6. Frontend (`frontend/src/`)
React 18 + Vite + Tailwind CSS. React Flow for the attack path graph. Recharts for security dashboards. Axios for API communication.

---

## Technology Stack

**Backend:** Python 3.10+, FastAPI, Uvicorn, Pydantic v2, SQLAlchemy, SQLite  
**AWS:** Boto3, Botocore  
**AI:** LangChain, LangChain-AWS, Amazon Bedrock  
**Graph:** NetworkX  
**Frontend:** React 18, Vite, Tailwind CSS, React Flow, Recharts, Axios, React Router v6  
**Testing:** Pytest, Moto (AWS mocking)  
**IaC output:** Terraform HCL (generated, not executed)

---

## Installation

### Prerequisites
- Python 3.10+
- Node.js 18+
- Git

### 1. Clone

```bash
git clone https://github.com/your-username/aws-security-copilot.git
cd aws-security-copilot
```

### 2. Backend Setup

```bash
cd backend

# Create virtual environment
python -m venv .venv

# Activate (Windows)
.venv\Scripts\activate
# Activate (macOS/Linux)
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Configure environment
copy .env.example .env     # Windows
cp .env.example .env       # macOS/Linux

# Edit .env if needed (default is demo mode, no changes required for demo)
```

### 3. Frontend Setup

```bash
cd ../frontend
npm install
```

---

## Running the Application

### Start the backend

```bash
cd backend
# Windows
.venv\Scripts\uvicorn app.main:app --reload --port 8000

# macOS/Linux
.venv/bin/uvicorn app.main:app --reload --port 8000
```

The backend API is available at `http://localhost:8000`.  
Interactive API docs: `http://localhost:8000/api/docs`

### Start the frontend

```bash
cd frontend
npm run dev
```

The frontend is available at `http://localhost:5173`.

### Demo Mode (default)

No configuration needed. Click **Start Scan** on the Overview page to load demo data and explore all features.

---

## AWS Account Configuration (Live Mode)

To analyze a real AWS account:

**1. Set APP_MODE in `.env`**
```
APP_MODE=live
AWS_REGION=us-east-1
```

**2. Configure AWS credentials** using one of:

Option A — AWS CLI profile:
```bash
aws configure --profile security-copilot
# Then set: AWS_PROFILE=security-copilot in .env
```

Option B — Environment variables:
```bash
export AWS_ACCESS_KEY_ID=your_key_id
export AWS_SECRET_ACCESS_KEY=your_secret_key
```

**3. Required IAM permissions** (read-only):
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "iam:List*", "iam:Get*",
        "ec2:Describe*",
        "s3:List*", "s3:GetBucketPublicAccessBlock",
        "s3:GetBucketEncryption", "s3:GetBucketVersioning",
        "s3:GetBucketLogging", "s3:GetBucketPolicy",
        "sts:GetCallerIdentity"
      ],
      "Resource": "*"
    }
  ]
}
```

---

## Amazon Bedrock Configuration (AI Assistant)

```
BEDROCK_ENABLED=true
BEDROCK_REGION=us-east-1
BEDROCK_MODEL_ID=anthropic.claude-3-sonnet-20240229-v1:0
```

Ensure your IAM identity has the `bedrock:InvokeModel` permission on the configured model.

When Bedrock is not configured, the AI assistant uses pre-written expert responses clearly labelled as **[DEMO RESPONSE]**.

---

## Running Tests

```bash
cd backend
# Activate venv first, then:
python -m pytest tests/ -v
```

All 33 unit tests pass without AWS credentials or internet access.

---

## API Reference

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/health` | Health check |
| GET | `/api/status` | App mode and Bedrock status |
| POST | `/api/scan` | Trigger a scan `{"mode": "demo"/"live"}` |
| GET | `/api/findings` | All findings (filterable) |
| GET | `/api/graph` | Graph nodes, edges, attack paths |
| GET | `/api/attack-paths` | Attack paths list |
| POST | `/api/assistant/chat` | AI assistant message |
| POST | `/api/remediation/generate` | Generate Terraform + CLI for a finding |
| GET | `/api/scan` | Scan history |
| GET | `/api/aws/iam` | IAM resources |
| GET | `/api/aws/ec2` | EC2 resources |
| GET | `/api/aws/s3` | S3 resources |

Full interactive documentation: `http://localhost:8000/api/docs`

---

## Project Structure

```
aws-security-copilot/
├── backend/
│   ├── app/
│   │   ├── main.py          # FastAPI app
│   │   ├── config.py        # Settings from .env
│   │   ├── database.py      # SQLAlchemy setup
│   │   ├── aws/             # Boto3 service wrappers
│   │   ├── analysis/        # Security rule engine
│   │   ├── graph/           # NetworkX attack path analysis
│   │   ├── ai/              # Bedrock + LangChain assistant
│   │   ├── remediation/     # Terraform + CLI generators
│   │   ├── routes/          # FastAPI route handlers
│   │   ├── models/          # SQLAlchemy ORM models
│   │   ├── schemas/         # Pydantic schemas
│   │   ├── demo/            # Sample AWS data
│   │   └── utils/           # Logging, helpers
│   ├── tests/               # Pytest unit tests (33 tests)
│   ├── requirements.txt
│   └── .env.example
├── frontend/
│   └── src/
│       ├── pages/           # 8 application pages
│       ├── layouts/         # Sidebar, TopBar
│       ├── context/         # AppContext global state
│       └── services/        # Axios API client
├── .kiro/specs/             # Requirements, design, tasks
├── docs/                    # Architecture docs
└── README.md
```

---

## Security Design

- AWS credentials are never stored in the database or transmitted to the React frontend.
- All AWS operations use the minimum required read-only permissions.
- Generated remediation code is returned for human review only — never executed automatically.
- Demo data and live AWS data are strictly separated by scan session.
- The AI assistant treats resource names and policy content as untrusted input.
- `.env` files are excluded from version control via `.gitignore`.

---

## Future Enhancements

- AWS Organizations multi-account scanning
- CloudTrail integration for activity-based risk scoring
- Scheduled automated scans with email alerts
- Terraform plan validation integration
- JIRA/Slack finding notifications
- CIS AWS Foundations Benchmark compliance mapping
- PostgreSQL support for production deployments

---

## License

MIT License — see [LICENSE](LICENSE) for details.
