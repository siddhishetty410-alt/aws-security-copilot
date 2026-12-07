# AWS Security Copilot – System Design

## 1. Overall Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        React Frontend                           │
│  Dashboard │ Resources │ Findings │ Graph │ Assistant │ Remedia │
└──────────────────────────┬──────────────────────────────────────┘
                           │ HTTP REST (JSON)
                           │ CORS-restricted
┌──────────────────────────▼──────────────────────────────────────┐
│                     FastAPI Backend                             │
│  Routes → Services → Analysis → Graph → AI → Remediation       │
└──────┬──────────────┬────────────────┬───────────────┬──────────┘
       │              │                │               │
  ┌────▼────┐   ┌─────▼──────┐  ┌────▼────┐   ┌─────▼──────┐
  │  Boto3  │   │  NetworkX  │  │LangChain│   │  SQLAlchemy │
  │  AWS    │   │  Graph     │  │Bedrock  │   │  SQLite DB  │
  └────┬────┘   └────────────┘  └─────────┘   └────────────┘
       │
  ┌────▼────────────────────────────────┐
  │            AWS Services             │
  │  IAM │ EC2 │ S3 │ STS              │
  └─────────────────────────────────────┘
```

## 2. Frontend Architecture

### Technology Stack
- React 18 with Vite build tool
- Tailwind CSS for styling
- Recharts for statistical charts
- React Flow for graph visualization
- Axios for HTTP communication
- React Router v6 for navigation
- React Context API for global state

### Component Hierarchy
```
App
├── AppProvider (Context)
├── Layout
│   ├── Sidebar
│   └── TopBar
└── Pages
    ├── OverviewPage
    ├── ResourcesPage
    │   ├── IAMTab
    │   ├── EC2Tab
    │   └── S3Tab
    ├── FindingsPage
    ├── AttackPathPage
    ├── AssistantPage
    ├── RemediationPage
    ├── ScanHistoryPage
    └── SettingsPage
```

### State Management
- AppContext holds: scan state, findings, resources, graph data, mode (demo/live), account info
- Each page fetches its own data using custom hooks
- Loading and error states handled per-component

### API Communication
- services/api.js: Axios instance with base URL and interceptors
- services/awsService.js: AWS resource endpoints
- services/scanService.js: Scan trigger and history
- services/findingsService.js: Findings retrieval and filtering
- services/assistantService.js: AI chat communication
- services/remediationService.js: Remediation generation

## 3. Backend Architecture

### Technology Stack
- Python 3.10+
- FastAPI with Uvicorn ASGI server
- Pydantic v2 for data validation
- SQLAlchemy 2.0 with SQLite
- Boto3 for AWS communication
- NetworkX for graph analysis
- LangChain + Amazon Bedrock for AI

### Module Structure
```
app/
├── main.py              # FastAPI app, middleware, router registration
├── config.py            # Settings from environment variables
├── database.py          # SQLAlchemy engine, session, Base
│
├── routes/              # FastAPI routers (thin layer, delegates to services)
│   ├── aws_routes.py
│   ├── scan_routes.py
│   ├── findings_routes.py
│   ├── attack_routes.py
│   ├── assistant_routes.py
│   └── remediation_routes.py
│
├── aws/                 # Boto3 service wrappers
│   ├── aws_client.py    # Session and client factory
│   ├── sts_service.py
│   ├── iam_service.py
│   ├── ec2_service.py
│   └── s3_service.py
│
├── analysis/            # Rule-based security analysis
│   ├── security_engine.py   # Orchestrates all analyzers
│   ├── iam_analyzer.py
│   ├── ec2_analyzer.py
│   └── s3_analyzer.py
│
├── graph/               # NetworkX graph engine
│   ├── graph_builder.py         # Builds nodes and edges
│   ├── relationship_mapper.py   # Maps AWS relationships to edges
│   └── attack_path_analyzer.py  # Finds risky paths
│
├── ai/                  # AI assistant
│   ├── bedrock_client.py    # Amazon Bedrock connection
│   ├── langchain_service.py # LangChain chain construction
│   ├── context_retriever.py # Retrieves relevant findings/resources
│   └── assistant.py         # Main assistant orchestrator
│
├── remediation/         # Code generation
│   ├── terraform_generator.py
│   ├── cli_generator.py
│   └── validator.py
│
├── models/              # SQLAlchemy ORM models
│   ├── scan.py
│   ├── finding.py
│   ├── resource.py
│   ├── attack_path.py
│   ├── conversation.py
│   └── remediation.py
│
├── schemas/             # Pydantic request/response schemas
│   ├── scan_schemas.py
│   ├── finding_schemas.py
│   ├── resource_schemas.py
│   ├── graph_schemas.py
│   ├── assistant_schemas.py
│   └── remediation_schemas.py
│
├── utils/
│   ├── logger.py
│   └── helpers.py
│
└── demo/
    ├── sample_data.py       # Realistic demo AWS resource data
    └── demo_findings.py     # Pre-computed demo findings
```

## 4. AWS Integration Architecture

### Authentication Flow
```
Environment Variable / AWS Profile
       ↓
aws_client.py (boto3.Session)
       ↓
Service-specific client (iam, ec2, s3, sts)
       ↓
Service wrapper (iam_service.py etc.)
       ↓
Normalized Python dict
       ↓
Security analyzer
```

### Credential Hierarchy (Boto3 default chain)
1. Environment variables: AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY
2. AWS credentials file: ~/.aws/credentials
3. IAM instance profile (when running on EC2)
4. No hardcoded credentials anywhere

### Data Normalization
Every AWS service returns a normalized dict with consistent field names:
- resource_id: unique identifier
- resource_name: human-readable name
- resource_type: IAM_USER | IAM_ROLE | EC2_INSTANCE | S3_BUCKET etc.
- resource_arn: full AWS ARN
- region: AWS region
- raw_data: original boto3 response for reference
- metadata: service-specific fields

## 5. Security Analysis Architecture

### Analysis Pipeline
```
Raw AWS Resource Dict
       ↓
Service-specific Analyzer (iam_analyzer, ec2_analyzer, s3_analyzer)
       ↓
Rule evaluation (each rule is a pure function: resource_dict → Finding | None)
       ↓
Finding list with IDs, severity, evidence
       ↓
Security Engine aggregation
       ↓
Stored to DB with scan_id
```

### Finding Severity Classification
- CRITICAL: Direct, immediate security risk (public S3 with sensitive data, full admin wildcard)
- HIGH: Significant misconfiguration with high exploitation likelihood
- MEDIUM: Misconfiguration that increases risk in combination with other factors
- LOW: Best-practice violation with limited direct exploitation risk

## 6. Graph Analysis Architecture

### Graph Model
```
Nodes: {id, type, label, properties, risk_level}
Edges: {source, target, relationship_type, evidence, permissions}

Node types:
  - aws_account
  - iam_user
  - iam_group
  - iam_role
  - iam_policy
  - ec2_instance
  - s3_bucket
  - security_group

Edge types:
  - MEMBER_OF        (user → group)
  - HAS_POLICY       (user/role → policy)
  - CAN_ASSUME       (user/role → role)
  - ASSOCIATED_WITH  (ec2 → role)
  - IN_SECURITY_GROUP (ec2 → security_group)
  - GRANTS_ACCESS    (policy → resource)
  - EXPOSES          (security_group → ec2 when rule is risky)
```

### Attack Path Detection Algorithm
1. Build complete directed graph from all resources
2. Identify source nodes: publicly exposed resources, low-trust entry points
3. Identify target nodes: sensitive resources (S3 with data, privileged roles)
4. Use NetworkX simple_paths to find paths between sources and targets
5. For each path, evaluate edge risk conditions
6. Score path risk based on: path length, edge risk scores, finding associations
7. Return top-N paths sorted by risk score

## 7. AI Integration Architecture

### LangChain Chain Design
```
User Message
     ↓
Context Retriever (pulls relevant findings, resources, paths)
     ↓
Prompt Template (system prompt + context + history + user message)
     ↓
Amazon Bedrock LLM (Claude or Titan)
     ↓
Response Parser
     ↓
Formatted AI Response
```

### Context Retrieval Strategy
- Keyword matching against resource names and ARNs
- Finding severity filtering
- Attack path relevance scoring
- Maximum context window management (truncate if needed)

### Demo Mode Fallback
When Bedrock is unavailable:
- Pattern-match user message keywords
- Select from pre-written expert responses
- Clearly label: "[DEMO RESPONSE - Amazon Bedrock not configured]"
- Never silently substitute

## 8. Database Design

### Schema

```sql
-- Scan sessions
CREATE TABLE scans (
    id INTEGER PRIMARY KEY,
    scan_id TEXT UNIQUE NOT NULL,
    mode TEXT NOT NULL,              -- 'demo' or 'live'
    status TEXT NOT NULL,            -- 'running', 'completed', 'failed'
    started_at DATETIME NOT NULL,
    completed_at DATETIME,
    account_id TEXT,
    account_arn TEXT,
    region TEXT,
    resource_count INTEGER DEFAULT 0,
    finding_count INTEGER DEFAULT 0,
    critical_count INTEGER DEFAULT 0,
    high_count INTEGER DEFAULT 0,
    medium_count INTEGER DEFAULT 0,
    low_count INTEGER DEFAULT 0,
    error_message TEXT
);

-- Security findings
CREATE TABLE findings (
    id INTEGER PRIMARY KEY,
    finding_id TEXT UNIQUE NOT NULL,
    scan_id TEXT NOT NULL,
    title TEXT NOT NULL,
    service TEXT NOT NULL,           -- 'IAM', 'EC2', 'S3'
    severity TEXT NOT NULL,          -- 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'
    resource_id TEXT NOT NULL,
    resource_name TEXT NOT NULL,
    resource_arn TEXT,
    description TEXT NOT NULL,
    evidence TEXT NOT NULL,          -- JSON
    risk_explanation TEXT,
    remediation TEXT,
    detected_at DATETIME NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id)
);

-- Resource snapshots
CREATE TABLE resources (
    id INTEGER PRIMARY KEY,
    resource_id TEXT NOT NULL,
    scan_id TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_name TEXT NOT NULL,
    resource_arn TEXT,
    region TEXT,
    service TEXT NOT NULL,
    raw_data TEXT NOT NULL,          -- JSON
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id)
);

-- Attack paths
CREATE TABLE attack_paths (
    id INTEGER PRIMARY KEY,
    path_id TEXT UNIQUE NOT NULL,
    scan_id TEXT NOT NULL,
    title TEXT NOT NULL,
    start_node TEXT NOT NULL,
    end_node TEXT NOT NULL,
    path_nodes TEXT NOT NULL,        -- JSON array
    path_edges TEXT NOT NULL,        -- JSON array
    risk_level TEXT NOT NULL,
    description TEXT NOT NULL,
    mitigation TEXT,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id)
);

-- AI conversation history
CREATE TABLE conversations (
    id INTEGER PRIMARY KEY,
    session_id TEXT NOT NULL,
    scan_id TEXT,
    role TEXT NOT NULL,              -- 'user' or 'assistant'
    content TEXT NOT NULL,
    is_demo BOOLEAN DEFAULT FALSE,
    created_at DATETIME NOT NULL
);

-- Generated remediations
CREATE TABLE remediations (
    id INTEGER PRIMARY KEY,
    remediation_id TEXT UNIQUE NOT NULL,
    finding_id TEXT NOT NULL,
    scan_id TEXT NOT NULL,
    terraform_code TEXT,
    cli_commands TEXT,
    explanation TEXT,
    expected_improvement TEXT,
    verification_steps TEXT,
    created_at DATETIME NOT NULL
);
```

## 9. API Design

### REST Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | /api/health | Health check |
| GET | /api/status | App status and mode |
| GET | /api/aws/account | Connected account info |
| GET | /api/aws/resources | All discovered resources |
| GET | /api/aws/iam | IAM resources |
| GET | /api/aws/ec2 | EC2 resources |
| GET | /api/aws/s3 | S3 resources |
| POST | /api/scan | Trigger a new scan |
| GET | /api/findings | All findings (filterable) |
| GET | /api/findings/{id} | Single finding detail |
| GET | /api/attack-paths | All attack paths |
| GET | /api/attack-paths/{id} | Single path detail |
| GET | /api/graph | Full graph data for visualization |
| POST | /api/assistant/chat | Send message to AI assistant |
| GET | /api/assistant/history | Conversation history |
| POST | /api/remediation/generate | Generate remediation for finding |
| GET | /api/scans | Scan history |
| GET | /api/scans/{id} | Single scan detail |
| POST | /api/demo/load | Load demo data |

## 10. Data Flow

### Scan Flow
```
POST /api/scan
  → Scan record created (status: running)
  → AWS resource discovery (or demo data load)
  → Resources stored to DB
  → Security analysis runs on resources
  → Findings stored to DB
  → Graph built from resources
  → Attack paths identified
  → Attack paths stored to DB
  → Scan record updated (status: completed)
  → Response: scan_id, summary counts
```

### AI Chat Flow
```
POST /api/assistant/chat {message, session_id, scan_id}
  → Context retriever pulls relevant findings and resources
  → Builds prompt with context
  → Calls Bedrock (or returns demo response)
  → Stores to conversation history
  → Response: message, is_demo, references
```

### Remediation Flow
```
POST /api/remediation/generate {finding_id}
  → Load finding from DB
  → Select Terraform template for finding type
  → Inject actual resource identifiers
  → Generate AWS CLI commands
  → Store remediation to DB
  → Response: terraform_code, cli_commands, explanation
```
