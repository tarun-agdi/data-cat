# DATA CAT — Privacy-First Smart Observability & AIOps Platform

DATA CAT is a two-tier, privacy-first observability and explainable AIOps platform. It enables real-time infrastructure monitoring, statistical anomaly detection, and service dependency root-cause analysis while ensuring sensitive customer data (secrets, credentials, raw hostnames, and unapproved logs) never leaves the customer perimeter.

---

## Architecture

```
┌─────────────────────────────────────────┐       ┌──────────────────────────────────────────────┐
│     Tier 1: Customer Host Perimeter     │       │      Tier 2: Central SaaS Intelligence       │
│                                         │       │                                              │
│  [psutil / Stream]                      │       │  [FastAPI Gateway]                           │
│         │                               │       │    ├─ Token Auth & Tenant Isolation          │
│         ▼                               │       │    ├─ SHA-256 Wire Verification & Receipts   │
│  [Local Privacy Engine]                 │       │    └─ Idempotency Protection (409 Duplicate) │
│    ├─ Regex Secret Scrubber             │       │         │                                    │
│    ├─ SHA-256 Identity Pseudonymizer    │       │         ▼                                    │
│    └─ 11-Field Strict Allow-List        │       │  [Explainable AIOps & Topology Engine]       │
│         │                               │       │    ├─ Rolling Baseline Mean & Z-Score (≥2.5σ)│
│         ▼                               │       │    └─ Cycle-Safe BFS Blast Radius            │
│  [SQLite Outbox Queue]                  │       │         │                                    │
│         │                               │       │         ▼                                    │
│         └─── Authenticated HTTP + ──────┼──────►│  [WebSocket Hub (/ws/telemetry)]             │
│              SHA-256 Wire Hash          │       │    └─ Single-Use 30s Ticket Handshake        │
└─────────────────────────────────────────┘       └──────────────────────┬───────────────────────┘
                                                                         │
                                                                         ▼
                                                  ┌──────────────────────────────────────────────┐
                                                  │    Tier 3: React / Vite Console (:5173)      │
                                                  │    Overview · AIOps · Fleet · Privacy · Map  │
                                                  └──────────────────────────────────────────────┘
```

---

## Key Features

- **Customer-Tier Privacy Engine (`collector/privacy/`):**
  - Regex-based scrubbing of API keys, JWTs, passwords, and connection strings.
  - Deterministic SHA-256 pseudonymization of host and interface identifiers.
  - Strict **11-field metadata allow-list** (`shared/constants.py`); all unapproved fields are dropped locally before serialization.
- **Zero-Loss SQLite Outbox (`collector/outbox.py`):**
  - Events are persisted to a local SQLite queue before transmission and retried with backoff if the SaaS backend is unreachable.
  - Server-side `event_id` primary key enforcement prevents duplicate ingestion (`HTTP 409 Conflict`).
- **Explainable AIOps (`backend/aiops.py`):**
  - Rolling mean and standard deviation baselines with bidirectional Z-score anomaly detection ($|Z| \ge 2.5\sigma$).
  - Correlates related anomalies within a 5-minute window and generates direction-aware hypotheses and diagnostic actions.
- **Service Dependency Topology (`backend/topology.py`):**
  - Directed dependency graph ($A \to B$ means $A$ depends on $B$) with cycle-safe BFS traversal for downstream blast radius and candidate upstream cause identification.
- **Security & Dual-Transport Real-Time UI (`backend/auth.py`, `frontend/`):**
  - Scoped, SHA-256 hashed collector and dashboard viewer tokens with strict tenant isolation.
  - Single-use 30-second WebSocket tickets (`POST /api/v1/auth/ws-ticket`) so long-lived tokens are never exposed in URLs.
  - Automatic REST polling fallback when WebSockets disconnect.
  - 60-second collector offline liveness rule.

---

## Project Structure

```text
cacada/
├── shared/                  # Shared constants, allow-list, and Pydantic schemas
├── collector/               # Tier 1: Host collector, outbox, sender, stream adapter, privacy engine
├── backend/                 # Tier 2: FastAPI app, database layer, auth, AIOps, topology graph
├── frontend/                # Tier 3: React + Vite real-time observability console
├── tests/                   # Automated pytest test suite (88 tests)
├── start_collector.py       # Standalone collector daemon runner
└── requirements.txt         # Python dependencies
```

---

## Quick Start

### 1. Install Dependencies

**Backend & Collector (Python 3.11+):**
```bash
pip install -r requirements.txt
```

**Frontend (Node.js 18+):**
```bash
cd frontend
npm install
cd ..
```

### 2. Start the SaaS Backend
Set an admin key for provisioning collector and dashboard tokens:
```bash
# PowerShell
$env:DATA_CAT_ADMIN_KEY="change-me-admin-key"
python -m uvicorn backend.app:app --host 0.0.0.0 --port 8000
```

### 3. Provision Tokens
Register a collector and create a dashboard viewer token:
```bash
# Register collector
curl -X POST http://127.0.0.1:8000/api/v1/collectors/register \
  -H "X-Admin-Key: change-me-admin-key" \
  -H "Content-Type: application/json" \
  -d '{"collector_id": "collector-001", "tenant_id": "tenant-001"}'

# Create dashboard viewer token
curl -X POST http://127.0.0.1:8000/api/v1/auth/dashboard-tokens \
  -H "X-Admin-Key: change-me-admin-key" \
  -H "Content-Type: application/json" \
  -d '{"tenant_id": "tenant-001", "name": "Local Dashboard"}'
```

### 4. Start the Collector Agent
```bash
# PowerShell
$env:DATA_CAT_COLLECTOR_ID="collector-001"
$env:DATA_CAT_TENANT_ID="tenant-001"
$env:DATA_CAT_COLLECTOR_TOKEN="<your-collector-token>"
python start_collector.py
```

### 5. Start the Frontend Dashboard
```bash
cd frontend
npm run dev
```
Open `http://localhost:5173` and authenticate using your dashboard viewer token (or configure `VITE_DASHBOARD_TOKEN` in `frontend/.env.local`).

---

## Running Tests

Run the full automated test suite (88 tests covering privacy scrubbing, outbox retries, scoped auth, WebSocket tickets, AIOps, and topology correlation):
```bash
python -m pytest tests/ -q
```
