# SentinelAuth X

SentinelAuth X is an adaptive authentication and cybersecurity platform that evaluates login risk, explains suspicious activity, and enforces contextual, risk-based access policies.

## Repository Architecture

```
sentinelauth-x/
├── frontend/             # React 19 + TypeScript + Vite + Tailwind CSS + shadcn/ui
│   ├── public/           # Static assets & favicons
│   ├── src/              # Application source code (feature-driven)
│   │   ├── features/     # Auth, Dashboard, Risk Events, Login Activity, Policies, Devices
│   │   ├── components/   # UI components & Matrix background animations
│   │   ├── services/     # Supabase client & FastAPI HTTP client
│   │   └── types/        # TypeScript domain models
│   ├── tests/            # Vitest unit & routing tests
│   └── package.json
├── backend/              # FastAPI risk engine & policy service (Python 3.10+)
│   ├── app/
│   │   ├── main.py       # FastAPI application, CORS & endpoint routes
│   │   ├── models.py     # Pydantic v2 schemas
│   │   └── risk_engine.py# Deterministic development risk scoring engine
│   ├── tests/
│   │   └── test_api.py   # Pytest test suite (9 tests)
│   ├── requirements.txt
│   └── README.md
├── supabase/             # Supabase migrations & security remediation
│   └── migrations/
│       ├── 20261027000000_remediate_rls_auto_enable_permissions.sql
│       └── verify_remediation.sql
├── package.json          # Monorepo root scripts
└── README.md
```

## Quick Start

### 1. Prerequisites
- **Node.js**: v18.0.0+ (Tested with v24.x)
- **npm**: v9.0.0+
- **Python**: v3.10+ (Tested with v3.13)

### 2. Frontend Configuration
Ensure `frontend/.env` is configured:
```env
VITE_SUPABASE_URL=https://hoptfiesjrpujeizmwdw.supabase.co
VITE_SUPABASE_PUBLISHABLE_KEY=your-anon-publishable-key
VITE_API_BASE_URL=http://localhost:8000
```

### 3. Backend Setup
Install Python dependencies:
```bash
pip install -r backend/requirements.txt
```

### 4. Running the Application
From the repository root:

- **Start Frontend (Vite on http://localhost:5173)**:
  ```bash
  npm run dev
  ```

- **Start Backend (FastAPI on http://127.0.0.1:8000)**:
  ```bash
  npm run dev:backend
  ```

Interactive API documentation is accessible at `http://127.0.0.1:8000/docs`.

### 5. Running Quality Gates & Test Suites
From the repository root:
```bash
npm run typecheck       # TypeScript check (0 errors)
npm run lint            # ESLint check (0 errors)
npm run test            # Frontend Vitest suite (16 tests passed)
npm run test:backend    # Backend Pytest suite (9 tests passed)
npm run build           # Frontend production build
```

---

## Live Demo Flow

1. **Authentication**:
   - Access `http://localhost:5173/login`.
   - Complete real Supabase authentication with your provisioned credentials.
   - Session tokens and user context persist in localStorage.

2. **Dashboard Health Indicator**:
   - Navigate to `/dashboard`.
   - The status bar polls `http://127.0.0.1:8000/api/v1/health` and displays `RISK ENGINE: ONLINE (PORT 8000)`.
   - Historical SOC metrics display explicit `DEMO FIXTURES ACTIVE` badges to prevent presenting mock metrics as live security incidents.

3. **Live Risk Assessment Simulator**:
   - Navigate to **Risk Events** (`/dashboard/risk-events`).
   - In the **Live Risk Assessment Simulator** panel, select a test scenario:
     - **Scenario A**: Clean Trusted Device (`192.168.1.100`, Known Hardware, 0 failures) -> Score 10 (`LOW` -> `ALLOW`)
     - **Scenario B**: New Device + 1 Failure (`192.168.1.105`, Unenrolled Host, 1 failure) -> Score 45 (`MEDIUM` -> `STEP_UP_CHALLENGE`)
     - **Scenario C**: Commercial VPN (`198.51.100.42`, VPN subnet, 1 failure) -> Score 80 (`HIGH` -> `FLAG_FOR_REVIEW`)
     - **Scenario D**: Tor Relay + Geo Anomaly (`10.99.1.5`, Tor subnet, Anomalous Country `KP`, 3 failures) -> Score 100 (`CRITICAL` -> `BLOCK`)
   - Click **Run Assessment (POST /api/v1/risk/evaluate)**.
   - The backend computes the deterministic score, factor breakdown, and explanation string.
   - The evaluated event is immediately prepended to the live risk events table with a `LIVE` badge.

---

## Supabase Security Remediation (`public.rls_auto_enable()`)

To address the Supabase Security Advisor finding regarding public execution on the `SECURITY DEFINER` event-trigger function:

1. Open the [Supabase Dashboard](https://supabase.com/dashboard/project/hoptfiesjrpujeizmwdw) for project `hoptfiesjrpujeizmwdw`.
2. Go to the **SQL Editor**.
3. Run [`supabase/migrations/20261027000000_remediate_rls_auto_enable_permissions.sql`](supabase/migrations/20261027000000_remediate_rls_auto_enable_permissions.sql):
   - Revokes `EXECUTE` on `function public.rls_auto_enable()` from `PUBLIC`, `anon`, and `authenticated`.
   - Preserves function ownership and the enabled `ensure_rls` DDL event trigger.
4. Run [`supabase/migrations/verify_remediation.sql`](supabase/migrations/verify_remediation.sql) to confirm all privilege checks return `false` for application-facing roles.
