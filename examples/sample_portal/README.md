# Meridian University Faculty Portal (Sample Protected Application)

A reference implementation demonstrating how third-party enterprise portals, university intranets, or web applications integrate with **SentinelAuth X** as an authentication, step-up MFA, and continuous risk provider using the **OAuth 2.0 PKCE (RFC 7636)** protocol.

---

## 1. Architecture & Protocol Flow

```mermaid
sequenceDiagram
    autonumber
    actor User as Faculty User
    participant Portal as Meridian Portal (:8080)
    participant Sentinel as SentinelAuth X (:8000)
    participant Engine as Zero-Trust Risk Engine

    User->>Portal: Access Portal (GET /)
    Portal->>User: Display Login Button
    User->>Portal: Click "Sign in with SentinelAuth"
    Portal->>Portal: Generate PKCE (verifier, S256 challenge)
    Portal->>Sentinel: Redirect: GET /api/v1/oauth/authorize?client_id=...&code_challenge=...
    Sentinel->>Engine: Evaluate Login Context & Threat Signals
    
    alt Low Risk (ALLOW)
        Sentinel->>Portal: 302 Redirect: /callback?code=AUTH_CODE&state=...
        Portal->>Sentinel: POST /api/v1/oauth/token (code + code_verifier)
        Sentinel->>Portal: Return SentinelAccessGrant & User Identity
        Portal->>User: Set Secure Session & Show Faculty Dashboard
    else Suspicious / Unfamiliar Context (STEP_UP_CHALLENGE)
        Sentinel->>Portal: 302 Redirect: /callback?challenge_required=true&challenge_id=...
        Portal->>User: Prompt for MFA TOTP or Emergency Recovery Code
        User->>Portal: Submit Verification Code
        Portal->>Sentinel: POST /api/v1/auth/challenge/verify
        Sentinel->>Portal: Approve Grant
        Portal->>User: Display Dashboard with Verified MFA Posture
    else Malicious / Impossible Travel (BLOCK)
        Sentinel->>Portal: 302 Redirect: /callback?error=access_denied
        Portal->>User: Render Security Alert & Lockout Screen
    end
```

---

## 2. Quick Start

### Step 1: Ensure SentinelAuth API is Running
```bash
# Terminal 1: In the root directory
cd /Users/eswanthkumarreddy/Documents/SentinalAuth-main
.venv/bin/uvicorn backend.app.main:app --port 8000 --reload
```

### Step 2: Launch the Sample Portal
```bash
# Terminal 2: Run sample portal
cd /Users/eswanthkumarreddy/Documents/SentinalAuth-main
./examples/sample_portal/run_sample_portal.sh
```

### Step 3: Open in Browser
Visit `http://localhost:8080` and test:
1. **Standard Login**: Low risk, instant grant issuance and dashboard access.
2. **Suspicious Login**: Simulates unfamiliar IP address, triggering interactive Step-Up MFA challenge.
3. **Session Termination**: Secure logout revoking local session and grant.
