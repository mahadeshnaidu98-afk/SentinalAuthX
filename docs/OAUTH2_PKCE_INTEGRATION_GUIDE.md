# SentinelAuth X — OAuth 2.0 PKCE Integration Guide (RFC 7636)

This document provides complete instructions for developers integrating web applications, university portals, or enterprise intranet services with **SentinelAuth X** as an authentication, step-up MFA, and continuous risk provider.

---

## 1. Overview & Protocol Architecture

SentinelAuth X implements the **OAuth 2.0 Authorization Code Grant with Proof Key for Code Exchange (PKCE)** specified in **RFC 7636**, alongside **RFC 7662 Token Introspection**, enhanced with zero-trust continuous risk evaluation.

> **Protocol Scope Notice (OAuth 2.0 vs. OpenID Connect):**  
> SentinelAuth X is an **OAuth 2.0 Authorization Server with PKCE**, **NOT** an OpenID Connect (OIDC) Provider. OIDC Core 1.0 endpoints (`/.well-known/openid-configuration`, `/oauth/jwks`, `/oauth/userinfo`) and signed OIDC `id_token` JWTs are **not currently implemented** and are tracked as an optional future enhancement. Client integrations must use the OAuth 2.0 Authorization Code + PKCE endpoints and RFC 7662 introspection documented below.

Unlike traditional OAuth providers that blindly issue access tokens upon user consent, SentinelAuth X:
1. Evaluates device fingerprint, IP reputation (Tor/VPN/datacenter), reverse proxy hops (RFC 7239), and impossible-travel speed.
2. Dynamically decides whether to grant access (`ALLOW`), require step-up authentication (`STEP_UP_CHALLENGE`), or immediately block malicious actors (`BLOCK`).
3. Issues cryptographically signed `SentinelAccessGrant` tokens containing the actor's verified identity, tenant organization, and real-time risk score.

```mermaid
sequenceDiagram
    autonumber
    actor User as User Browser
    participant App as External Portal
    participant Sentinel as SentinelAuth X Gatekeeper
    participant Risk as Risk Assessment Engine

    User->>App: Visit portal login
    App->>App: Generate PKCE (verifier + code_challenge S256)
    App->>Sentinel: GET /api/v1/oauth/authorize?client_id=...&code_challenge=...
    Sentinel->>Risk: Continuous Risk Evaluation
    alt Allow
        Sentinel->>App: 302 Redirect: callback?code=AUTH_CODE
        App->>Sentinel: POST /api/v1/oauth/token (code + code_verifier)
        Sentinel->>App: 200 OK (access_token, grant, risk_score)
    else Step-Up Required
        Sentinel->>App: 302 Redirect: callback?challenge_required=true&challenge_id=...
        App->>User: Prompt TOTP MFA or Recovery Code
        User->>App: Submit MFA code
        App->>Sentinel: POST /api/v1/auth/challenge/verify
        Sentinel->>App: 200 OK (approved grant)
    else Malicious
        Sentinel->>App: 302 Redirect: callback?error=access_denied
        App->>User: Display Security Alert & Block
    end
```

---

## 2. Step 1: Register Your Application

Organization administrators register applications via `POST /api/v1/apps`:

```http
POST /api/v1/apps HTTP/1.1
Host: api.sentinelauth.io
Authorization: Bearer <ADMIN_SUPABASE_JWT>
X-Organization-Id: <ORGANIZATION_UUID>
Content-Type: application/json

{
  "name": "Acme Employee Portal",
  "appType": "web_app",
  "allowedCallbackUrls": [
    "https://portal.acme.com/oauth/callback",
    "http://localhost:8080/callback"
  ],
  "metadata": {
    "environment": "production",
    "contact": "security@acme.com"
  }
}
```

### Response (Client secret is returned only once):
```json
{
  "id": "e4b6c810-7264-4e2a-9951-68936ef10111",
  "organizationId": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
  "name": "Acme Employee Portal",
  "appType": "web_app",
  "clientId": "sentinel_app_aBcDeF1234567890",
  "clientSecret": "sec_xYz9876543210AbCdEfGhIjKlMnOpQrS",
  "allowedCallbackUrls": [
    "https://portal.acme.com/oauth/callback",
    "http://localhost:8080/callback"
  ],
  "isActive": true,
  "createdAt": "2026-11-25T18:00:00Z"
}
```

---

## 3. Step 2: Implement PKCE Authorization Request

### Code Verifier & Challenge Generation (Python):
```python
import base64
import hashlib
import secrets

def generate_pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return verifier, challenge
```

### Authorize URL Construction:
Redirect the user's browser to:
```
https://api.sentinelauth.io/api/v1/oauth/authorize?
  client_id=sentinel_app_aBcDeF1234567890&
  redirect_uri=https://portal.acme.com/oauth/callback&
  response_type=code&
  code_challenge=7Yp3...&
  code_challenge_method=S256&
  state=RANDOM_STATE_STRING
```

---

## 4. Step 3: Exchange Code for Access Grant

Upon receiving the authorization code at your `redirect_uri`, your backend server exchanges the code:

```http
POST /api/v1/oauth/token HTTP/1.1
Host: api.sentinelauth.io
Content-Type: application/json

{
  "grantType": "authorization_code",
  "clientId": "sentinel_app_aBcDeF1234567890",
  "clientSecret": "sec_xYz9876543210AbCdEfGhIjKlMnOpQrS",
  "code": "authcode_99aa88bb77cc66dd55ee44ff33aa22bb",
  "codeVerifier": "YOUR_ORIGINAL_PKCE_CODE_VERIFIER",
  "redirectUri": "https://portal.acme.com/oauth/callback"
}
```

### Response:
```json
{
  "accessToken": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
  "tokenType": "Bearer",
  "expiresIn": 3600,
  "scope": "openid profile email",
  "user": {
    "id": "11111111-1111-1111-1111-111111111111",
    "email": "employee@acme.com",
    "organizationId": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
  },
  "grantId": "91a82f37-1854-43cb-b9bf-9bf89635b2e9",
  "riskScore": 15,
  "recommendedAction": "ALLOW"
}
```

---

## 5. Step 4: Token Introspection (RFC 7662)

To verify the validity, risk score, and claims of any active token:

```http
POST /api/v1/oauth/introspect HTTP/1.1
Host: api.sentinelauth.io
Content-Type: application/json

{
  "token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
  "clientId": "sentinel_app_aBcDeF1234567890"
}
```

### Response:
```json
{
  "active": true,
  "scope": "openid profile email",
  "clientId": "sentinel_app_aBcDeF1234567890",
  "userId": "11111111-1111-1111-1111-111111111111",
  "userEmail": "employee@acme.com",
  "organizationId": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
  "riskScore": 15,
  "recommendedAction": "ALLOW",
  "exp": 1795716000
}
```
