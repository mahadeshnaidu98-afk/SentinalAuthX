"""
Meridian University — Faculty & Employee Portal (Sample Protected Application).
Demonstrates zero-trust integration with SentinelAuth X via OAuth 2.0 PKCE (RFC 7636).
Handles:
- 'Sign In with SentinelAuth' redirect with PKCE
- Authorization code exchange for application-bound SentinelAccessGrant
- Live risk score and security posture inspection
- Step-Up MFA Challenge flow
- Malicious/Blocked attempt security alert screen
- Secure session termination and logout
"""

import base64
import hashlib
import os
import secrets
from typing import Optional
from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
import httpx
import uvicorn

app = FastAPI(title="Meridian University Faculty Portal")

# Configuration
SENTINEL_API_URL = os.getenv("SENTINEL_API_URL", "http://localhost:8000")
PORTAL_URL = os.getenv("PORTAL_URL", "http://localhost:8080")
CLIENT_ID = os.getenv("CLIENT_ID", "meridian_faculty_portal")
CLIENT_SECRET = os.getenv("CLIENT_SECRET", "meridian_secret_phase3")
CALLBACK_URL = f"{PORTAL_URL}/callback"

# In-memory session store: session_id -> session_data
sessions = {}
# Temporary PKCE store: state -> code_verifier
pkce_verifiers = {}


def generate_pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return verifier, challenge


def render_html(body: str, title: str = "Meridian University Faculty Portal") -> HTMLResponse:
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>{title}</title>
  <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-slate-900 text-slate-100 min-h-screen flex flex-col font-sans">
  <header class="border-b border-slate-800 bg-slate-950 px-6 py-4 flex items-center justify-between">
    <div class="flex items-center space-x-3">
      <div class="w-8 h-8 rounded-lg bg-indigo-600 flex items-center justify-center font-bold text-white shadow-md">M</div>
      <span class="font-bold text-lg tracking-wide text-white">Meridian University</span>
      <span class="text-xs bg-indigo-950 text-indigo-400 border border-indigo-800 px-2 py-0.5 rounded-full font-mono">Faculty Intranet</span>
    </div>
    <div class="flex items-center space-x-3 text-xs text-slate-400">
      <span class="inline-block w-2 h-2 rounded-full bg-emerald-500"></span>
      <span>Protected by SentinelAuth X Zero-Trust Gate</span>
    </div>
  </header>
  <main class="flex-1 flex items-center justify-center p-6">
    <div class="w-full max-w-xl">
      {body}
    </div>
  </main>
  <footer class="border-t border-slate-800 py-4 text-center text-xs text-slate-500">
    Meridian University &bull; Protected Corporate Asset &bull; Continuous Risk Evaluation Enabled
  </footer>
</body>
</html>"""
    return HTMLResponse(content=html)


@app.get("/")
async def index(request: Request):
    session_id = request.cookies.get("meridian_session")
    session = sessions.get(session_id)

    if not session:
        body = """
        <div class="bg-slate-800 border border-slate-700 rounded-2xl p-8 shadow-2xl text-center">
          <div class="w-16 h-16 bg-indigo-500/10 border border-indigo-500/20 text-indigo-400 rounded-2xl flex items-center justify-center mx-auto mb-6 text-2xl font-bold">
            🎓
          </div>
          <h1 class="text-2xl font-bold text-white mb-2">Faculty & Research Portal</h1>
          <p class="text-slate-400 text-sm mb-8">Access restricted to authorized faculty, researchers, and administrators. Authentication enforced with continuous behavior evaluation.</p>
          
          <div class="space-y-4">
            <a href="/login" class="block w-full py-3.5 px-4 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white font-medium shadow-lg shadow-indigo-600/25 transition">
              Sign In with SentinelAuth
            </a>
            
            <div class="pt-4 border-t border-slate-700/60 text-xs text-slate-400">
              <span class="font-medium text-slate-300">Test Scenarios:</span>
              <div class="grid grid-cols-2 gap-2 mt-2">
                <a href="/login?simulate=normal" class="p-2 rounded bg-slate-900 hover:bg-slate-700 text-left block">
                  <div class="text-emerald-400 font-semibold">1. Standard Login</div>
                  <div class="text-slate-500 text-[10px]">Low risk &rarr; Immediate access</div>
                </a>
                <a href="/login?simulate=suspicious" class="p-2 rounded bg-slate-900 hover:bg-slate-700 text-left block">
                  <div class="text-amber-400 font-semibold">2. Suspicious Login</div>
                  <div class="text-slate-500 text-[10px]">Unfamiliar IP &rarr; Step-Up MFA</div>
                </a>
              </div>
            </div>
          </div>
        </div>
        """
        return render_html(body)

    # User is logged in: show dashboard
    risk_score = session.get("risk_score", 0)
    risk_color = "emerald" if risk_score < 40 else ("amber" if risk_score < 75 else "rose")

    body = f"""
    <div class="bg-slate-800 border border-slate-700 rounded-2xl p-8 shadow-2xl">
      <div class="flex items-center justify-between pb-6 border-b border-slate-700">
        <div>
          <h2 class="text-xl font-bold text-white">Welcome, {session.get('email', 'Faculty Member')}</h2>
          <p class="text-xs text-slate-400 font-mono mt-0.5">UID: {session.get('user_id', 'unknown')}</p>
        </div>
        <div class="text-right">
          <span class="inline-block px-3 py-1 rounded-full text-xs font-semibold bg-{risk_color}-950 text-{risk_color}-400 border border-{risk_color}-800">
            Risk Score: {risk_score}/100
          </span>
        </div>
      </div>

      <div class="py-6 space-y-4">
        <div class="bg-slate-900 p-4 rounded-xl border border-slate-700/80">
          <div class="text-xs font-semibold text-slate-400 uppercase tracking-wider mb-2">Active SentinelAccessGrant</div>
          <div class="text-xs text-indigo-400 font-mono break-all">{session.get('grant_id', 'N/A')}</div>
        </div>

        <div class="grid grid-cols-2 gap-4 text-xs">
          <div class="bg-slate-900 p-3 rounded-lg border border-slate-800">
            <span class="text-slate-500 block">Organization</span>
            <span class="font-mono text-slate-300 font-medium">{session.get('org_id', 'Default')}</span>
          </div>
          <div class="bg-slate-900 p-3 rounded-lg border border-slate-800">
            <span class="text-slate-500 block">Gate Status</span>
            <span class="text-emerald-400 font-semibold">{session.get('action', 'ALLOW')} (Active)</span>
          </div>
        </div>
      </div>

      <div class="pt-4 border-t border-slate-700 flex justify-between items-center">
        <span class="text-xs text-slate-500">Session expires in 60 minutes</span>
        <a href="/logout" class="px-4 py-2 bg-slate-700 hover:bg-slate-600 text-white rounded-lg text-xs font-medium transition">
          Sign Out
        </a>
      </div>
    </div>
    """
    return render_html(body)


@app.get("/login")
async def login(simulate: Optional[str] = None):
    verifier, challenge = generate_pkce()
    state = secrets.token_urlsafe(16)
    pkce_verifiers[state] = verifier

    # Build authorize URL
    authz_params = {
        "client_id": CLIENT_ID,
        "redirect_uri": CALLBACK_URL,
        "response_type": "code",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": state,
    }
    if simulate == "suspicious":
        authz_params["simulation_ip"] = "198.51.100.99"
    elif simulate == "normal":
        authz_params["simulation_ip"] = "127.0.0.1"

    query = "&".join(f"{k}={v}" for k, v in authz_params.items())
    return RedirectResponse(f"{SENTINEL_API_URL}/api/v1/oauth/authorize?{query}")


@app.get("/callback")
async def callback(
    request: Request,
    code: Optional[str] = None,
    state: Optional[str] = None,
    error: Optional[str] = None,
    error_description: Optional[str] = None,
    challenge_required: Optional[bool] = None,
    challenge_id: Optional[str] = None,
):
    # 1. Handle Blocked access
    if error == "access_denied":
        body = f"""
        <div class="bg-rose-950/40 border border-rose-800 rounded-2xl p-8 shadow-2xl text-center">
          <div class="w-16 h-16 bg-rose-500/20 text-rose-400 rounded-2xl flex items-center justify-center mx-auto mb-6 text-2xl font-bold">
            🚫
          </div>
          <h2 class="text-2xl font-bold text-rose-300 mb-2">Access Denied by SentinelAuth</h2>
          <p class="text-sm text-rose-200/80 mb-6">{error_description or 'Login attempt flagged as critical security anomaly. Access has been blocked.'}</p>
          <div class="bg-slate-900/80 p-4 rounded-xl border border-rose-900/60 text-xs text-left mb-6 font-mono text-slate-400">
            <div>Incident: SEV-1_UNAUTHORIZED_SUSPICIOUS_LOGIN</div>
            <div>Action: ACCESS_TERMINATED</div>
          </div>
          <a href="/" class="px-5 py-2.5 bg-slate-800 hover:bg-slate-700 text-white rounded-xl text-xs font-medium">
            Return to Portal
          </a>
        </div>
        """
        return render_html(body, title="Security Block — Meridian Portal")

    # 2. Handle Step-Up MFA Challenge
    if challenge_required:
        body = f"""
        <div class="bg-slate-800 border border-amber-800/80 rounded-2xl p-8 shadow-2xl">
          <div class="w-12 h-12 bg-amber-500/10 border border-amber-500/20 text-amber-400 rounded-xl flex items-center justify-center mb-4 text-xl">
            🔐
          </div>
          <h2 class="text-xl font-bold text-white mb-1">Step-Up Authentication Required</h2>
          <p class="text-xs text-slate-400 mb-6">Unfamiliar network or anomalous device detected. Please verify your identity using your Authenticator App TOTP code or emergency recovery code.</p>
          
          <form action="/verify-mfa" method="POST" class="space-y-4">
            <input type="hidden" name="challenge_id" value="{challenge_id}" />
            <div>
              <label class="block text-xs font-medium text-slate-300 mb-1">Verification Code</label>
              <input type="text" name="code" placeholder="123456 or ABCD-1234" required class="w-full bg-slate-900 border border-slate-700 rounded-xl px-4 py-3 text-white font-mono text-center tracking-widest focus:outline-none focus:border-indigo-500" />
            </div>
            <button type="submit" class="w-full py-3 bg-indigo-600 hover:bg-indigo-500 text-white rounded-xl text-sm font-semibold transition">
              Verify & Proceed
            </button>
          </form>
        </div>
        """
        return render_html(body, title="Step-Up Verification")

    # 3. Handle Code Exchange
    if not code or not state:
        return render_html("<div class='text-rose-400'>Missing authorization code or state parameter.</div>")

    verifier = pkce_verifiers.pop(state, None)
    if not verifier:
        return render_html("<div class='text-rose-400'>Invalid state or expired PKCE session.</div>")

    # Exchange code for token with SentinelAuth
    async with httpx.AsyncClient() as client:
        token_resp = await client.post(
            f"{SENTINEL_API_URL}/api/v1/oauth/token",
            json={
                "grantType": "authorization_code",
                "clientId": CLIENT_ID,
                "clientSecret": CLIENT_SECRET,
                "code": code,
                "codeVerifier": verifier,
                "redirectUri": CALLBACK_URL,
            },
        )

    if token_resp.status_code != 200:
        return render_html(f"<div class='text-rose-400'>Token exchange failed: {token_resp.text}</div>")

    token_data = token_resp.json()
    session_id = secrets.token_hex(24)
    sessions[session_id] = {
        "email": token_data["user"]["email"],
        "user_id": token_data["user"]["id"],
        "org_id": token_data["user"]["organizationId"],
        "grant_id": token_data["grantId"],
        "access_token": token_data["accessToken"],
        "risk_score": token_data["riskScore"],
        "action": token_data["recommendedAction"],
    }

    response = RedirectResponse("/", status_code=302)
    response.set_cookie(key="meridian_session", value=session_id, httponly=True, samesite="lax")
    return response


@app.post("/verify-mfa")
async def verify_mfa(request: Request):
    form = await request.form()
    challenge_id = form.get("challenge_id")
    code = form.get("code")

    async with httpx.AsyncClient() as client:
        # Try TOTP verification
        verify_resp = await client.post(
            f"{SENTINEL_API_URL}/api/v1/auth/challenge/verify",
            json={"challengeId": challenge_id, "code": code},
        )
        if verify_resp.status_code != 200:
            # Try Recovery Code verification
            verify_resp = await client.post(
                f"{SENTINEL_API_URL}/api/v1/auth/recovery-codes/verify",
                json={"challengeId": challenge_id, "recoveryCode": code},
            )

    if verify_resp.status_code != 200:
        return render_html(f"""
        <div class="bg-rose-950/40 border border-rose-800 rounded-2xl p-8 shadow-2xl text-center">
          <div class="text-rose-400 font-bold mb-4">Verification Failed</div>
          <p class="text-xs text-rose-300 mb-6">{verify_resp.text}</p>
          <a href="/" class="px-4 py-2 bg-slate-800 text-white rounded-lg text-xs">Try Again</a>
        </div>
        """)

    # Grant approved! Store session
    session_id = secrets.token_hex(24)
    res_data = verify_resp.json()
    sessions[session_id] = {
        "email": "faculty.verified@meridian.edu",
        "user_id": "verified-mfa-user",
        "org_id": "meridian-org",
        "grant_id": res_data.get("grantId", "mfa-grant"),
        "risk_score": 25,
        "action": "ALLOW",
    }
    response = RedirectResponse("/", status_code=302)
    response.set_cookie(key="meridian_session", value=session_id, httponly=True, samesite="lax")
    return response


@app.get("/logout")
async def logout(request: Request):
    session_id = request.cookies.get("meridian_session")
    if session_id in sessions:
        del sessions[session_id]

    response = RedirectResponse("/", status_code=302)
    response.delete_cookie("meridian_session")
    return response


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8080)
