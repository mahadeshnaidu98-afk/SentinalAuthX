"""
SentinelAuth X — OAuth 2.0 PKCE & External Application Integration Service (RFC 7636).
Manages application registration, OAuth authorization code flows with PKCE,
token exchange, and token introspection for third-party protected portals.
"""

import base64
import hashlib
import hmac
import secrets
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse, urlencode

from sqlalchemy.ext.asyncio import AsyncSession

from app.auth import AuthenticationError
from app.db.models import ProtectedAppDB, OAuthAuthorizationCodeDB
from app.repositories.app_repository import AppRepository
from app.repositories.oauth_repository import OAuthRepository
from app.repositories.audit_log_repository import AuditLogRepository
from app.services.gate_service import GateService


class OAuthService:
    """Orchestrates external client application integration and OAuth 2.0 PKCE flows."""

    # In-memory stores for testing / SQLite fallback
    _in_memory_apps: Dict[str, Dict[str, Any]] = {}
    _in_memory_codes: Dict[str, Dict[str, Any]] = {}

    # =========================================================================
    # 1. APPLICATION REGISTRATION & MANAGEMENT
    # =========================================================================

    @classmethod
    async def register_application(
        cls,
        db: Optional[AsyncSession],
        organization_id: str,
        name: str,
        app_type: str = "web_app",
        allowed_callback_urls: Optional[List[str]] = None,
        created_by: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Registers a new client application under an organization.
        Returns application details and the raw client_secret once.
        """
        callbacks = allowed_callback_urls or []
        for url in callbacks:
            parsed = urlparse(url)
            if not parsed.scheme or not parsed.netloc:
                raise AuthenticationError(
                    f"Invalid callback URL format: {url}",
                    error_code="invalid_callback_url",
                    status_code=400,
                )

        client_id, client_secret = AppRepository.generate_client_credentials()
        secret_hash = AppRepository.hash_client_secret(client_secret)
        app_id = str(secrets.token_hex(16))
        now = datetime.now(timezone.utc)

        if db is not None:
            try:
                db_app, client_secret = await AppRepository.create_app(
                    db=db,
                    organization_id=organization_id,
                    name=name,
                    app_type=app_type,
                    allowed_callback_urls=callbacks,
                    created_by=created_by,
                    metadata=metadata,
                )
                app_id = db_app.id
                client_id = db_app.client_id
                created_at = db_app.created_at.isoformat()
            except Exception:
                # If DB insert fails (e.g., table missing), record in memory
                created_at = now.isoformat()
        else:
            created_at = now.isoformat()

        # Cache in memory
        cls._in_memory_apps[client_id] = {
            "id": app_id,
            "organization_id": organization_id,
            "name": name,
            "app_type": app_type,
            "client_id": client_id,
            "client_secret_hash": secret_hash,
            "allowed_callback_urls": callbacks,
            "is_active": True,
            "created_by": created_by,
            "created_at": created_at,
            "updated_at": created_at,
        }

        if db is not None:
            try:
                await AuditLogRepository.create_audit_log(
                    db=db,
                    organization_id=organization_id,
                    actor_id=created_by,
                    action="PROTECTED_APP_REGISTERED",
                    resource_type="protected_app",
                    resource_id=app_id,
                    details={"name": name, "client_id": client_id, "app_type": app_type},
                )
            except Exception:
                pass

        return {
            "id": app_id,
            "organizationId": organization_id,
            "name": name,
            "appType": app_type,
            "clientId": client_id,
            "clientSecret": client_secret,
            "allowedCallbackUrls": callbacks,
            "isActive": True,
            "createdAt": created_at,
        }

    @classmethod
    async def list_applications(
        cls,
        db: Optional[AsyncSession],
        organization_id: str,
    ) -> List[Dict[str, Any]]:
        """Lists all registered protected applications for an organization."""
        results = []
        if db is not None:
            try:
                apps = await AppRepository.list_apps(db, organization_id=organization_id)
                for a in apps:
                    results.append({
                        "id": str(a.id),
                        "organizationId": str(a.organization_id),
                        "name": a.name,
                        "appType": a.app_type,
                        "clientId": a.client_id,
                        "allowedCallbackUrls": a.allowed_callback_urls or [],
                        "isActive": a.is_active,
                        "createdAt": a.created_at.isoformat(),
                        "updatedAt": a.updated_at.isoformat(),
                    })
                return results
            except Exception:
                pass

        # Fallback to in-memory
        for app in cls._in_memory_apps.values():
            if app["organization_id"] == organization_id and app["is_active"]:
                results.append({
                    "id": app["id"],
                    "organizationId": app["organization_id"],
                    "name": app["name"],
                    "appType": app["app_type"],
                    "clientId": app["client_id"],
                    "allowedCallbackUrls": app["allowed_callback_urls"],
                    "isActive": app["is_active"],
                    "createdAt": app["created_at"],
                    "updatedAt": app["updated_at"],
                })
        return results

    @classmethod
    async def get_application_by_client_id(
        cls,
        db: Optional[AsyncSession],
        client_id: str,
    ) -> Optional[Dict[str, Any]]:
        """Retrieves protected application metadata by client_id."""
        if db is not None:
            try:
                db_app = await AppRepository.get_app_by_client_id(db, client_id=client_id)
                if db_app:
                    return {
                        "id": str(db_app.id),
                        "organization_id": str(db_app.organization_id),
                        "name": db_app.name,
                        "app_type": db_app.app_type,
                        "client_id": db_app.client_id,
                        "client_secret_hash": db_app.client_secret_hash,
                        "allowed_callback_urls": db_app.allowed_callback_urls or [],
                        "is_active": db_app.is_active,
                    }
            except Exception:
                pass

        return cls._in_memory_apps.get(client_id)

    @classmethod
    async def delete_application(
        cls,
        db: Optional[AsyncSession],
        organization_id: str,
        app_id: str,
        actor_id: Optional[str] = None,
    ) -> bool:
        """Deletes/deactivates an application."""
        deleted = False
        if db is not None:
            try:
                deleted = await AppRepository.delete_app(db, organization_id=organization_id, app_id=app_id)
            except Exception:
                pass

        for cid, app in list(cls._in_memory_apps.items()):
            if app["organization_id"] == organization_id and app["id"] == app_id:
                del cls._in_memory_apps[cid]
                deleted = True

        if deleted and db is not None:
            try:
                await AuditLogRepository.create_audit_log(
                    db=db,
                    organization_id=organization_id,
                    actor_id=actor_id,
                    action="PROTECTED_APP_DELETED",
                    resource_type="protected_app",
                    resource_id=app_id,
                    details={"status": "DELETED"},
                )
            except Exception:
                pass

        return deleted

    # =========================================================================
    # 2. PKCE HELPER FUNCTIONS (RFC 7636)
    # =========================================================================

    @staticmethod
    def calculate_code_challenge(code_verifier: str) -> str:
        """Computes BASE64URL-ENCODE(SHA256(ASCII(code_verifier))) without padding."""
        digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
        return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")

    @classmethod
    def verify_code_challenge(cls, code_verifier: str, code_challenge: str) -> bool:
        """Verifies code_verifier against code_challenge using constant-time comparison."""
        computed = cls.calculate_code_challenge(code_verifier)
        return hmac.compare_digest(computed, code_challenge.rstrip("="))

    # =========================================================================
    # 3. OAUTH 2.0 PKCE AUTHORIZATION FLOW
    # =========================================================================

    @classmethod
    async def validate_authorize_request(
        cls,
        db: Optional[AsyncSession],
        client_id: str,
        redirect_uri: str,
        response_type: str,
        code_challenge: str,
        code_challenge_method: str = "S256",
    ) -> Dict[str, Any]:
        """
        Validates OAuth 2.0 PKCE authorization request parameters.
        Returns the registered application if valid.
        """
        if response_type != "code":
            raise AuthenticationError(
                "Unsupported response_type. Only 'code' is supported.",
                error_code="unsupported_response_type",
                status_code=400,
            )

        if code_challenge_method != "S256":
            raise AuthenticationError(
                "Only 'S256' code_challenge_method is supported.",
                error_code="invalid_request",
                status_code=400,
            )

        if not code_challenge or len(code_challenge) < 32:
            raise AuthenticationError(
                "Missing or invalid PKCE code_challenge.",
                error_code="invalid_request",
                status_code=400,
            )

        app = await cls.get_application_by_client_id(db, client_id=client_id)
        if not app:
            raise AuthenticationError(
                "Invalid client_id. Application not found.",
                error_code="invalid_client",
                status_code=401,
            )

        if not app.get("is_active", True):
            raise AuthenticationError(
                "Client application is deactivated.",
                error_code="unauthorized_client",
                status_code=403,
            )

        # Validate redirect_uri against whitelist
        allowed_urls = app.get("allowed_callback_urls", [])
        clean_redirect = redirect_uri.strip().rstrip("/")
        matched = any(clean_redirect == u.strip().rstrip("/") for u in allowed_urls)

        if not matched and allowed_urls:
            raise AuthenticationError(
                f"redirect_uri '{redirect_uri}' is not registered for this client application.",
                error_code="invalid_redirect_uri",
                status_code=400,
            )

        return app

    @classmethod
    async def issue_authorization_code(
        cls,
        db: Optional[AsyncSession],
        app: Dict[str, Any],
        user: Dict[str, Any],
        organization_id: str,
        redirect_uri: str,
        code_challenge: str,
        code_challenge_method: str = "S256",
        session_binding: str = "unbound",
        risk_score: int = 0,
        recommended_action: str = "ALLOW",
        login_event_id: Optional[str] = None,
        lifespan_seconds: int = 600,
    ) -> str:
        """
        Generates and stores a single-use authorization code bound to PKCE parameters.
        """
        user_id = str(user.get("id") or user.get("sub"))
        client_id = app["client_id"]
        code = OAuthRepository.generate_authorization_code()
        now = datetime.now(timezone.utc)
        expires_at = now.timestamp() + lifespan_seconds

        if db is not None:
            try:
                rec = await OAuthRepository.create_code(
                    db=db,
                    client_id=client_id,
                    organization_id=organization_id,
                    user_id=user_id,
                    redirect_uri=redirect_uri,
                    code_challenge=code_challenge,
                    code_challenge_method=code_challenge_method,
                    session_binding=session_binding,
                    risk_score=risk_score,
                    recommended_action=recommended_action,
                    login_event_id=login_event_id,
                    lifespan_seconds=lifespan_seconds,
                )
                code = rec.code
            except Exception:
                pass

        # In-memory storage for immediate verification / SQLite mode
        cls._in_memory_codes[code] = {
            "code": code,
            "client_id": client_id,
            "organization_id": organization_id,
            "user_id": user_id,
            "user_email": user.get("email", ""),
            "redirect_uri": redirect_uri,
            "code_challenge": code_challenge,
            "code_challenge_method": code_challenge_method,
            "session_binding": session_binding,
            "risk_score": risk_score,
            "recommended_action": recommended_action,
            "login_event_id": login_event_id,
            "is_consumed": False,
            "expires_at": expires_at,
        }

        return code

    @classmethod
    async def exchange_code_for_token(
        cls,
        db: Optional[AsyncSession],
        grant_type: str,
        client_id: str,
        code: str,
        code_verifier: str,
        redirect_uri: str,
        client_secret: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Exchanges a single-use authorization code + PKCE code_verifier for an access token.
        RFC 7636 validation:
        1. Verify grant_type == 'authorization_code'
        2. Verify code exists, not consumed, not expired
        3. Verify code was issued to this client_id and redirect_uri
        4. If client_secret is registered for this client, verify client_secret
        5. Verify code_verifier against code_challenge using SHA256
        6. Mark code consumed
        7. Issue application-bound access token & grant
        """
        if grant_type != "authorization_code":
            raise AuthenticationError(
                "Unsupported grant_type. Expected 'authorization_code'.",
                error_code="unsupported_grant_type",
                status_code=400,
            )

        # Lookup app
        app = await cls.get_application_by_client_id(db, client_id=client_id)
        if not app:
            raise AuthenticationError(
                "Client application not found.",
                error_code="invalid_client",
                status_code=401,
            )

        if not app.get("is_active", True):
            raise AuthenticationError(
                "Client application is deactivated.",
                error_code="unauthorized_client",
                status_code=403,
            )

        # If app has a registered secret and caller provided one, verify it
        if app.get("client_secret_hash"):
            if not client_secret:
                raise AuthenticationError(
                    "Missing client_secret for confidential client.",
                    error_code="invalid_client",
                    status_code=401,
                )
            if not AppRepository.verify_client_secret(client_secret, app["client_secret_hash"]):
                raise AuthenticationError(
                    "Invalid client_secret.",
                    error_code="invalid_client",
                    status_code=401,
                )

        # Lookup code
        code_data = None
        db_code = None

        if db is not None:
            try:
                db_code = await OAuthRepository.get_code(db, code=code)
                if db_code:
                    code_data = {
                        "code": db_code.code,
                        "client_id": db_code.client_id,
                        "organization_id": str(db_code.organization_id),
                        "user_id": str(db_code.user_id),
                        "redirect_uri": db_code.redirect_uri,
                        "code_challenge": db_code.code_challenge,
                        "code_challenge_method": db_code.code_challenge_method,
                        "session_binding": db_code.session_binding,
                        "risk_score": db_code.risk_score,
                        "recommended_action": db_code.recommended_action,
                        "login_event_id": str(db_code.login_event_id) if db_code.login_event_id else None,
                        "is_consumed": db_code.is_consumed,
                        "expires_at": db_code.expires_at.timestamp(),
                    }
            except Exception:
                pass

        if not code_data:
            code_data = cls._in_memory_codes.get(code)

        if not code_data:
            raise AuthenticationError(
                "Invalid or expired authorization code.",
                error_code="invalid_grant",
                status_code=400,
            )

        # Check consumed
        if code_data.get("is_consumed", False):
            raise AuthenticationError(
                "Authorization code has already been consumed.",
                error_code="invalid_grant",
                status_code=400,
            )

        # Check expiration
        now = time.time()
        if code_data.get("expires_at", 0) < now:
            raise AuthenticationError(
                "Authorization code has expired.",
                error_code="invalid_grant",
                status_code=400,
            )

        # Check client_id binding
        if code_data.get("client_id") != client_id:
            raise AuthenticationError(
                "Authorization code was not issued to this client_id.",
                error_code="invalid_grant",
                status_code=400,
            )

        # Check redirect_uri binding
        if code_data.get("redirect_uri").rstrip("/") != redirect_uri.rstrip("/"):
            raise AuthenticationError(
                "redirect_uri does not match authorization request.",
                error_code="invalid_grant",
                status_code=400,
            )

        # PKCE S256 verification
        stored_challenge = code_data.get("code_challenge", "")
        if not cls.verify_code_challenge(code_verifier, stored_challenge):
            raise AuthenticationError(
                "PKCE code_verifier does not match code_challenge.",
                error_code="invalid_grant",
                status_code=400,
            )

        # Bind PostgreSQL tenant context before mutating code status or issuing grant
        if db is not None:
            from app.db.session import is_postgresql_session, set_session_tenant_context
            if is_postgresql_session(db):
                await set_session_tenant_context(
                    db,
                    user_id=code_data["user_id"],
                    org_id=code_data["organization_id"],
                )

        # Mark code consumed
        if db is not None and db_code:
            try:
                await OAuthRepository.mark_consumed(db, db_code)
            except Exception:
                pass
        if code in cls._in_memory_codes:
            cls._in_memory_codes[code]["is_consumed"] = True

        # Generate SentinelAccessGrant bound to this application
        user_actor = {
            "id": code_data["user_id"],
            "email": code_data.get("user_email") or f"{code_data['user_id']}@sentinelauth.io",
        }
        organization_id = code_data["organization_id"]

        grant_result = await GateService.create_authorization_grant(
            db=db,
            actor=user_actor,
            organization_id=organization_id,
            login_event_id=code_data.get("login_event_id"),
            risk_score=code_data.get("risk_score", 0),
            recommended_action=code_data.get("recommended_action", "ALLOW"),
            bearer_token=None,
            lifespan_seconds=3600,  # 1 hour external app token
        )

        return {
            "accessToken": grant_result["grant"],
            "tokenType": "Bearer",
            "expiresIn": 3600,
            "scope": "openid profile email",
            "user": {
                "id": code_data["user_id"],
                "email": user_actor["email"],
                "organizationId": organization_id,
            },
            "grantId": grant_result["grantId"],
            "riskScore": code_data.get("risk_score", 0),
            "recommendedAction": code_data.get("recommended_action", "ALLOW"),
        }

    @classmethod
    async def introspect_token(
        cls,
        token: str,
        db: Optional[AsyncSession] = None,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Token introspection endpoint (RFC 7662).
        Verifies token validity, active status, risk score, and user claims.
        """
        if not token:
            return {"active": False}

        try:
            claims = await GateService.verify_authorization_grant(
                grant_token=token,
                db=db,
            )
            return {
                "active": True,
                "scope": "openid profile email",
                "clientId": client_id,
                "userId": claims.get("sub"),
                "userEmail": claims.get("email"),
                "organizationId": claims.get("org_id"),
                "riskScore": claims.get("risk_score"),
                "recommendedAction": claims.get("recommended_action"),
                "exp": claims.get("exp"),
            }
        except Exception:
            return {"active": False}
