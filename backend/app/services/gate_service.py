"""
SentinelAuth X — Active Gatekeeper & Access Enforcement Service.
Orchestrates cryptographic authorization grants, step-up MFA challenges, and session revocation.
Supports both PostgreSQL persistence and in-memory mode for test isolation.
"""

import os
import hashlib
import time
import uuid
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Set, Tuple

import jwt
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth import get_jwt_verification_secret, AuthenticationError
from app.services.totp_service import TOTPService
from app.repositories.challenge_repository import ChallengeRepository
from app.repositories.grant_repository import GrantRepository
from app.repositories.audit_log_repository import AuditLogRepository
from app.repositories.recovery_code_repository import RecoveryCodeRepository
from app.repositories.lockout_repository import LockoutRepository


class GateService:
    GRANT_ISSUER = "sentinelauth-access-gate"
    GRANT_AUDIENCE = "sentinelauth-protected-api"
    DEFAULT_GRANT_LIFESPAN_SECONDS = 900  # 15 minutes
    DEFAULT_CHALLENGE_LIFESPAN_SECONDS = 300  # 5 minutes
    MAX_CHALLENGE_ATTEMPTS = 3

    # In-memory stores for testing or fallback
    _in_memory_grants: Dict[str, Dict[str, Any]] = {}
    _in_memory_challenges: Dict[str, Dict[str, Any]] = {}
    _in_memory_recovery_codes: Dict[Tuple[str, str], Set[str]] = {}
    _in_memory_lockouts: Dict[Tuple[str, str], Dict[str, Any]] = {}
    _revoked_grant_ids: Set[str] = set()

    @classmethod
    def get_grant_signing_secret(cls) -> str:
        """
        Returns the current active HMAC signing secret for grants.
        In production, requires a dedicated 32+ byte SENTINEL_GRANT_SECRET_CURRENT.
        """
        from app.auth import is_development_or_test_env, ConfigurationError
        sec = os.getenv("SENTINEL_GRANT_SECRET_CURRENT")
        if sec and sec.strip():
            trimmed = sec.strip()
            if not is_development_or_test_env() and len(trimmed.encode("utf-8")) < 32:
                raise ConfigurationError(
                    "SENTINEL_GRANT_SECRET_CURRENT must be at least 32 bytes in production."
                )
            return trimmed
        if not is_development_or_test_env():
            raise ConfigurationError(
                "SENTINEL_GRANT_SECRET_CURRENT is missing in production environment."
            )
        return get_jwt_verification_secret()

    @classmethod
    def get_grant_verification_secrets(cls) -> List[str]:
        """
        Returns the ordered list of HMAC secrets to try for verification (current, then previous).
        When SENTINEL_GRANT_SECRET_CURRENT is configured, never falls back to SUPABASE_JWT_SECRET.
        """
        secrets_list: List[str] = []
        current = os.getenv("SENTINEL_GRANT_SECRET_CURRENT")
        if current and current.strip():
            secrets_list.append(current.strip())
        else:
            secrets_list.append(cls.get_grant_signing_secret())

        previous = os.getenv("SENTINEL_GRANT_SECRET_PREVIOUS")
        if previous and previous.strip() and previous.strip() not in secrets_list:
            secrets_list.append(previous.strip())

        return secrets_list

    @classmethod
    def compute_session_binding(cls, bearer_token: Optional[str]) -> str:
        """Computes a deterministic SHA-256 digest of the Bearer access token."""
        if not bearer_token:
            return "unbound-session"
        clean = bearer_token.strip()
        if clean.lower().startswith("bearer "):
            clean = clean[7:].strip()
        return hashlib.sha256(clean.encode("utf-8")).hexdigest()

    @classmethod
    async def create_authorization_grant(
        cls,
        db: Optional[AsyncSession],
        actor: Dict[str, Any],
        organization_id: str,
        login_event_id: Optional[str],
        risk_score: int,
        recommended_action: str,
        bearer_token: Optional[str],
        lifespan_seconds: int = DEFAULT_GRANT_LIFESPAN_SECONDS,
    ) -> Dict[str, Any]:
        """
        Issues a cryptographically signed SentinelAuth Authorization Grant.
        Binds user identity, authorized organization, session token digest, risk score, and expiration.
        """
        grant_id = str(uuid.uuid4())
        now = int(time.time())
        exp = now + lifespan_seconds
        expires_at_dt = datetime.fromtimestamp(exp, tz=timezone.utc)
        expires_at_iso = expires_at_dt.isoformat()

        session_binding = cls.compute_session_binding(bearer_token)
        user_id = str(actor["id"])
        user_email = actor.get("email") or ""

        is_restricted = (recommended_action == "FLAG_FOR_REVIEW")
        claims = {
            "v": 1,
            "jti": grant_id,
            "sub": user_id,
            "email": user_email,
            "org_id": organization_id,
            "session_binding": session_binding,
            "login_event_id": login_event_id,
            "risk_score": risk_score,
            "recommended_action": recommended_action,
            "policy": "RESTRICTED" if is_restricted else "STANDARD",
            "scope": "restricted" if is_restricted else "full",
            "status": "APPROVED",
            "iss": cls.GRANT_ISSUER,
            "aud": cls.GRANT_AUDIENCE,
            "iat": now,
            "exp": exp,
        }

        secret = cls.get_grant_signing_secret()
        grant_jwt = jwt.encode(claims, secret, algorithm="HS256")

        # Persist in DB if available
        if db is not None:
            try:
                await GrantRepository.create_grant(
                    db=db,
                    grant_id=grant_id,
                    organization_id=organization_id,
                    user_id=user_id,
                    login_event_id=login_event_id,
                    session_binding=session_binding,
                    risk_score=risk_score,
                    recommended_action=recommended_action,
                    expires_at=expires_at_dt,
                )
            except Exception:
                pass

        # In-memory store
        cls._in_memory_grants[grant_id] = {
            "id": grant_id,
            "organization_id": organization_id,
            "user_id": user_id,
            "session_binding": session_binding,
            "status": "APPROVED",
            "expires_at": expires_at_dt,
        }

        return {
            "grant": grant_jwt,
            "grantId": grant_id,
            "expiresAt": expires_at_iso,
        }

    @classmethod
    async def create_step_up_challenge(
        cls,
        db: Optional[AsyncSession],
        organization_id: str,
        user_id: str,
        user_email: str,
        login_event_id: Optional[str],
        lifespan_seconds: int = DEFAULT_CHALLENGE_LIFESPAN_SECONDS,
    ) -> Dict[str, Any]:
        """
        Creates a real RFC 6238 TOTP challenge bound to the user, tenant, and pending login event.
        """
        challenge_id = str(uuid.uuid4())
        secret = TOTPService.generate_secret()
        now = datetime.now(timezone.utc)
        expires_at_dt = now + timedelta(seconds=lifespan_seconds)
        expires_at_iso = expires_at_dt.isoformat()

        if db is not None:
            try:
                challenge_record = await ChallengeRepository.create_challenge(
                    db=db,
                    organization_id=organization_id,
                    user_id=user_id,
                    login_event_id=login_event_id,
                    secret=secret,
                    challenge_type="TOTP",
                    expires_in_seconds=lifespan_seconds,
                    max_attempts=cls.MAX_CHALLENGE_ATTEMPTS,
                )
                challenge_id = challenge_record.id
            except Exception:
                pass

        # In-memory store
        cls._in_memory_challenges[challenge_id] = {
            "id": challenge_id,
            "organization_id": organization_id,
            "user_id": user_id,
            "secret": secret,
            "expires_at": expires_at_dt,
            "attempts": 0,
            "max_attempts": cls.MAX_CHALLENGE_ATTEMPTS,
            "is_verified": False,
            "is_consumed": False,
            "login_event_id": login_event_id,
        }

        totp_uri = TOTPService.get_provisioning_uri(secret, user_email)

        return {
            "challengeId": challenge_id,
            "challengeType": "TOTP",
            "expiresAt": expires_at_iso,
            "totpUri": totp_uri,
            "qrSecret": secret,
        }

    @classmethod
    async def verify_step_up_challenge(
        cls,
        db: Optional[AsyncSession],
        challenge_id: str,
        code: str,
        actor: Dict[str, Any],
        organization_id: str,
        bearer_token: Optional[str],
    ) -> Dict[str, Any]:
        """
        Verifies a user's submitted TOTP code against the registered challenge.
        Enforces tenant isolation, user binding, expiration, replay protection, and rate limiting.
        """
        now = datetime.now(timezone.utc)
        user_id = str(actor["id"])

        # 1. Fetch challenge record
        db_challenge = None
        mem_challenge = cls._in_memory_challenges.get(challenge_id)

        if db is not None:
            try:
                db_challenge = await ChallengeRepository.get_challenge(
                    db=db,
                    challenge_id=challenge_id,
                    organization_id=organization_id,
                )
            except Exception:
                pass

        if not db_challenge and not mem_challenge:
            raise AuthenticationError(
                "Challenge not found or invalid tenant scope.",
                error_code="challenge_not_found",
                status_code=404,
            )

        # Unify access to challenge attributes
        c_org_id = db_challenge.organization_id if db_challenge else mem_challenge["organization_id"]
        c_user_id = str(db_challenge.user_id if db_challenge else mem_challenge["user_id"])
        c_secret = db_challenge.secret if db_challenge else mem_challenge["secret"]
        c_expires_at = db_challenge.expires_at if db_challenge else mem_challenge["expires_at"]
        c_attempts = db_challenge.attempts if db_challenge else mem_challenge["attempts"]
        c_max_attempts = db_challenge.max_attempts if db_challenge else mem_challenge["max_attempts"]
        c_consumed = db_challenge.is_consumed if db_challenge else mem_challenge["is_consumed"]
        c_event_id = db_challenge.login_event_id if db_challenge else mem_challenge.get("login_event_id")

        # 2. Strict Tenant and User Identity Isolation
        if c_org_id != organization_id:
            raise AuthenticationError(
                "Cross-tenant challenge verification forbidden.",
                error_code="cross_tenant_challenge_forbidden",
                status_code=403,
            )
        if c_user_id != user_id:
            raise AuthenticationError(
                "Challenge does not belong to the authenticated user.",
                error_code="challenge_user_mismatch",
                status_code=403,
            )

        # 2b. Check Account Lockout (Brute-Force Protection)
        if db is not None:
            try:
                is_locked, locked_until, _ = await LockoutRepository.is_account_locked(
                    db=db,
                    organization_id=organization_id,
                    user_id=user_id,
                )
                if is_locked and locked_until:
                    rem_sec = max(1, int((locked_until - now).total_seconds()))
                    raise AuthenticationError(
                        f"Account is temporarily locked due to repeated failed verification attempts. Try again in {max(1, rem_sec // 60)} minute(s).",
                        error_code="account_locked",
                        status_code=403,
                    )
            except AuthenticationError:
                raise
            except Exception:
                pass

        # In-memory lockout check
        mem_lock = cls._in_memory_lockouts.get((organization_id, user_id))
        if mem_lock and mem_lock.get("locked_until") and mem_lock["locked_until"] > now:
            raise AuthenticationError(
                "Account is temporarily locked due to repeated failed verification attempts.",
                error_code="account_locked",
                status_code=403,
            )

        # 3. Check replay / consumed status
        if c_consumed:
            raise AuthenticationError(
                "Challenge has already been consumed and cannot be reused.",
                error_code="challenge_already_consumed",
                status_code=403,
            )

        # 4. Check expiration
        if c_expires_at < now:
            raise AuthenticationError(
                "Challenge has expired. Please initiate a new authentication flow.",
                error_code="challenge_expired",
                status_code=403,
            )

        # 5. Check attempt rate limit
        if c_attempts >= c_max_attempts:
            if db is not None and db_challenge:
                try:
                    await ChallengeRepository.mark_verified(db, db_challenge)  # burns challenge
                except Exception:
                    pass
            if mem_challenge:
                mem_challenge["is_consumed"] = True

            raise AuthenticationError(
                "Maximum verification attempts exceeded. Challenge permanently locked.",
                error_code="challenge_locked",
                status_code=403,
            )

        # 6. Verify TOTP code
        is_valid = TOTPService.verify_code(secret=c_secret, code=code)

        if not is_valid:
            # Increment failed attempts
            new_attempts = c_attempts + 1
            if db is not None and db_challenge:
                try:
                    await ChallengeRepository.record_attempt(db, db_challenge)
                except Exception:
                    pass
            if mem_challenge:
                mem_challenge["attempts"] = new_attempts

            remaining = max(0, c_max_attempts - new_attempts)

            if remaining == 0:
                if db is not None:
                    try:
                        await AuditLogRepository.create_audit_log(
                            db=db,
                            organization_id=organization_id,
                            actor_id=user_id,
                            action="MFA_CHALLENGE_EXHAUSTED",
                            resource_type="auth_challenge",
                            resource_id=challenge_id,
                            details={"attempts": new_attempts, "status": "LOCKED"},
                        )
                    except Exception:
                        pass
                raise AuthenticationError(
                    "Invalid verification code. Maximum attempts reached. Challenge locked.",
                    error_code="challenge_locked",
                    status_code=403,
                )

            raise AuthenticationError(
                f"Invalid verification code. {remaining} attempt(s) remaining.",
                error_code="invalid_verification_code",
                status_code=400,
            )

        # 7. Success: Mark verified & consumed
        if db is not None:
            try:
                await LockoutRepository.reset_failures(db=db, organization_id=organization_id, user_id=user_id)
            except Exception:
                pass
        cls._in_memory_lockouts.pop((organization_id, user_id), None)

        if db is not None and db_challenge:
            try:
                await ChallengeRepository.mark_verified(db, db_challenge)
                await AuditLogRepository.create_audit_log(
                    db=db,
                    organization_id=organization_id,
                    actor_id=user_id,
                    action="MFA_CHALLENGE_VERIFIED",
                    resource_type="auth_challenge",
                    resource_id=challenge_id,
                    details={"status": "APPROVED", "verified_at": now.isoformat()},
                )
            except Exception:
                pass

        if mem_challenge:
            mem_challenge["is_verified"] = True
            mem_challenge["is_consumed"] = True

        # 8. Issue approved SentinelAccessGrant
        grant_result = await cls.create_authorization_grant(
            db=db,
            actor=actor,
            organization_id=organization_id,
            login_event_id=c_event_id,
            risk_score=25,  # Verified MFA brings risk down to verified low risk
            recommended_action="ALLOW",
            bearer_token=bearer_token,
        )

        return {
            "status": "APPROVED",
            "code": "VERIFICATION_SUCCESS",
            "grant": grant_result["grant"],
            "grantId": grant_result["grantId"],
            "expiresAt": grant_result["expiresAt"],
            "message": "Step-up authentication verified successfully. Access granted.",
        }

    # =========================================================================
    # EMERGENCY MFA RECOVERY CODES
    # =========================================================================

    @classmethod
    async def generate_recovery_codes(
        cls,
        db: Optional[AsyncSession],
        organization_id: str,
        user_id: str,
    ) -> List[str]:
        """Generates 10 single-use emergency recovery codes and stores hashed entries."""
        codes = RecoveryCodeRepository.generate_recovery_codes(count=10)
        if db is not None:
            try:
                await RecoveryCodeRepository.save_recovery_codes(
                    db=db,
                    organization_id=organization_id,
                    user_id=user_id,
                    codes=codes,
                )
            except Exception:
                pass

        # In-memory storage for test/SQLite fallback
        key = (organization_id, user_id)
        if key not in cls._in_memory_recovery_codes:
            cls._in_memory_recovery_codes[key] = set()
        for c in codes:
            cls._in_memory_recovery_codes[key].add(RecoveryCodeRepository.hash_code(c))

        return codes

    @classmethod
    async def verify_recovery_code(
        cls,
        db: Optional[AsyncSession],
        challenge_id: str,
        recovery_code: str,
        actor: Dict[str, Any],
        organization_id: str,
        bearer_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Verifies and consumes a single-use emergency recovery code to satisfy a challenge.
        """
        now = datetime.now(timezone.utc)
        user_id = str(actor["id"])

        # Fetch challenge
        db_challenge = None
        mem_challenge = cls._in_memory_challenges.get(challenge_id)
        if db is not None:
            try:
                db_challenge = await ChallengeRepository.get_challenge(
                    db=db, challenge_id=challenge_id, organization_id=organization_id
                )
            except Exception:
                pass

        if not db_challenge and not mem_challenge:
            raise AuthenticationError(
                "Challenge not found or invalid tenant scope.",
                error_code="challenge_not_found",
                status_code=404,
            )

        c_org_id = db_challenge.organization_id if db_challenge else mem_challenge["organization_id"]
        c_user_id = str(db_challenge.user_id if db_challenge else mem_challenge["user_id"])
        c_event_id = db_challenge.login_event_id if db_challenge else mem_challenge.get("login_event_id")

        if c_org_id != organization_id or c_user_id != user_id:
            raise AuthenticationError(
                "Challenge identity mismatch.",
                error_code="challenge_mismatch",
                status_code=403,
            )

        # Check DB or in-memory recovery codes
        is_valid = False
        if db is not None:
            try:
                is_valid = await RecoveryCodeRepository.verify_and_consume_code(
                    db=db,
                    organization_id=organization_id,
                    user_id=user_id,
                    raw_code=recovery_code,
                )
            except Exception:
                pass

        if not is_valid:
            key = (organization_id, user_id)
            chash = RecoveryCodeRepository.hash_code(recovery_code)
            if key in cls._in_memory_recovery_codes and chash in cls._in_memory_recovery_codes[key]:
                cls._in_memory_recovery_codes[key].remove(chash)
                is_valid = True

        if not is_valid:
            raise AuthenticationError(
                "Invalid or already used emergency recovery code.",
                error_code="invalid_recovery_code",
                status_code=400,
            )

        # Mark challenge consumed
        if db is not None and db_challenge:
            try:
                await ChallengeRepository.mark_verified(db, db_challenge)
            except Exception:
                pass
        if mem_challenge:
            mem_challenge["is_verified"] = True
            mem_challenge["is_consumed"] = True

        # Reset any lockouts
        if db is not None:
            try:
                await LockoutRepository.reset_failures(db=db, organization_id=organization_id, user_id=user_id)
            except Exception:
                pass
        cls._in_memory_lockouts.pop((organization_id, user_id), None)

        # Issue grant
        grant_result = await cls.create_authorization_grant(
            db=db,
            actor=actor,
            organization_id=organization_id,
            login_event_id=c_event_id,
            risk_score=30,  # Recovery code authentication
            recommended_action="ALLOW",
            bearer_token=bearer_token,
        )

        return {
            "status": "APPROVED",
            "code": "RECOVERY_CODE_VERIFIED",
            "grant": grant_result["grant"],
            "grantId": grant_result["grantId"],
            "expiresAt": grant_result["expiresAt"],
            "message": "Emergency recovery code verified successfully. Access granted.",
        }

    @classmethod
    async def verify_authorization_grant(
        cls,
        grant_token: str,
        expected_user_id: Optional[str] = None,
        expected_org_id: Optional[str] = None,
        current_bearer_token: Optional[str] = None,
        db: Optional[AsyncSession] = None,
    ) -> Dict[str, Any]:
        """
        Cryptographically verifies the SentinelAuth Authorization Grant.
        Enforces:
        - Cryptographic HMAC signature
        - Non-expired grant
        - Subject (user_id) matches expected authenticated actor
        - Organization (org_id) matches expected tenant
        - Session binding matches hash of current access token
        - Status is APPROVED
        - Grant has not been revoked in database or in-memory blacklist
        """
        if not grant_token or not isinstance(grant_token, str):
            raise AuthenticationError(
                "Missing or malformed SentinelAuth authorization grant.",
                error_code="missing_grant",
                status_code=401,
            )

        secrets_to_try = cls.get_grant_verification_secrets()
        claims = None
        last_sig_error = None

        for secret in secrets_to_try:
            try:
                claims = jwt.decode(
                    grant_token,
                    secret,
                    algorithms=["HS256"],
                    audience=cls.GRANT_AUDIENCE,
                    issuer=cls.GRANT_ISSUER,
                    options={
                        "verify_signature": True,
                        "require": ["exp", "sub", "jti", "org_id"],
                        "verify_exp": True,
                    },
                )
                break
            except jwt.ExpiredSignatureError as exc:
                raise AuthenticationError(
                    "SentinelAuth authorization grant has expired. Please re-authenticate.",
                    error_code="grant_expired",
                    status_code=403,
                ) from exc
            except jwt.InvalidSignatureError as exc:
                last_sig_error = exc
                continue
            except Exception as exc:
                raise AuthenticationError(
                    f"Invalid authorization grant format: {str(exc)}",
                    error_code="invalid_grant",
                    status_code=403,
                ) from exc

        if claims is None:
            raise AuthenticationError(
                "Cryptographic signature verification failed for authorization grant.",
                error_code="invalid_grant_signature",
                status_code=403,
            ) from last_sig_error

        grant_id = claims.get("jti")
        grant_sub = claims.get("sub")
        grant_org = claims.get("org_id")
        grant_status = claims.get("status")
        grant_binding = claims.get("session_binding")

        # 1. Revocation check (in-memory)
        if grant_id in cls._revoked_grant_ids:
            raise AuthenticationError(
                "SentinelAuth authorization grant has been revoked.",
                error_code="grant_revoked",
                status_code=403,
            )

        # 2. Revocation check (PostgreSQL)
        if db is not None and grant_id:
            from app.db.session import is_postgresql_session, set_session_tenant_context
            if is_postgresql_session(db) and not db.info.get("tenant_context") and grant_sub and grant_org:
                await set_session_tenant_context(db, user_id=str(grant_sub), org_id=str(grant_org))
            try:
                db_grant = await GrantRepository.get_grant(db, grant_id=grant_id)
                if db_grant and db_grant.status == "REVOKED":
                    cls._revoked_grant_ids.add(grant_id)
                    raise AuthenticationError(
                        "SentinelAuth authorization grant has been revoked in database.",
                        error_code="grant_revoked",
                        status_code=403,
                    )
            except AuthenticationError:
                raise
            except Exception:
                pass

        # 3. Status must be APPROVED
        if grant_status != "APPROVED":
            raise AuthenticationError(
                f"Authorization grant status is '{grant_status}'. Access denied.",
                error_code="grant_not_approved",
                status_code=403,
            )

        # 4. User identity matching
        if expected_user_id and grant_sub != expected_user_id:
            raise AuthenticationError(
                f"Authorization grant belongs to user '{grant_sub}', but request is authenticated as '{expected_user_id}'.",
                error_code="grant_user_mismatch",
                status_code=403,
            )

        # 5. Tenant matching
        if expected_org_id and grant_org != expected_org_id:
            raise AuthenticationError(
                f"Authorization grant belongs to organization '{grant_org}', access to '{expected_org_id}' denied.",
                error_code="grant_tenant_mismatch",
                status_code=403,
            )

        # 6. Session binding check
        if current_bearer_token and grant_binding:
            expected_binding = cls.compute_session_binding(current_bearer_token)
            if grant_binding != expected_binding:
                raise AuthenticationError(
                    "Authorization grant is not bound to the active authentication session.",
                    error_code="grant_session_mismatch",
                    status_code=403,
                )

        return claims

    @classmethod
    async def revoke_grant(
        cls,
        grant_id: str,
        organization_id: Optional[str] = None,
        db: Optional[AsyncSession] = None,
    ) -> bool:
        """Revokes a specific authorization grant."""
        cls._revoked_grant_ids.add(grant_id)
        if grant_id in cls._in_memory_grants:
            cls._in_memory_grants[grant_id]["status"] = "REVOKED"

        if db is not None:
            try:
                await GrantRepository.revoke_grant(db, grant_id=grant_id, organization_id=organization_id)
            except Exception:
                pass
        return True

    @classmethod
    async def revoke_user_sessions(
        cls,
        user_id: str,
        organization_id: Optional[str] = None,
        db: Optional[AsyncSession] = None,
    ) -> int:
        """Revokes all active grants for a user."""
        count = 0
        for gid, g in list(cls._in_memory_grants.items()):
            if g.get("user_id") == user_id:
                if not organization_id or g.get("organization_id") == organization_id:
                    cls._revoked_grant_ids.add(gid)
                    g["status"] = "REVOKED"
                    count += 1

        if db is not None:
            try:
                db_count = await GrantRepository.revoke_user_grants(db, user_id=user_id, organization_id=organization_id)
                count = max(count, db_count)
            except Exception:
                pass
        return count
