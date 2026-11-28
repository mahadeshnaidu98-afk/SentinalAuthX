import os
import re
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional
from fastapi import FastAPI, HTTPException, Header, Query, Request, Response, status, Depends
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.ext.asyncio import AsyncSession

try:
    from app.models import (
        HealthResponse,
        LocationModel,
        DeviceModel,
        RiskEvaluationRequest,
        RiskEvaluationResponse,
        LoginTelemetryRequest,
        FailedLoginTelemetryRequest,
        TelemetryResponse,
        DemoScenarioRunRequest,
        CreatePolicyRequest,
        UpdatePolicyRequest,
        TogglePolicyRequest,
        ResolveAlertRequest,
        AuthGateRequest,
        AuthGateResponse,
        VerifyChallengeRequest,
        VerifyChallengeResponse,
        RevokeGrantRequest,
        RevokeGrantResponse,
        RegisterAppRequest,
        RegisterAppResponse,
        AppDetailResponse,
        OAuthTokenRequest,
        OAuthTokenResponse,
        TokenIntrospectRequest,
        TokenIntrospectResponse,
        GenerateRecoveryCodesResponse,
        VerifyRecoveryCodeRequest,
        AssignAlertRequest,
        DismissAlertRequest,
        TriageAlertResponse,
        TimelineResponse,
        TimelineEventItem,
        IPIntelligenceResponse,
        MapEventItem,
        ImpossibleTravelSegment,
        ThreatMapEventsResponse,
        EventLocationDetailResponse,
    )
    from app.risk_engine import evaluate_login_risk
    from app.event_store import event_store
    from app.auth import (
        get_authenticated_actor,
        resolve_authorized_tenant,
        require_organization_role,
        verify_gate_access,
        is_gate_enforcement_enabled,
        AuthenticationError,
        ConfigurationError,
        is_development_or_test_env,
        get_app_environment,
    )
    from app.db.session import (
        get_db,
        check_database_health,
        close_database,
        is_database_configured,
        get_persistence_mode,
        get_session_factory,
        validate_runtime_database_configuration,
        verify_live_database_least_privilege,
        set_session_tenant_context,
        is_postgresql_session,
    )
    from app.services.persistence_service import persistence_service
    from app.services.device_service import DeviceService
    from app.services.location_service import LocationService, IPParser, GeoIPService, IPReputationService
    from app.services.alert_service import AlertService
    from app.services.policy_service import PolicyService
    from app.services.gate_service import GateService
    from app.services.totp_service import TOTPService
    from app.services.oauth_service import OAuthService
    from app.repositories.audit_log_repository import AuditLogRepository
    from app.repositories.alert_repository import AlertRepository
    from app.repositories.app_repository import AppRepository
    from app.repositories.oauth_repository import OAuthRepository
    from app.repositories.recovery_code_repository import RecoveryCodeRepository
    from app.repositories.lockout_repository import LockoutRepository
    from app.repositories.login_event_repository import LoginEventRepository
    from app.repositories.risk_assessment_repository import RiskAssessmentRepository
    from app.repositories.organization_repository import OrganizationRepository
    from app.middleware import (
        RateLimitMiddleware,
        SecurityHeadersMiddleware,
        StructuredLoggingMiddleware,
    )
    from app.middleware.rate_limit import validate_rate_limiter_configuration, limiter
except ImportError:
    from .models import (
        HealthResponse,
        LocationModel,
        DeviceModel,
        RiskEvaluationRequest,
        RiskEvaluationResponse,
        LoginTelemetryRequest,
        FailedLoginTelemetryRequest,
        TelemetryResponse,
        DemoScenarioRunRequest,
        CreatePolicyRequest,
        UpdatePolicyRequest,
        TogglePolicyRequest,
        ResolveAlertRequest,
        AuthGateRequest,
        AuthGateResponse,
        VerifyChallengeRequest,
        VerifyChallengeResponse,
        RevokeGrantRequest,
        RevokeGrantResponse,
        RegisterAppRequest,
        RegisterAppResponse,
        AppDetailResponse,
        OAuthTokenRequest,
        OAuthTokenResponse,
        TokenIntrospectRequest,
        TokenIntrospectResponse,
        GenerateRecoveryCodesResponse,
        VerifyRecoveryCodeRequest,
        AssignAlertRequest,
        DismissAlertRequest,
        TriageAlertResponse,
        TimelineResponse,
        TimelineEventItem,
        IPIntelligenceResponse,
        MapEventItem,
        ImpossibleTravelSegment,
        ThreatMapEventsResponse,
        EventLocationDetailResponse,
    )
    from .risk_engine import evaluate_login_risk
    from .event_store import event_store
    from .auth import (
        get_authenticated_actor,
        resolve_authorized_tenant,
        require_organization_role,
        verify_gate_access,
        is_gate_enforcement_enabled,
        AuthenticationError,
        ConfigurationError,
        is_development_or_test_env,
        get_app_environment,
    )
    from .db.session import (
        get_db,
        check_database_health,
        close_database,
        is_database_configured,
        get_persistence_mode,
        get_session_factory,
        validate_runtime_database_configuration,
        verify_live_database_least_privilege,
        set_session_tenant_context,
        is_postgresql_session,
    )
    from .services.persistence_service import persistence_service
    from .services.device_service import DeviceService
    from .services.location_service import LocationService, IPParser, GeoIPService, IPReputationService
    from .services.alert_service import AlertService
    from .services.policy_service import PolicyService
    from .services.gate_service import GateService
    from .services.totp_service import TOTPService
    from .services.oauth_service import OAuthService
    from .repositories.audit_log_repository import AuditLogRepository
    from .repositories.alert_repository import AlertRepository
    from .repositories.app_repository import AppRepository
    from .repositories.oauth_repository import OAuthRepository
    from .repositories.recovery_code_repository import RecoveryCodeRepository
    from .repositories.lockout_repository import LockoutRepository
    from .repositories.login_event_repository import LoginEventRepository
    from .repositories.risk_assessment_repository import RiskAssessmentRepository
    from .repositories.organization_repository import OrganizationRepository
    from .middleware import (
        RateLimitMiddleware,
        SecurityHeadersMiddleware,
        StructuredLoggingMiddleware,
    )
    from .middleware.rate_limit import validate_rate_limiter_configuration, limiter


def validate_production_configuration() -> None:
    """
    Validates mandatory production security controls at startup without revealing secret values.
    """
    if is_development_or_test_env():
        return

    try:
        from app.auth import get_allowed_algorithms, get_supabase_url
    except ImportError:
        from .auth import get_allowed_algorithms, get_supabase_url

    allowed_algos = get_allowed_algorithms()
    if not any(a in ("ES256", "HS256") for a in allowed_algos):
        raise RuntimeError(
            "CRITICAL SECURITY CONFIGURATION ERROR: SUPABASE_JWT_ALGORITHMS must include ES256 or HS256."
        )

    if "ES256" in allowed_algos and not get_supabase_url():
        raise RuntimeError(
            "CRITICAL SECURITY CONFIGURATION ERROR: SUPABASE_URL must be configured in production "
            "for asymmetric ES256 JWKS verification."
        )

    if "HS256" in allowed_algos:
        secret = os.getenv("SUPABASE_JWT_SECRET")
        if not secret or not secret.strip():
            raise RuntimeError(
                "CRITICAL SECURITY CONFIGURATION ERROR: SUPABASE_JWT_SECRET must be configured in production "
                "when HS256 is enabled. Refusing to boot application with insecure fallbacks."
            )

    grant_secret = os.getenv("SENTINEL_GRANT_SECRET_CURRENT", "").strip()
    if not grant_secret:
        raise RuntimeError(
            "CRITICAL SECURITY CONFIGURATION ERROR: SENTINEL_GRANT_SECRET_CURRENT must be configured in production "
            "with at least 32 bytes of entropy. Refusing to share JWT secret or boot without grant signing key."
        )
    if len(grant_secret.encode("utf-8")) < 32:
        raise RuntimeError(
            "CRITICAL SECURITY CONFIGURATION ERROR: SENTINEL_GRANT_SECRET_CURRENT must be at least 32 bytes long for HS256."
        )

    validate_runtime_database_configuration()
    validate_rate_limiter_configuration()


def _get_cors_origins() -> List[str]:
    env_origins = os.getenv("CORS_ALLOWED_ORIGINS", "").strip()
    if env_origins:
        return [o.strip() for o in env_origins.split(",") if o.strip()]
    return [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:5174",
        "http://127.0.0.1:5174",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:8000",
    ]


@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Lifecycle management for SentinelAuth X Risk Engine & Telemetry API.
    - Validates production cryptographic secrets, database role least privilege, and Redis rate limiter.
    - Seeds baseline development fixtures ONLY in development environments.
    - Disposes of database connection pools on shutdown.
    """
    validate_production_configuration()

    if not is_development_or_test_env() and is_database_configured():
        await verify_live_database_least_privilege()

    if (
        os.getenv("TOR_EXIT_FEED_URL")
        or os.getenv("TOR_EXIT_FEED_PATH")
        or os.getenv("VPN_FEED_URL")
        or os.getenv("VPN_FEED_PATH")
    ):
        IPReputationService.refresh_reputation_feeds(force=False)

    if is_development_or_test_env() and is_database_configured():
        factory = get_session_factory()
        if factory is not None:
            try:
                async with factory() as session:
                    await persistence_service.seed_development_fixtures_if_empty(session)
            except Exception:
                # In development, database might not have run migrations yet; do not crash startup
                pass

    yield

    await close_database()


app = FastAPI(
    title="SentinelAuth X Risk Engine & Telemetry API",
    description="Aegis-inspired deterministic security telemetry evaluation, impossible-travel anomaly detection, and zero-trust policy engine.",
    version="0.1.0",
    lifespan=lifespan,
)

# Defense-in-depth Middlewares (Security Headers, Structured Logging, Sliding-Window Rate Limiting)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(StructuredLoggingMiddleware)
app.add_middleware(RateLimitMiddleware)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_get_cors_origins(),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def extract_client_ip(request: Request) -> str:
    """
    Safely resolves client IP from trusted reverse-proxy headers or direct TCP connection
    using RFC 7239 right-to-left traversal (`IPParser.extract_client_ip`).
    """
    remote_addr = request.client.host if (request.client and request.client.host) else "127.0.0.1"
    return IPParser.extract_client_ip(remote_addr=remote_addr, headers=dict(request.headers))


def resolve_ip_location(ip: str) -> LocationModel:
    """
    Resolves client IP via authoritative GeoIPService (supports MaxMind, HTTP providers,
    and safe unknown/private classification without fabricating coordinates).
    """
    return LocationService.resolve_ip_location(ip)


@app.get("/health", response_model=HealthResponse, tags=["Health"])
@app.get("/api/v1/health", response_model=HealthResponse, tags=["Health"])
async def get_health() -> HealthResponse:
    """
    Returns the real-time operational status of the SentinelAuth X risk engine,
    database least-privilege posture, distributed rate limiter, and GeoIP intelligence.
    """
    db_health = await check_database_health()
    return HealthResponse(
        status="healthy",
        service="sentinelauth-x-risk-engine",
        version="0.1.0",
        environment=get_app_environment(),
        timestamp=datetime.now(timezone.utc).isoformat(),
        database=db_health,
        rateLimiter=limiter.status(),
        geoip={
            **GeoIPService.get_provider_status(),
            "reputationFeeds": IPReputationService.get_feed_health(),
        },
    )


@app.get("/api/v1/version", tags=["Health"])
async def get_version() -> Dict[str, str]:
    """
    Returns service version and metadata.
    """
    return {
        "service": "sentinelauth-x-risk-engine",
        "version": "0.1.0",
        "status": "active",
        "engine": "aegis-zero-trust-v2",
    }


@app.post(
    "/api/v1/risk/evaluate",
    response_model=RiskEvaluationResponse,
    response_model_by_alias=True,
    status_code=status.HTTP_200_OK,
    tags=["Risk Evaluation"],
)
async def evaluate_risk(
    request: RiskEvaluationRequest,
    response: Response,
    authorization: Optional[str] = Header(default=None, description="Optional Supabase Bearer JWT"),
    x_organization_id: Optional[str] = Header(default=None, alias="X-Organization-Id"),
    db: Optional[AsyncSession] = Depends(get_db),
) -> RiskEvaluationResponse:
    """
    Evaluates authentication telemetry signals (IP reputation, hardware identity,
    velocity, geolocation) and returns a transparent risk assessment score.
    Uses persistent historical context when database is configured.
    """
    try:
        actor = get_authenticated_actor(authorization)
    except ConfigurationError:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Server security configuration error: JWT signing secret missing in production.",
        )
    except AuthenticationError as auth_err:
        raise HTTPException(
            status_code=auth_err.status_code,
            detail=f"Cryptographic authentication failure: {auth_err.message}",
            headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
        )

    response.headers["X-Sentinel-Engine"] = "Development-Deterministic"
    response.headers["X-Sentinel-Auth-Provided"] = "true" if authorization else "false"
    if actor:
        response.headers["X-Sentinel-Auth-Status"] = "Authenticated"
        response.headers["X-Sentinel-Actor-Id"] = actor["id"]
        response.headers["X-Sentinel-Actor-Role"] = actor["role"]
    else:
        response.headers["X-Sentinel-Auth-Status"] = "Unauthenticated-Development-Mode"

    org_id = None
    if actor:
        try:
            org_id = await resolve_authorized_tenant(
                db=db,
                actor=actor,
                requested_org_id=x_organization_id,
                allow_unauthenticated_in_dev=True,
                require_membership=False,
            )
        except AuthenticationError as auth_err:
            raise HTTPException(
                status_code=auth_err.status_code,
                detail=auth_err.message,
                headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
            )

    try:
        active_policy = None
        if db is not None:
            last_event, known_countries, recent_failures = await persistence_service.get_historical_risk_context(
                db=db,
                user_email=request.user_email,
                organization_id=org_id,
            )
            if org_id:
                active_policy_db = await PolicyService.get_active_policy(db, org_id)
                if active_policy_db:
                    active_policy = {
                        "enforcement_mode": active_policy_db.enforcement_mode,
                        "configuration": active_policy_db.configuration,
                    }
        else:
            last_event = event_store.get_last_event_for_user(request.user_email)
            known_countries = event_store.get_known_countries_for_user(request.user_email)
            recent_failures = event_store.get_recent_failed_attempts(request.user_email)

        result = evaluate_login_risk(
            request,
            last_event=last_event,
            known_countries=known_countries,
            recent_failed_attempts=recent_failures,
            policy=active_policy,
        )
        return result
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Risk evaluation failure: {str(exc)}",
        )


# ============================================================================
# Phase 2.5 Active Authentication Gatekeeper & Access Enforcement Endpoints
# ============================================================================

@app.post(
    "/api/v1/auth/gate",
    response_model=AuthGateResponse,
    response_model_by_alias=True,
    status_code=status.HTTP_200_OK,
    tags=["Auth Gatekeeper"],
)
async def evaluate_authentication_gate(
    body: AuthGateRequest,
    request: Request,
    authorization: Optional[str] = Header(default=None, description="Supabase Bearer JWT"),
    x_organization_id: Optional[str] = Header(default=None, alias="X-Organization-Id"),
    db: Optional[AsyncSession] = Depends(get_db),
) -> AuthGateResponse:
    """
    Active Authentication Gatekeeper for SentinelAuth X.
    - Independently verifies Supabase JWT token server-side.
    - Validates server-side organization membership from database.
    - Authoritatively resolves client IP and location velocity.
    - Computes deterministic zero-trust risk score against active tenant policy.
    - Enforces access decision:
        * ALLOW / FLAGGED -> Issues short-lived, cryptographically signed SentinelAccessGrant.
        * STEP_UP_CHALLENGE -> Initiates real RFC 6238 TOTP challenge.
        * BLOCK -> Rejects request with 403 Forbidden, emits security alert, records BLOCKED telemetry.
    """
    if not authorization:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing required Supabase Bearer token for authentication gate evaluation.",
            headers={"WWW-Authenticate": 'Bearer error="missing_token"'},
        )

    try:
        actor = get_authenticated_actor(authorization)
    except AuthenticationError as auth_err:
        raise HTTPException(
            status_code=auth_err.status_code,
            detail=f"Cryptographic authentication failure: {auth_err.message}",
            headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
        )

    if not actor:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Valid authenticated actor required for access gate evaluation.",
        )

    try:
        org_id = await resolve_authorized_tenant(
            db=db,
            actor=actor,
            requested_org_id=x_organization_id,
            require_membership=True,
        )
    except AuthenticationError as auth_err:
        raise HTTPException(
            status_code=auth_err.status_code,
            detail=auth_err.message,
            headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
        )

    user_email = actor["email"] if ("email" in actor and actor["email"]) else body.email
    user_id = actor["id"]

    # Check active account lockout before evaluating risk or issuing grants
    if db is not None and org_id:
        is_locked, locked_until, lock_failures = await LockoutRepository.is_account_locked(
            db=db,
            organization_id=org_id,
            user_id=str(user_id),
        )
        if is_locked:
            raise HTTPException(
                status_code=423,
                detail={
                    "status": "LOCKED",
                    "code": "ACCOUNT_LOCKED",
                    "message": "Account is temporarily locked due to excessive failed authentication attempts.",
                    "lockedUntil": locked_until.isoformat() if locked_until else None,
                    "failedAttempts": lock_failures,
                },
            )
    else:
        mem_lock = GateService._in_memory_lockouts.get((org_id or "default", str(user_id)))
        if mem_lock and mem_lock.get("locked_until") and mem_lock["locked_until"] > datetime.now(timezone.utc):
            raise HTTPException(
                status_code=423,
                detail={
                    "status": "LOCKED",
                    "code": "ACCOUNT_LOCKED",
                    "message": "Account is temporarily locked due to excessive failed authentication attempts.",
                    "lockedUntil": mem_lock["locked_until"].isoformat(),
                    "failedAttempts": mem_lock.get("failed_attempts", 0),
                },
            )

    # Authoritative IP and location resolution
    server_client_ip = extract_client_ip(request)
    effective_ip = body.simulation_ip if (body.is_simulation and body.simulation_ip) else server_client_ip
    effective_location = (
        body.simulation_location
        if (body.is_simulation and body.simulation_location)
        else resolve_ip_location(effective_ip)
    )

    raw_device_dict = body.device.model_dump(by_alias=True) if body.device else None
    device_dict = raw_device_dict or {"browser": "Standard Client", "os": "Unknown", "deviceType": "desktop"}
    location_dict = effective_location.model_dump(by_alias=True)

    is_known_device = await DeviceService.resolve_gate_device_trust(
        db=db,
        organization_id=org_id,
        user_id=str(user_id),
        device_dict=raw_device_dict,
    )

    ip_rep = LocationService.evaluate_ip_reputation(effective_ip)
    eval_req = RiskEvaluationRequest(
        userEmail=user_email,
        ipAddress=effective_ip,
        device=body.device,
        location=effective_location,
        isKnownDevice=is_known_device,
        isVpnOrTor=bool(ip_rep["isTor"] or ip_rep["isVpn"]),
        failedAttempts=0,
    )

    active_policy = None
    if db is not None:
        last_event, known_countries, recent_failures = await persistence_service.get_historical_risk_context(
            db=db,
            user_email=user_email,
            organization_id=org_id,
        )
        if org_id:
            active_policy_db = await PolicyService.get_active_policy(db, org_id)
            if active_policy_db:
                active_policy = {
                    "enforcement_mode": active_policy_db.enforcement_mode,
                    "configuration": active_policy_db.configuration,
                }
    else:
        last_event = event_store.get_last_event_for_user(user_email)
        known_countries = event_store.get_known_countries_for_user(user_email)
        recent_failures = event_store.get_recent_failed_attempts(user_email)

    risk_result = evaluate_login_risk(
        eval_req,
        last_event=last_event,
        known_countries=known_countries,
        recent_failed_attempts=recent_failures,
        policy=active_policy,
    )

    # 1. Determine action and persist telemetry
    if risk_result.recommendedAction == "BLOCK":
        status_str = "BLOCKED"
    elif risk_result.recommendedAction == "STEP_UP_CHALLENGE":
        status_str = "CHALLENGED"
    elif risk_result.recommendedAction == "FLAG_FOR_REVIEW":
        status_str = "FLAGGED"
    else:
        status_str = "SUCCESS"

    event_id = str(uuid.uuid4())
    if db is not None:
        evt_record, _ = await persistence_service.record_login_telemetry(
            db=db,
            user_email=user_email,
            user_id=user_id,
            ip_address=effective_ip,
            device=device_dict,
            location=location_dict,
            status=status_str,
            risk_score=risk_result.riskScore,
            severity=risk_result.severity,
            recommended_action=risk_result.recommendedAction,
            triggered_factors=[f.model_dump(by_alias=True) for f in risk_result.triggeredFactors],
            triggered_reasons=risk_result.triggeredReasons,
            explanation=risk_result.explanation,
            organization_id=org_id,
            is_simulated=body.is_simulation,
        )
        event_id = evt_record.id

        if org_id:
            try:
                await AlertService.evaluate_and_create_alerts(
                    db=db,
                    organization_id=org_id,
                    login_event_id=event_id,
                    user_email=user_email,
                    risk_score=risk_result.riskScore,
                    severity=risk_result.severity,
                    recommended_action=risk_result.recommendedAction,
                    triggered_factors=[f.model_dump(by_alias=True) for f in risk_result.triggeredFactors],
                )
                if risk_result.recommendedAction != "BLOCK":
                    await DeviceService.register_or_update_device(
                        db=db,
                        organization_id=org_id,
                        device_dict=device_dict,
                        ip_address=effective_ip,
                        user_id=user_id,
                        is_trusted=True if risk_result.recommendedAction == "ALLOW" else False,
                    )
            except Exception:
                pass
    else:
        evt_record, _ = event_store.record_login_event(
            user_email=user_email,
            user_id=user_id,
            ip_address=effective_ip,
            device=device_dict,
            location=location_dict,
            status=status_str,
            risk_score=risk_result.riskScore,
            severity=risk_result.severity,
            recommended_action=risk_result.recommendedAction,
            triggered_factors=[f.model_dump(by_alias=True) for f in risk_result.triggeredFactors],
            triggered_reasons=risk_result.triggeredReasons,
            explanation=risk_result.explanation,
            organization_id=org_id,
            is_simulated=body.is_simulation,
        )
        event_id = evt_record["id"]

    # 2. Enforce Access Decision
    # CASE A: BLOCK -> Return 403 Forbidden with security block payload
    if risk_result.recommendedAction == "BLOCK":
        if db is not None and org_id:
            try:
                await AuditLogRepository.create_audit_log(
                    db=db,
                    organization_id=org_id,
                    action="LOGIN_BLOCKED",
                    resource_type="login_event",
                    actor_id=str(user_id) if user_id else None,
                    resource_id=str(event_id),
                    details={
                        "user_email": user_email,
                        "risk_score": risk_result.riskScore,
                        "severity": risk_result.severity,
                        "recommended_action": "BLOCK",
                        "enforced_action": "BLOCK",
                        "ip_address": effective_ip,
                        "reasons": risk_result.triggeredReasons,
                        "is_simulated": body.is_simulation,
                    },
                )
            except Exception:
                pass

        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "status": "BLOCKED",
                "code": "ACCESS_BLOCKED",
                "message": "Access blocked by SentinelAuth zero-trust security policy.",
                "riskScore": risk_result.riskScore,
                "severity": risk_result.severity,
                "recommendedAction": "BLOCK",
                "eventId": event_id,
                "explanation": risk_result.explanation,
            },
        )

    # CASE B: STEP_UP_CHALLENGE -> Initiate genuine TOTP challenge
    if risk_result.recommendedAction == "STEP_UP_CHALLENGE":
        challenge = await GateService.create_step_up_challenge(
            db=db,
            organization_id=org_id or "unassigned",
            user_id=user_id,
            user_email=user_email,
            login_event_id=event_id,
        )

        if db is not None and org_id:
            try:
                await AuditLogRepository.create_audit_log(
                    db=db,
                    organization_id=org_id,
                    action="LOGIN_CHALLENGED",
                    resource_type="login_event",
                    actor_id=str(user_id) if user_id else None,
                    resource_id=str(event_id),
                    details={
                        "user_email": user_email,
                        "risk_score": risk_result.riskScore,
                        "severity": risk_result.severity,
                        "recommended_action": "STEP_UP_CHALLENGE",
                        "enforced_action": "STEP_UP_CHALLENGE",
                        "challenge_id": challenge["challengeId"],
                        "ip_address": effective_ip,
                        "reasons": risk_result.triggeredReasons,
                        "is_simulated": body.is_simulation,
                    },
                )
            except Exception:
                pass

        return AuthGateResponse(
            status="CHALLENGE_REQUIRED",
            code="MFA_REQUIRED",
            challengeId=challenge["challengeId"],
            challengeType=challenge["challengeType"],
            expiresAt=challenge["expiresAt"],
            totpUri=challenge["totpUri"],
            qrSecret=challenge["qrSecret"],
            riskScore=risk_result.riskScore,
            severity=risk_result.severity,
            recommendedAction=risk_result.recommendedAction,
            eventId=event_id,
            explanation=risk_result.explanation,
            triggeredFactors=risk_result.triggeredFactors,
            evaluatedAt=risk_result.evaluatedAt,
        )

    # CASE C: ALLOW / FLAGGED -> Issue cryptographically signed SentinelAccessGrant
    grant_info = await GateService.create_authorization_grant(
        db=db,
        actor=actor,
        organization_id=org_id or "unassigned",
        login_event_id=event_id,
        risk_score=risk_result.riskScore,
        recommended_action=risk_result.recommendedAction,
        bearer_token=authorization,
    )

    is_flagged = (risk_result.recommendedAction == "FLAG_FOR_REVIEW")
    gate_action_code = "RESTRICTED_ACCESS" if is_flagged else "ACCESS_GRANTED"
    audit_action = "LOGIN_FLAGGED" if is_flagged else "LOGIN_ALLOWED"

    if db is not None and org_id:
        try:
            await AuditLogRepository.create_audit_log(
                db=db,
                organization_id=org_id,
                action=audit_action,
                resource_type="login_event",
                actor_id=str(user_id) if user_id else None,
                resource_id=str(event_id),
                details={
                    "user_email": user_email,
                    "risk_score": risk_result.riskScore,
                    "severity": risk_result.severity,
                    "recommended_action": risk_result.recommendedAction,
                    "enforced_action": "FLAG_FOR_REVIEW" if is_flagged else "ALLOW",
                    "policy": "RESTRICTED" if is_flagged else "STANDARD",
                    "grant_id": grant_info["grantId"],
                    "ip_address": effective_ip,
                    "reasons": risk_result.triggeredReasons,
                    "is_simulated": body.is_simulation,
                },
            )
        except Exception:
            pass

    return AuthGateResponse(
        status="APPROVED",
        code=gate_action_code,
        grant=grant_info["grant"],
        grantId=grant_info["grantId"],
        expiresAt=grant_info["expiresAt"],
        riskScore=risk_result.riskScore,
        severity=risk_result.severity,
        recommendedAction=risk_result.recommendedAction,
        eventId=event_id,
        explanation=risk_result.explanation,
        triggeredFactors=risk_result.triggeredFactors,
        evaluatedAt=risk_result.evaluatedAt,
    )


@app.post(
    "/api/v1/auth/challenge/verify",
    response_model=VerifyChallengeResponse,
    response_model_by_alias=True,
    status_code=status.HTTP_200_OK,
    tags=["Auth Gatekeeper"],
)
async def verify_step_up_challenge_endpoint(
    body: VerifyChallengeRequest,
    authorization: Optional[str] = Header(default=None, description="Supabase Bearer JWT"),
    x_organization_id: Optional[str] = Header(default=None, alias="X-Organization-Id"),
    db: Optional[AsyncSession] = Depends(get_db),
) -> VerifyChallengeResponse:
    """
    Verifies user-submitted TOTP verification code for a pending challenge.
    Enforces user identity, tenant boundary, expiration, replay defense, and rate limits.
    On success: issues approved SentinelAccessGrant.
    """
    if not authorization:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Supabase Bearer token is required to verify step-up challenge.",
            headers={"WWW-Authenticate": 'Bearer error="missing_token"'},
        )

    try:
        actor = get_authenticated_actor(authorization)
    except AuthenticationError as auth_err:
        raise HTTPException(
            status_code=auth_err.status_code,
            detail=f"Cryptographic authentication failure: {auth_err.message}",
            headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
        )

    if not actor:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authenticated actor required to verify challenge.",
        )

    try:
        org_id = await resolve_authorized_tenant(
            db=db,
            actor=actor,
            requested_org_id=x_organization_id,
            require_membership=True,
        )
    except AuthenticationError as auth_err:
        raise HTTPException(
            status_code=auth_err.status_code,
            detail=auth_err.message,
            headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
        )

    try:
        result = await GateService.verify_step_up_challenge(
            db=db,
            challenge_id=body.challenge_id,
            code=body.code,
            actor=actor,
            organization_id=org_id or "",
            bearer_token=authorization,
        )
        return VerifyChallengeResponse(**result)
    except AuthenticationError as auth_err:
        raise HTTPException(
            status_code=auth_err.status_code,
            detail=auth_err.message,
            headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
        )


@app.post(
    "/api/v1/auth/session/revoke",
    response_model=RevokeGrantResponse,
    response_model_by_alias=True,
    status_code=status.HTTP_200_OK,
    tags=["Auth Gatekeeper"],
)
async def revoke_session_grant(
    body: RevokeGrantRequest,
    authorization: Optional[str] = Header(default=None, description="Supabase Bearer JWT"),
    x_organization_id: Optional[str] = Header(default=None, alias="X-Organization-Id"),
    db: Optional[AsyncSession] = Depends(get_db),
) -> RevokeGrantResponse:
    """
    Revokes authorization grant(s) for the authenticated user, terminating access immediately.
    """
    if not authorization:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing authorization token.")

    try:
        actor = get_authenticated_actor(authorization)
    except AuthenticationError as auth_err:
        raise HTTPException(status_code=auth_err.status_code, detail=auth_err.message)

    if not actor:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authenticated actor required.")

    try:
        org_id = await resolve_authorized_tenant(db=db, actor=actor, requested_org_id=x_organization_id)
    except AuthenticationError as auth_err:
        raise HTTPException(status_code=auth_err.status_code, detail=auth_err.message)

    user_id = str(actor["id"])
    if body.grant_id:
        await GateService.revoke_grant(grant_id=body.grant_id, organization_id=org_id, db=db)
    else:
        await GateService.revoke_user_sessions(user_id=user_id, organization_id=org_id, db=db)

    if db is not None and org_id:
        try:
            await AuditLogRepository.create_audit_log(
                db=db,
                organization_id=org_id,
                actor_id=user_id,
                action="SESSION_GRANT_REVOKED",
                resource_type="sentinel_grant",
                resource_id=body.grant_id or f"user:{user_id}",
                details={"revoked_by": user_id, "timestamp": datetime.now(timezone.utc).isoformat()},
            )
        except Exception:
            pass

    return RevokeGrantResponse(
        status="revoked",
        message="SentinelAuth authorization grant(s) successfully revoked.",
    )


@app.post(
    "/api/v1/telemetry/login",
    response_model=TelemetryResponse,
    response_model_by_alias=True,
    status_code=status.HTTP_201_CREATED,
    tags=["Telemetry"],
)
async def record_successful_login_telemetry(
    body: LoginTelemetryRequest,
    request: Request,
    authorization: Optional[str] = Header(default=None, description="Supabase Bearer JWT"),
    x_organization_id: Optional[str] = Header(default=None, alias="X-Organization-Id"),
    db: Optional[AsyncSession] = Depends(get_db),
) -> TelemetryResponse:
    """
    Records and risk-scores a verified successful login event after Supabase Auth succeeds.
    - Server verifies Supabase JWT token.
    - Resolves client IP authoritatively server-side (never trusts unverified browser IP).
    - Checks user history for impossible travel and unfamiliar location anomalies.
    - Persists login event and risk assessment atomically in PostgreSQL.
    """
    actor = None
    if authorization:
        try:
            actor = get_authenticated_actor(authorization)
        except AuthenticationError as auth_err:
            raise HTTPException(
                status_code=auth_err.status_code,
                detail=f"Cryptographic authentication failure: {auth_err.message}",
                headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
            )

    org_id = None
    if actor:
        try:
            org_id = await resolve_authorized_tenant(
                db=db,
                actor=actor,
                requested_org_id=x_organization_id,
                allow_unauthenticated_in_dev=True,
                require_membership=False,
            )
        except AuthenticationError as auth_err:
            raise HTTPException(
                status_code=auth_err.status_code,
                detail=auth_err.message,
                headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
            )

    user_email = actor["email"] if (actor and "email" in actor) else body.email
    user_id = actor["id"] if actor else None

    # Resolve IP authoritatively
    server_client_ip = extract_client_ip(request)
    effective_ip = body.simulation_ip if (body.is_simulation and body.simulation_ip) else server_client_ip
    effective_location = (
        body.simulation_location
        if (body.is_simulation and body.simulation_location)
        else resolve_ip_location(effective_ip)
    )

    device_dict = body.device.model_dump(by_alias=True) if body.device else {"browser": "Standard Client", "os": "Unknown", "deviceType": "desktop"}
    location_dict = effective_location.model_dump(by_alias=True)

    ip_rep = LocationService.evaluate_ip_reputation(effective_ip)
    eval_req = RiskEvaluationRequest(
        userEmail=user_email,
        ipAddress=effective_ip,
        device=body.device,
        location=effective_location,
        isKnownDevice=True,
        isVpnOrTor=bool(ip_rep["isTor"] or ip_rep["isVpn"]),
        failedAttempts=0,
    )

    active_policy = None
    if db is not None:
        last_event, known_countries, recent_failures = await persistence_service.get_historical_risk_context(
            db=db,
            user_email=user_email,
            organization_id=org_id,
        )
        if org_id:
            active_policy_db = await PolicyService.get_active_policy(db, org_id)
            if active_policy_db:
                active_policy = {
                    "enforcement_mode": active_policy_db.enforcement_mode,
                    "configuration": active_policy_db.configuration,
                }
    else:
        last_event = event_store.get_last_event_for_user(user_email)
        known_countries = event_store.get_known_countries_for_user(user_email)
        recent_failures = event_store.get_recent_failed_attempts(user_email)

    risk_result = evaluate_login_risk(
        eval_req,
        last_event=last_event,
        known_countries=known_countries,
        recent_failed_attempts=recent_failures,
        policy=active_policy,
    )

    if risk_result.recommendedAction == "BLOCK":
        status_str = "BLOCKED"
    elif risk_result.recommendedAction == "FLAG_FOR_REVIEW":
        status_str = "FLAGGED"
    elif risk_result.recommendedAction == "STEP_UP_CHALLENGE":
        status_str = "CHALLENGED"
    else:
        status_str = "SUCCESS"

    if db is not None:
        evt_record, _ = await persistence_service.record_login_telemetry(
            db=db,
            user_email=user_email,
            user_id=user_id,
            ip_address=effective_ip,
            device=device_dict,
            location=location_dict,
            status=status_str,
            risk_score=risk_result.riskScore,
            severity=risk_result.severity,
            recommended_action=risk_result.recommendedAction,
            triggered_factors=[f.model_dump(by_alias=True) for f in risk_result.triggeredFactors],
            triggered_reasons=risk_result.triggeredReasons,
            explanation=risk_result.explanation,
            organization_id=org_id,
            is_simulated=body.is_simulation,
        )
        event_id = evt_record.id

        if org_id:
            try:
                await DeviceService.register_or_update_device(
                    db=db,
                    organization_id=org_id,
                    device_dict=device_dict,
                    ip_address=effective_ip,
                    user_id=user_id,
                    is_trusted=True if risk_result.recommendedAction in ("ALLOW", "STEP_UP_CHALLENGE") else False,
                )
                await AlertService.evaluate_and_create_alerts(
                    db=db,
                    organization_id=org_id,
                    login_event_id=event_id,
                    user_email=user_email,
                    risk_score=risk_result.riskScore,
                    severity=risk_result.severity,
                    recommended_action=risk_result.recommendedAction,
                    triggered_factors=[f.model_dump(by_alias=True) for f in risk_result.triggeredFactors],
                )
            except Exception:
                pass
    else:
        evt_record, _ = event_store.record_login_event(
            user_email=user_email,
            user_id=user_id,
            ip_address=effective_ip,
            device=device_dict,
            location=location_dict,
            status=status_str,
            risk_score=risk_result.riskScore,
            severity=risk_result.severity,
            recommended_action=risk_result.recommendedAction,
            triggered_factors=[f.model_dump(by_alias=True) for f in risk_result.triggeredFactors],
            triggered_reasons=risk_result.triggeredReasons,
            explanation=risk_result.explanation,
            organization_id=org_id,
            is_simulated=body.is_simulation,
        )
        event_id = evt_record["id"]

    grant_jwt = None
    grant_id = None
    if actor and risk_result.recommendedAction in ("ALLOW", "FLAG_FOR_REVIEW"):
        try:
            grant_info = await GateService.create_authorization_grant(
                db=db,
                actor=actor,
                organization_id=org_id or "unassigned",
                login_event_id=event_id,
                risk_score=risk_result.riskScore,
                recommended_action=risk_result.recommendedAction,
                bearer_token=authorization,
            )
            grant_jwt = grant_info["grant"]
            grant_id = grant_info["grantId"]
        except Exception:
            pass

    return TelemetryResponse(
        eventId=event_id,
        status=status_str,
        riskScore=risk_result.riskScore,
        severity=risk_result.severity,
        recommendedAction=risk_result.recommendedAction,
        triggeredFactors=risk_result.triggeredFactors,
        triggeredReasons=risk_result.triggeredReasons,
        explanation=risk_result.explanation,
        isSimulated=body.is_simulation,
        evaluatedAt=risk_result.evaluatedAt,
        grant=grant_jwt,
        grantId=grant_id,
    )


@app.post(
    "/api/v1/telemetry/failed-login",
    response_model=TelemetryResponse,
    response_model_by_alias=True,
    status_code=status.HTTP_201_CREATED,
    tags=["Telemetry"],
)
async def record_failed_login_telemetry(
    body: FailedLoginTelemetryRequest,
    request: Request,
    authorization: Optional[str] = Header(default=None, description="Optional Supabase Bearer JWT"),
    x_organization_id: Optional[str] = Header(default=None, alias="X-Organization-Id"),
    db: Optional[AsyncSession] = Depends(get_db),
) -> TelemetryResponse:
    """
    Records failed login attempts with abuse protection, tenant isolation,
    and account lockout policy integration.
    - Protected by server-side IP rate limiting against abuse/DoS.
    - Validates email format strictly.
    - Never accepts or logs passwords, tokens, or credentials.
    - Authoritatively resolves IP from connection.
    - When authenticated (and always in production), validates user and organization context
      and prevents reporting arbitrary users/organizations.
    """
    server_client_ip = extract_client_ip(request)

    # Abuse protection: Rate limiting on originating IP
    if not persistence_service.check_rate_limit(server_client_ip, max_requests=30, window_seconds=60):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded: too many failed login telemetry submissions from this client.",
        )

    actor = None
    if authorization:
        try:
            actor = get_authenticated_actor(authorization)
        except AuthenticationError as auth_err:
            raise HTTPException(
                status_code=auth_err.status_code,
                detail=f"Cryptographic authentication failure: {auth_err.message}",
                headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
            )

    org_id = None
    if actor:
        try:
            org_id = await resolve_authorized_tenant(
                db=db,
                actor=actor,
                requested_org_id=x_organization_id,
                allow_unauthenticated_in_dev=True,
                require_membership=True,
            )
        except AuthenticationError as auth_err:
            raise HTTPException(
                status_code=auth_err.status_code,
                detail=auth_err.message,
                headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
            )

    # Email format validation
    normalized_email = body.email.strip().lower()
    if not EMAIL_REGEX.match(normalized_email):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Invalid email format for security telemetry identifier.",
        )

    if actor and actor.get("email") and normalized_email != str(actor["email"]).strip().lower():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Cannot report failed-login telemetry for another user.",
        )

    actor_user_id = str(actor["id"]) if actor else None

    effective_ip = body.simulation_ip if (body.is_simulation and body.simulation_ip) else server_client_ip
    effective_location = (
        body.simulation_location
        if (body.is_simulation and body.simulation_location)
        else resolve_ip_location(effective_ip)
    )

    device_dict = body.device.model_dump(by_alias=True) if body.device else {"browser": "Standard Client", "os": "Unknown", "deviceType": "desktop"}
    location_dict = effective_location.model_dump(by_alias=True)

    if db is not None:
        last_event, known_countries, prior_failures = await persistence_service.get_historical_risk_context(
            db=db,
            user_email=normalized_email,
            organization_id=org_id,
        )
    else:
        prior_failures = event_store.get_recent_failed_attempts(normalized_email)
        last_event = event_store.get_last_event_for_user(normalized_email)
        known_countries = event_store.get_known_countries_for_user(normalized_email)

    total_failures = prior_failures + 1

    ip_rep = LocationService.evaluate_ip_reputation(effective_ip)
    eval_req = RiskEvaluationRequest(
        userEmail=normalized_email,
        ipAddress=effective_ip,
        device=body.device,
        location=effective_location,
        isKnownDevice=False,
        isVpnOrTor=bool(ip_rep["isTor"] or ip_rep["isVpn"]),
        failedAttempts=total_failures,
    )

    risk_result = evaluate_login_risk(
        eval_req,
        last_event=last_event,
        known_countries=known_countries,
        recent_failed_attempts=total_failures,
    )

    if db is not None and org_id:
        try:
            evt_record, _ = await persistence_service.record_login_telemetry(
                db=db,
                user_email=normalized_email,
                user_id=actor_user_id,
                ip_address=effective_ip,
                device=device_dict,
                location=location_dict,
                status="FAILED",
                risk_score=risk_result.riskScore,
                severity=risk_result.severity,
                recommended_action=risk_result.recommendedAction,
                triggered_factors=[f.model_dump(by_alias=True) for f in risk_result.triggeredFactors],
                triggered_reasons=risk_result.triggeredReasons,
                explanation=f"Authentication failure telemetry: {body.error_reason}. {risk_result.explanation}",
                organization_id=org_id,
                is_simulated=body.is_simulation,
            )
            event_id = evt_record.id
        except Exception:
            evt_record, _ = event_store.record_login_event(
                user_email=normalized_email,
                user_id=actor_user_id,
                ip_address=effective_ip,
                device=device_dict,
                location=location_dict,
                status="FAILED",
                risk_score=risk_result.riskScore,
                severity=risk_result.severity,
                recommended_action=risk_result.recommendedAction,
                triggered_factors=[f.model_dump(by_alias=True) for f in risk_result.triggeredFactors],
                triggered_reasons=risk_result.triggeredReasons,
                explanation=f"Authentication failure telemetry: {body.error_reason}. {risk_result.explanation}",
                is_simulated=body.is_simulation,
            )
            event_id = evt_record["id"]

        if org_id and actor_user_id:
            max_failures = LockoutRepository.DEFAULT_MAX_FAILURES
            lockout_minutes = LockoutRepository.DEFAULT_LOCKOUT_MINUTES
            try:
                active_policy_db = await PolicyService.get_active_policy(db, org_id)
                if active_policy_db and isinstance(active_policy_db.configuration, dict):
                    cfg = active_policy_db.configuration
                    if cfg.get("max_failed_attempts"):
                        max_failures = max(1, int(cfg["max_failed_attempts"]))
                    if cfg.get("lockout_minutes"):
                        lockout_minutes = max(1, int(cfg["lockout_minutes"]))
            except Exception:
                pass

            is_now_locked, total_lock_failures, locked_until = await LockoutRepository.record_failure(
                db=db,
                organization_id=org_id,
                user_id=actor_user_id,
                user_email=normalized_email,
                max_failures=max_failures,
                lockout_minutes=lockout_minutes,
            )
            if is_now_locked:
                await AuditLogRepository.record_audit_log(
                    db=db,
                    organization_id=org_id,
                    actor_id=actor_user_id,
                    action="ACCOUNT_LOCKED",
                    resource_type="account_lockout",
                    resource_id=actor_user_id,
                    details={
                        "failed_attempts": total_lock_failures,
                        "locked_until": locked_until.isoformat() if locked_until else None,
                    },
                )

        if org_id:
            try:
                await DeviceService.register_or_update_device(
                    db=db,
                    organization_id=org_id,
                    device_dict=device_dict,
                    ip_address=effective_ip,
                    user_id=actor_user_id,
                    is_trusted=False,
                )
                await AlertService.evaluate_and_create_alerts(
                    db=db,
                    organization_id=org_id,
                    login_event_id=event_id,
                    user_email=normalized_email,
                    risk_score=risk_result.riskScore,
                    severity=risk_result.severity,
                    recommended_action=risk_result.recommendedAction,
                    triggered_factors=[f.model_dump(by_alias=True) for f in risk_result.triggeredFactors],
                )
            except Exception:
                pass
    else:
        evt_record, _ = event_store.record_login_event(
            user_email=normalized_email,
            user_id=actor_user_id,
            ip_address=effective_ip,
            device=device_dict,
            location=location_dict,
            status="FAILED",
            risk_score=risk_result.riskScore,
            severity=risk_result.severity,
            recommended_action=risk_result.recommendedAction,
            triggered_factors=[f.model_dump(by_alias=True) for f in risk_result.triggeredFactors],
            triggered_reasons=risk_result.triggeredReasons,
            explanation=f"Authentication failure telemetry: {body.error_reason}. {risk_result.explanation}",
            is_simulated=body.is_simulation,
        )
        event_id = evt_record["id"]

    return TelemetryResponse(
        eventId=event_id,
        status="FAILED",
        riskScore=risk_result.riskScore,
        severity=risk_result.severity,
        recommendedAction=risk_result.recommendedAction,
        triggeredFactors=risk_result.triggeredFactors,
        triggeredReasons=risk_result.triggeredReasons,
        explanation=risk_result.explanation,
        isSimulated=body.is_simulation,
        evaluatedAt=risk_result.evaluatedAt,
    )


async def _persist_demo_event(
    db: Optional[AsyncSession],
    user_email: str,
    user_id: Optional[str],
    ip_address: str,
    device: Dict[str, Any],
    location: Dict[str, Any],
    status_str: str,
    risk: RiskEvaluationResponse,
    explanation: str,
    org_id: Optional[str] = None,
    timestamp: Optional[datetime] = None,
) -> str:
    """Helper to safely record demo telemetry in PostgreSQL or in-memory fallback without UUID or RLS violations."""
    if db is not None:
        from app.db.session import is_postgresql_session
        if not is_postgresql_session(db) or org_id:
            try:
                evt, _ = await persistence_service.record_login_telemetry(
                    db=db,
                    user_email=user_email,
                    user_id=user_id,
                    ip_address=ip_address,
                    device=device,
                    location=location,
                    status=status_str,
                    risk_score=risk.riskScore,
                    severity=risk.severity,
                    recommended_action=risk.recommendedAction,
                    triggered_factors=[f.model_dump(by_alias=True) for f in risk.triggeredFactors],
                    triggered_reasons=risk.triggeredReasons,
                    explanation=explanation,
                    organization_id=org_id,
                    is_simulated=True,
                    timestamp=timestamp,
                )
                return str(evt.id)
            except Exception:
                pass

    ts_str = timestamp.isoformat() if timestamp else None
    evt, _ = event_store.record_login_event(
        user_email=user_email,
        user_id=user_id,
        ip_address=ip_address,
        device=device,
        location=location,
        status=status_str,
        risk_score=risk.riskScore,
        severity=risk.severity,
        recommended_action=risk.recommendedAction,
        triggered_factors=[f.model_dump(by_alias=True) for f in risk.triggeredFactors],
        triggered_reasons=risk.triggeredReasons,
        explanation=explanation,
        organization_id=org_id,
        is_simulated=True,
        timestamp=ts_str,
    )
    return str(evt["id"])


@app.post(
    "/api/v1/demo/scenarios/run",
    response_model=TelemetryResponse,
    response_model_by_alias=True,
    status_code=status.HTTP_200_OK,
    tags=["Demo Scenarios"],
)
async def run_demo_scenario(
    body: DemoScenarioRunRequest,
    authorization: Optional[str] = Header(default=None, description="Optional Supabase Bearer JWT"),
    x_organization_id: Optional[str] = Header(default=None, alias="X-Organization-Id"),
    db: Optional[AsyncSession] = Depends(get_db),
) -> TelemetryResponse:
    """
    Executes repeatable, deterministic Aegis zero-trust security scenarios:
      - Scenario A ('normal', 'clean_trusted_device', 'low', 'scenario_a'): Legitimate user from familiar workstation (Score ~10, Low, ALLOW).
      - Scenario B ('new_device_failure', 'new_device', 'medium', 'scenario_b'): Unenrolled hardware + 1 prior failure (Score ~45, Medium, STEP_UP_CHALLENGE).
      - Scenario C ('commercial_vpn', 'vpn_unenrolled', 'vpn', 'high', 'scenario_c'): Commercial VPN exit + unenrolled host (Score ~80, High, FLAG_FOR_REVIEW).
      - Scenario D ('tor_geo_anomaly', 'anonymized_tor', 'tor', 'critical', 'scenario_d'): Tor exit relay + sanctioned country (Score 100, Critical, BLOCK).
      - Scenario E ('impossible_travel', 'scenario_e'): New York -> Tokyo displacement in 5 min (>130,000 km/h) (Score >= 85, Critical, BLOCK).
      - Scenario F ('repeated_failures', 'scenario_f'): Rapid brute-force simulation with 5 failures (Score >= 75, High, FLAG_FOR_REVIEW).
      - Scenario G ('unfamiliar_location', 'scenario_g'): First-time authentication from unfamiliar country Sydney AU (Score ~45, Medium, STEP_UP_CHALLENGE).
    """
    actor = None
    if authorization:
        try:
            actor = get_authenticated_actor(authorization)
        except (ConfigurationError, AuthenticationError):
            actor = None

    org_id = None
    if actor:
        try:
            org_id = await resolve_authorized_tenant(
                db=db,
                actor=actor,
                requested_org_id=x_organization_id,
                allow_unauthenticated_in_dev=True,
                require_membership=False,
            )
        except Exception:
            org_id = None

    actor_user_id = str(actor["id"]) if (actor and "id" in actor and actor["id"]) else None
    user_email = body.user_email.strip().lower() if body.user_email else "operator@sentinelauth.io"
    now = datetime.now(timezone.utc)
    scenario_key = body.scenario_id.strip().lower().replace("-", "_")

    if scenario_key in ("normal", "clean_trusted_device", "clean_device", "trusted_device", "low", "scenario_a"):
        loc = LocationModel(city="Seoul", country="KR", latitude=37.5665, longitude=126.9780)
        dev = {"browser": "Chrome 122", "os": "Windows 11", "deviceType": "desktop"}
        req = RiskEvaluationRequest(
            userEmail=user_email,
            ipAddress="192.168.1.100",
            device=dev,
            location=loc,
            isKnownDevice=True,
            isVpnOrTor=False,
            failedAttempts=0,
        )
        risk = evaluate_login_risk(req, known_countries=["KR"], current_time=now)
        event_id = await _persist_demo_event(
            db=db,
            user_email=user_email,
            user_id=actor_user_id,
            ip_address="192.168.1.100",
            device=dev,
            location=loc.model_dump(by_alias=True),
            status_str="SUCCESS",
            risk=risk,
            explanation=risk.explanation,
            org_id=org_id,
        )
        status_str = "SUCCESS"

    elif scenario_key in ("new_device_failure", "new_device", "medium", "scenario_b"):
        loc = LocationModel(city="Tokyo", country="JP", latitude=35.6762, longitude=139.6503)
        dev = {"browser": "Mobile Safari", "os": "iOS 18", "deviceType": "mobile"}
        req = RiskEvaluationRequest(
            userEmail=user_email,
            ipAddress="192.168.1.105",
            device=dev,
            location=loc,
            isKnownDevice=False,
            isVpnOrTor=False,
            failedAttempts=1,
        )
        risk = evaluate_login_risk(req, recent_failed_attempts=1, known_countries=["JP"], current_time=now)
        event_id = await _persist_demo_event(
            db=db,
            user_email=user_email,
            user_id=actor_user_id,
            ip_address="192.168.1.105",
            device=dev,
            location=loc.model_dump(by_alias=True),
            status_str="CHALLENGED",
            risk=risk,
            explanation=risk.explanation,
            org_id=org_id,
        )
        status_str = "CHALLENGED"

    elif scenario_key in ("commercial_vpn", "vpn_unenrolled", "vpn", "high", "scenario_c"):
        loc = LocationModel(city="Frankfurt", country="DE", latitude=50.1109, longitude=8.6821)
        dev = {"browser": "Firefox", "os": "Linux", "deviceType": "desktop"}
        req = RiskEvaluationRequest(
            userEmail=user_email,
            ipAddress="198.51.100.42",
            device=dev,
            location=loc,
            isKnownDevice=False,
            isVpnOrTor=True,
            failedAttempts=1,
        )
        risk = evaluate_login_risk(req, recent_failed_attempts=1, known_countries=["DE"], current_time=now)
        event_id = await _persist_demo_event(
            db=db,
            user_email=user_email,
            user_id=actor_user_id,
            ip_address="198.51.100.42",
            device=dev,
            location=loc.model_dump(by_alias=True),
            status_str="FLAGGED",
            risk=risk,
            explanation=risk.explanation,
            org_id=org_id,
        )
        status_str = "FLAGGED"

    elif scenario_key in ("tor_geo_anomaly", "anonymized_tor", "tor", "critical", "scenario_d"):
        loc = LocationModel(city="Unknown", country="KP", latitude=39.0392, longitude=125.7625)
        dev = {"browser": "Tor Browser", "os": "Unknown", "deviceType": "desktop"}
        req = RiskEvaluationRequest(
            userEmail=user_email,
            ipAddress="10.99.1.5",
            device=dev,
            location=loc,
            isKnownDevice=False,
            isVpnOrTor=True,
            failedAttempts=3,
        )
        risk = evaluate_login_risk(req, recent_failed_attempts=3, known_countries=["KR", "US"], current_time=now)
        event_id = await _persist_demo_event(
            db=db,
            user_email=user_email,
            user_id=actor_user_id,
            ip_address="10.99.1.5",
            device=dev,
            location=loc.model_dump(by_alias=True),
            status_str="BLOCKED",
            risk=risk,
            explanation=risk.explanation,
            org_id=org_id,
        )
        status_str = "BLOCKED"

    elif scenario_key in ("impossible_travel", "scenario_e"):
        # 1. Establish prior login in New York, US 5 minutes ago
        ny_loc = {"city": "New York", "country": "US", "latitude": 40.7128, "longitude": -74.0060}
        ny_ts = now - timedelta(minutes=5)
        ny_dev = {"browser": "Safari", "os": "macOS", "deviceType": "desktop"}
        ny_risk = RiskEvaluationResponse(
            riskScore=10,
            severity="low",
            recommendedAction="ALLOW",
            triggeredFactors=[],
            triggeredReasons=[],
            evaluatedAt=ny_ts.isoformat(),
            explanation="Initial baseline session established in New York.",
        )
        await _persist_demo_event(
            db=db,
            user_email=user_email,
            user_id=actor_user_id,
            ip_address="198.51.100.10",
            device=ny_dev,
            location=ny_loc,
            status_str="SUCCESS",
            risk=ny_risk,
            explanation="Initial baseline session established in New York.",
            org_id=org_id,
            timestamp=ny_ts,
        )
        ny_event = {
            "latitude": 40.7128,
            "longitude": -74.0060,
            "city": "New York",
            "country": "US",
            "timestamp": ny_ts.isoformat(),
        }

        # 2. Immediate anomalous login from Tokyo, JP (~10,850 km displacement in 5 min -> >130,000 km/h)
        tokyo_loc = LocationModel(city="Tokyo", country="JP", latitude=35.6762, longitude=139.6503)
        tokyo_dev = {"browser": "Chrome", "os": "Windows", "deviceType": "desktop"}
        req = RiskEvaluationRequest(
            userEmail=user_email,
            ipAddress="203.0.113.88",
            device=tokyo_dev,
            location=tokyo_loc,
            isKnownDevice=False,
            isVpnOrTor=False,
            failedAttempts=0,
        )
        risk = evaluate_login_risk(req, last_event=ny_event, known_countries=["US"], current_time=now)
        event_id = await _persist_demo_event(
            db=db,
            user_email=user_email,
            user_id=actor_user_id,
            ip_address="203.0.113.88",
            device=tokyo_dev,
            location=tokyo_loc.model_dump(by_alias=True),
            status_str="BLOCKED",
            risk=risk,
            explanation=risk.explanation,
            org_id=org_id,
        )
        status_str = "BLOCKED"

    elif scenario_key in ("repeated_failures", "scenario_f"):
        # Simulate prior failures
        for i in range(3):
            ts = now - timedelta(minutes=4 - i)
            fail_dev = {"browser": "Headless Chrome", "os": "Linux", "deviceType": "desktop"}
            fail_loc = {"city": "Frankfurt", "country": "DE", "latitude": 50.1109, "longitude": 8.6821}
            fail_risk = RiskEvaluationResponse(
                riskScore=60,
                severity="high",
                recommendedAction="FLAG_FOR_REVIEW",
                triggeredFactors=[],
                triggeredReasons=["Prior failed login attempt"],
                evaluatedAt=ts.isoformat(),
                explanation="Simulated automated attack probe.",
            )
            await _persist_demo_event(
                db=db,
                user_email=user_email,
                user_id=actor_user_id,
                ip_address="198.51.100.99",
                device=fail_dev,
                location=fail_loc,
                status_str="FAILED",
                risk=fail_risk,
                explanation="Simulated automated attack probe.",
                org_id=org_id,
                timestamp=ts,
            )

        # 5th failure triggers high-velocity alert
        loc = LocationModel(city="Frankfurt", country="DE", latitude=50.1109, longitude=8.6821)
        dev = {"browser": "Headless Chrome", "os": "Linux", "deviceType": "desktop"}
        req = RiskEvaluationRequest(
            userEmail=user_email,
            ipAddress="192.168.1.120",
            device=dev,
            location=loc,
            isKnownDevice=False,
            isVpnOrTor=False,
            failedAttempts=5,
        )
        risk = evaluate_login_risk(req, recent_failed_attempts=5, current_time=now)
        event_id = await _persist_demo_event(
            db=db,
            user_email=user_email,
            user_id=actor_user_id,
            ip_address="198.51.100.99",
            device=dev,
            location=loc.model_dump(by_alias=True),
            status_str="FLAGGED",
            risk=risk,
            explanation=risk.explanation,
            org_id=org_id,
        )
        status_str = "FLAGGED"

    elif scenario_key in ("unfamiliar_location", "scenario_g"):
        loc = LocationModel(city="Sydney", country="AU", latitude=-33.8688, longitude=151.2093)
        dev = {"browser": "Edge 123", "os": "Windows 11", "deviceType": "desktop"}
        req = RiskEvaluationRequest(
            userEmail=user_email,
            ipAddress="192.168.1.130",
            device=dev,
            location=loc,
            isKnownDevice=False,
            isVpnOrTor=False,
            failedAttempts=0,
        )
        risk = evaluate_login_risk(req, known_countries=["KR", "US"], current_time=now)
        event_id = await _persist_demo_event(
            db=db,
            user_email=user_email,
            user_id=actor_user_id,
            ip_address="192.168.1.130",
            device=dev,
            location=loc.model_dump(by_alias=True),
            status_str="CHALLENGED",
            risk=risk,
            explanation=risk.explanation,
            org_id=org_id,
        )
        status_str = "CHALLENGED"

    else:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unknown scenario ID: '{body.scenario_id}'. Available: clean_trusted_device, new_device_failure, commercial_vpn, tor_geo_anomaly, impossible_travel, repeated_failures, unfamiliar_location",
        )

    return TelemetryResponse(
        eventId=event_id,
        status=status_str,
        riskScore=risk.riskScore,
        severity=risk.severity,
        recommendedAction=risk.recommendedAction,
        triggeredFactors=risk.triggeredFactors,
        triggeredReasons=risk.triggeredReasons,
        explanation=risk.explanation,
        isSimulated=True,
        evaluatedAt=risk.evaluatedAt,
    )


async def enforce_endpoint_gate(
    actor: Optional[Dict[str, Any]],
    authorized_org: Optional[str],
    authorization: Optional[str],
    x_sentinel_grant: Optional[str],
    db: Optional[AsyncSession],
) -> None:
    """Enforces active authorization grant check on protected endpoints."""
    try:
        await verify_gate_access(
            actor=actor,
            authorized_org=authorized_org,
            authorization_header=authorization,
            x_sentinel_grant=x_sentinel_grant,
            db=db,
        )
    except AuthenticationError as auth_err:
        raise HTTPException(
            status_code=auth_err.status_code,
            detail=auth_err.message,
            headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
        )


async def enforce_organization_role(
    db: Optional[AsyncSession],
    actor: Optional[Dict[str, Any]],
    authorized_org: Optional[str],
    allowed_roles: List[str],
) -> Optional[str]:
    """Enforces organization-level RBAC based on persisted organization_members.role."""
    try:
        return await require_organization_role(
            db=db,
            actor=actor,
            organization_id=authorized_org,
            allowed_roles=allowed_roles,
        )
    except AuthenticationError as auth_err:
        raise HTTPException(
            status_code=auth_err.status_code,
            detail=auth_err.message,
            headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
        )


@app.get("/api/v1/risk/events", tags=["Telemetry"])
async def get_risk_events(
    limit: int = 50,
    user_email: Optional[str] = None,
    authorization: Optional[str] = Header(default=None, description="Supabase Bearer JWT"),
    x_organization_id: Optional[str] = Header(default=None, alias="X-Organization-Id"),
    x_sentinel_grant: Optional[str] = Header(default=None, alias="X-Sentinel-Grant"),
    organization_id: Optional[str] = None,
    db: Optional[AsyncSession] = Depends(get_db),
) -> Dict[str, Any]:
    """
    Returns persisted security events merged with risk evaluations.
    Enforces strict multi-tenant isolation based on verified actor membership.
    """
    actor = None
    if authorization:
        try:
            actor = get_authenticated_actor(authorization)
        except AuthenticationError as auth_err:
            raise HTTPException(
                status_code=auth_err.status_code,
                detail=f"Authentication failure: {auth_err.message}",
                headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
            )

    target_org_req = x_organization_id or organization_id
    try:
        authorized_org = await resolve_authorized_tenant(
            db=db,
            actor=actor,
            requested_org_id=target_org_req,
            allow_unauthenticated_in_dev=True,
            require_membership=True if actor else False,
        )
    except AuthenticationError as auth_err:
        raise HTTPException(
            status_code=auth_err.status_code,
            detail=auth_err.message,
            headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
        )

    await enforce_endpoint_gate(actor, authorized_org, authorization, x_sentinel_grant, db)

    if db is not None:
        events = await persistence_service.get_risk_events(
            db=db,
            limit=limit,
            filter_user_email=user_email,
            organization_id=authorized_org,
        )
    else:
        events = event_store.list_events(limit=limit, filter_user=user_email)
        if authorized_org:
            events = [e for e in events if e.get("organization_id") == authorized_org or not e.get("organization_id")]

    has_simulated = any(e.get("isSimulated") for e in events)
    return {
        "items": events,
        "total": len(events),
        "isDevelopmentFixtures": has_simulated,
    }


@app.get("/api/v1/risk/events/{event_id}", tags=["Telemetry", "Audit"])
@app.get("/api/v1/risk/events/{event_id}/audit", tags=["Telemetry", "Audit"])
async def get_risk_event_audit_detail_endpoint(
    event_id: str,
    authorization: Optional[str] = Header(default=None, description="Supabase Bearer JWT"),
    x_organization_id: Optional[str] = Header(default=None, alias="X-Organization-Id"),
    x_sentinel_grant: Optional[str] = Header(default=None, alias="X-Sentinel-Grant"),
    organization_id: Optional[str] = None,
    db: Optional[AsyncSession] = Depends(get_db),
) -> Dict[str, Any]:
    """
    Returns complete audit detail for a specific risk event including:
    - User and organization context
    - Source IP, location and device telemetry
    - Risk score, severity, recommended and enforced actions
    - Triggered risk factors and reasons
    - Authentication decision
    - Associated immutable audit logs and security alerts
    - Simulated vs genuine badge context
    Enforces strict multi-tenant authorization boundaries (403 on cross-tenant access).
    """
    actor = None
    if authorization:
        try:
            actor = get_authenticated_actor(authorization)
        except AuthenticationError as auth_err:
            raise HTTPException(
                status_code=auth_err.status_code,
                detail=f"Authentication failure: {auth_err.message}",
                headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
            )

    target_org_req = x_organization_id or organization_id
    try:
        authorized_org = await resolve_authorized_tenant(
            db=db,
            actor=actor,
            requested_org_id=target_org_req,
            allow_unauthenticated_in_dev=True,
            require_membership=True if actor else False,
        )
    except AuthenticationError as auth_err:
        raise HTTPException(
            status_code=auth_err.status_code,
            detail=auth_err.message,
            headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
        )

    await enforce_endpoint_gate(actor, authorized_org, authorization, x_sentinel_grant, db)

    detail = None
    import uuid as _uuid_mod
    is_uuid = False
    try:
        _uuid_mod.UUID(str(event_id))
        is_uuid = True
    except (ValueError, TypeError, AttributeError):
        is_uuid = False

    if db is not None and is_uuid:
        from app.repositories.login_event_repository import LoginEventRepository
        raw_evt = await LoginEventRepository.get_login_event_by_id(db, event_id=event_id)
        if raw_evt:
            if authorized_org and raw_evt.organization_id and str(raw_evt.organization_id) != str(authorized_org):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Unauthorized: Access to audit record of event '{event_id}' for foreign organization is forbidden.",
                )
            detail = await persistence_service.get_risk_event_audit_detail(
                db=db,
                event_id=event_id,
                organization_id=authorized_org,
            )

    if not detail:
        event_mem = event_store.get_event_by_id(event_id)
        if event_mem:
            mem_org = event_mem.get("organization_id")
            if authorized_org and mem_org and str(mem_org) != str(authorized_org):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Unauthorized: Access to audit record of event '{event_id}' for foreign organization is forbidden.",
                )

            raw_action = event_mem.get("recommended_action") or event_mem.get("recommendedAction") or "ALLOW"
            raw_status = event_mem.get("status") or "SUCCESS"
            enforced_action = raw_action
            if raw_status == "BLOCKED":
                enforced_action = "BLOCK"
            elif raw_status == "CHALLENGED":
                enforced_action = "STEP_UP_CHALLENGE"
            elif raw_status == "FLAGGED":
                enforced_action = "FLAG_FOR_REVIEW"
            elif raw_status == "SUCCESS":
                enforced_action = "ALLOW"

            detail = {
                "eventId": str(event_mem.get("id")),
                "id": str(event_mem.get("id")),
                "timestamp": event_mem.get("timestamp") or datetime.now(timezone.utc).isoformat(),
                "userId": event_mem.get("user_id") or event_mem.get("userId"),
                "userEmail": event_mem.get("user_email") or event_mem.get("userEmail") or "Unknown",
                "organizationId": mem_org or authorized_org,
                "ipAddress": event_mem.get("ip_address") or event_mem.get("ipAddress") or "127.0.0.1",
                "location": event_mem.get("location") or {"city": "Unknown", "country": "Unknown"},
                "device": event_mem.get("device") or {"browser": "Unknown", "os": "Unknown", "deviceType": "desktop"},
                "status": raw_status,
                "decision": raw_status,
                "riskScore": event_mem.get("risk_score") if event_mem.get("risk_score") is not None else event_mem.get("riskScore", 10),
                "severity": event_mem.get("severity") or "low",
                "recommendedAction": raw_action,
                "enforcedAction": enforced_action,
                "triggeredFactors": event_mem.get("triggered_factors") or event_mem.get("triggeredFactors") or [],
                "triggeredReasons": event_mem.get("triggered_reasons") or event_mem.get("triggeredReasons") or [],
                "explanation": event_mem.get("explanation") or "Evaluated by SentinelAuth zero-trust risk engine.",
                "resolved": raw_status == "SUCCESS" or raw_action == "ALLOW",
                "isSimulated": bool(event_mem.get("is_simulated", event_mem.get("isSimulated", False))),
                "auditLogs": [],
                "alerts": [],
            }

    if not detail:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Risk event '{event_id}' not found.",
        )

    return detail


# ============================================================================
# Phase 4 — IP Geolocation & Live Threat Map Endpoints
# ============================================================================

async def _authorize_map_request(
    authorization: Optional[str],
    x_organization_id: Optional[str],
    organization_id: Optional[str],
    x_sentinel_grant: Optional[str],
    db: Optional[AsyncSession],
) -> tuple[Dict[str, Any], Optional[str]]:
    """
    Shared strict authentication, RBAC, tenant isolation, and SentinelAccessGrant
    enforcement for Threat Map and GeoIP endpoints.
    """
    if not authorization:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unauthorized: Authentication token is required for threat map and GeoIP operations.",
            headers={"WWW-Authenticate": 'Bearer error="missing_token"'},
        )

    try:
        actor = get_authenticated_actor(authorization)
    except AuthenticationError as auth_err:
        raise HTTPException(
            status_code=auth_err.status_code,
            detail=f"Authentication failure: {auth_err.message}",
            headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
        )

    target_org_req = x_organization_id or organization_id
    try:
        authorized_org = await resolve_authorized_tenant(
            db=db,
            actor=actor,
            requested_org_id=target_org_req,
            allow_unauthenticated_in_dev=False,
            require_membership=True,
        )
        await require_organization_role(
            db=db,
            actor=actor,
            organization_id=authorized_org,
            allowed_roles=["owner", "admin", "analyst", "viewer"],
        )
    except AuthenticationError as auth_err:
        raise HTTPException(
            status_code=auth_err.status_code,
            detail=auth_err.message,
            headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
        )

    await enforce_endpoint_gate(actor, authorized_org, authorization, x_sentinel_grant, db)
    return actor, authorized_org


@app.get(
    "/api/v1/risk/geoip/{ip_address:path}",
    response_model=IPIntelligenceResponse,
    response_model_by_alias=True,
    tags=["Threat Map", "GeoIP"],
)
async def lookup_ip_geolocation(
    ip_address: str,
    authorization: Optional[str] = Header(default=None, description="Supabase Bearer JWT"),
    x_organization_id: Optional[str] = Header(default=None, alias="X-Organization-Id"),
    x_sentinel_grant: Optional[str] = Header(default=None, alias="X-Sentinel-Grant"),
    organization_id: Optional[str] = None,
    db: Optional[AsyncSession] = Depends(get_db),
) -> IPIntelligenceResponse:
    """
    Resolves an IPv4 or IPv6 address via the authoritative MaxMind GeoIP & Threat Reputation engine.
    Strictly rejects private, loopback, link-local, reserved, and RFC 5737/3849 documentation IP ranges.
    """
    await _authorize_map_request(authorization, x_organization_id, organization_id, x_sentinel_grant, db)
    intel = GeoIPService.lookup_ip_intelligence(ip_address)
    return IPIntelligenceResponse(**intel)


@app.get(
    "/api/v1/risk/map/events",
    response_model=ThreatMapEventsResponse,
    response_model_by_alias=True,
    tags=["Threat Map", "GeoIP"],
)
async def get_threat_map_events(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    severity: Optional[str] = None,
    country: Optional[str] = None,
    threat_type: Optional[str] = Query(default=None, alias="threatType"),
    start_date: Optional[str] = Query(default=None, alias="startDate"),
    end_date: Optional[str] = Query(default=None, alias="endDate"),
    include_simulated: bool = Query(default=True, alias="includeSimulated"),
    authorization: Optional[str] = Header(default=None, description="Supabase Bearer JWT"),
    x_organization_id: Optional[str] = Header(default=None, alias="X-Organization-Id"),
    x_sentinel_grant: Optional[str] = Header(default=None, alias="X-Sentinel-Grant"),
    organization_id: Optional[str] = None,
    db: Optional[AsyncSession] = Depends(get_db),
) -> ThreatMapEventsResponse:
    """
    Returns tenant-scoped geolocated security events and same-user impossible-travel segments
    with filtering by severity, country, threat type, date window, and simulation status.
    """
    _, authorized_org = await _authorize_map_request(
        authorization, x_organization_id, organization_id, x_sentinel_grant, db
    )

    fetch_limit = min(max(limit + offset, 200), 1000)
    if db is not None:
        raw_events = await persistence_service.get_risk_events(
            db=db,
            limit=fetch_limit,
            organization_id=authorized_org,
        )
    else:
        raw_events = event_store.list_events(limit=fetch_limit)
        if authorized_org:
            raw_events = [
                e for e in raw_events
                if e.get("organization_id") == authorized_org or not e.get("organization_id")
            ]

    start_dt: Optional[datetime] = None
    end_dt: Optional[datetime] = None
    if start_date:
        try:
            start_dt = datetime.fromisoformat(start_date.replace("Z", "+00:00"))
            if start_dt.tzinfo is None:
                start_dt = start_dt.replace(tzinfo=timezone.utc)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid startDate ISO-8601 format.")
    if end_date:
        try:
            end_dt = datetime.fromisoformat(end_date.replace("Z", "+00:00"))
            if end_dt.tzinfo is None:
                end_dt = end_dt.replace(tzinfo=timezone.utc)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid endDate ISO-8601 format.")

    sev_filter = severity.strip().lower() if severity and severity.strip().lower() != "all" else None
    country_filter = country.strip().upper() if country and country.strip().lower() != "all" else None
    threat_filter = threat_type.strip().lower() if threat_type and threat_type.strip().lower() != "all" else None

    filtered_raw: List[Dict[str, Any]] = []
    for evt in raw_events:
        is_sim = bool(evt.get("isSimulated", evt.get("is_simulated", False)))
        if not include_simulated and is_sim:
            continue

        evt_sev = (evt.get("severity") or "low").lower()
        if sev_filter and evt_sev != sev_filter:
            continue

        loc = evt.get("location") or {}
        evt_country_code = (loc.get("countryCode") or loc.get("country_code") or "").upper()
        evt_country = (loc.get("country") or "").upper()
        if country_filter and country_filter not in (evt_country_code, evt_country):
            continue

        ts_raw = evt.get("timestamp")
        if (start_dt or end_dt) and ts_raw:
            try:
                evt_ts = datetime.fromisoformat(str(ts_raw).replace("Z", "+00:00"))
                if evt_ts.tzinfo is None:
                    evt_ts = evt_ts.replace(tzinfo=timezone.utc)
                if start_dt and evt_ts < start_dt:
                    continue
                if end_dt and evt_ts > end_dt:
                    continue
            except ValueError:
                pass

        ip_addr = evt.get("ipAddress") or evt.get("ip_address") or "127.0.0.1"
        rep = IPReputationService.evaluate_reputation(ip_addr)
        factors = evt.get("triggeredFactors") or evt.get("triggered_factors") or []
        factor_ids = {
            (f.get("id") if isinstance(f, dict) else getattr(f, "id", ""))
            for f in factors
        }
        is_tor = bool(rep.get("isTor", False) or "FACTOR-IP-TOR" in factor_ids)
        is_vpn = bool(rep.get("isVpn", False) or "FACTOR-IP-VPN" in factor_ids)
        has_it = "FACTOR-GEO-IMPOSSIBLE-TRAVEL" in factor_ids

        if threat_filter == "tor" and not is_tor:
            continue
        if threat_filter == "vpn" and not is_vpn:
            continue
        if threat_filter == "impossible_travel" and not has_it:
            continue

        enriched = dict(evt)
        enriched["_is_tor"] = is_tor
        enriched["_is_vpn"] = is_vpn
        enriched["_has_it"] = has_it
        filtered_raw.append(enriched)

    segments = LocationService.compute_impossible_travel_segments(filtered_raw)
    suspicious_event_ids = set()
    for seg in segments:
        if seg.get("isSuspicious"):
            suspicious_event_ids.add(seg["fromEventId"])
            suspicious_event_ids.add(seg["toEventId"])

    total_count = len(filtered_raw)
    paged = filtered_raw[offset: offset + limit]

    map_items: List[MapEventItem] = []
    for evt in paged:
        eid = str(evt.get("id") or evt.get("eventId"))
        ip_addr = evt.get("ipAddress") or evt.get("ip_address") or "127.0.0.1"
        is_sim = bool(evt.get("isSimulated", evt.get("is_simulated", False)))
        loc_dict = dict(evt.get("location") or {}) if isinstance(evt.get("location"), dict) else {}

        _, ip_cat = IPParser.classify_ip(ip_addr)
        if ip_cat in ("documentation_test", "private", "loopback", "link_local", "reserved", "multicast", "unspecified", "invalid"):
            if not is_sim:
                loc_dict.update({
                    "latitude": None,
                    "longitude": None,
                    "resolutionStatus": "private_reserved" if ip_cat != "invalid" else "invalid",
                    "message": "Geolocation unavailable — reserved/test IP address.",
                })
        elif loc_dict.get("latitude") is None or loc_dict.get("longitude") is None:
            intel = GeoIPService.lookup_ip_intelligence(ip_addr)
            if intel.get("resolutionStatus") == "resolved":
                loc_dict.update({
                    "city": intel.get("city") or "Unknown",
                    "country": intel.get("country") or "Unknown",
                    "countryCode": intel.get("countryCode"),
                    "region": intel.get("region"),
                    "timezone": intel.get("timezone"),
                    "latitude": intel.get("latitude"),
                    "longitude": intel.get("longitude"),
                    "accuracyRadius": intel.get("accuracyRadius"),
                    "isp": intel.get("isp"),
                    "asn": intel.get("asn"),
                    "networkProvider": intel.get("networkProvider"),
                    "resolutionStatus": "resolved",
                    "provider": intel.get("provider"),
                    "isTestDatabase": intel.get("isTestDatabase"),
                })

        dev_dict = evt.get("device") or {}
        raw_action = evt.get("recommendedAction") or evt.get("recommended_action") or "ALLOW"
        raw_status = evt.get("status") or "RECORDED"
        enforced = evt.get("enforcedAction") or raw_action
        map_items.append(
            MapEventItem(
                id=eid,
                eventId=eid,
                userId=evt.get("userId") or evt.get("user_id"),
                userEmail=evt.get("userEmail") or evt.get("user_email") or "Unknown",
                organizationId=evt.get("organizationId") or evt.get("organization_id") or authorized_org,
                ipAddress=evt.get("ipAddress") or evt.get("ip_address") or "127.0.0.1",
                location=LocationModel(**loc_dict) if isinstance(loc_dict, dict) else loc_dict,
                device=DeviceModel(**dev_dict) if isinstance(dev_dict, dict) else dev_dict,
                riskScore=int(evt.get("riskScore") if evt.get("riskScore") is not None else evt.get("risk_score", 0)),
                severity=evt.get("severity") or "low",
                recommendedAction=raw_action,
                enforcedAction=enforced,
                triggeredFactors=evt.get("triggeredFactors") or evt.get("triggered_factors") or [],
                status=raw_status,
                timestamp=str(evt.get("timestamp") or datetime.now(timezone.utc).isoformat()),
                isSimulated=bool(evt.get("isSimulated", evt.get("is_simulated", False))),
                isVpn=bool(evt.get("_is_vpn", False)),
                isTor=bool(evt.get("_is_tor", False)),
                hasImpossibleTravel=bool(evt.get("_has_it", False) or eid in suspicious_event_ids),
            )
        )

    return ThreatMapEventsResponse(
        events=map_items,
        impossibleTravelSegments=[ImpossibleTravelSegment(**s) for s in segments],
        totalCount=total_count,
        limit=limit,
        offset=offset,
        geoipStatus=GeoIPService.get_provider_status(),
    )


@app.get(
    "/api/v1/risk/map/impossible-travel",
    tags=["Threat Map", "GeoIP"],
)
async def get_impossible_travel_routes(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    include_simulated: bool = Query(default=True, alias="includeSimulated"),
    authorization: Optional[str] = Header(default=None, description="Supabase Bearer JWT"),
    x_organization_id: Optional[str] = Header(default=None, alias="X-Organization-Id"),
    x_sentinel_grant: Optional[str] = Header(default=None, alias="X-Sentinel-Grant"),
    organization_id: Optional[str] = None,
    db: Optional[AsyncSession] = Depends(get_db),
) -> Dict[str, Any]:
    """
    Returns impossible-travel route segments for same-user login sequences within the authorized tenant.
    """
    map_resp = await get_threat_map_events(
        limit=500,
        offset=0,
        include_simulated=include_simulated,
        authorization=authorization,
        x_organization_id=x_organization_id,
        x_sentinel_grant=x_sentinel_grant,
        organization_id=organization_id,
        db=db,
    )
    segs = map_resp.impossible_travel_segments
    return {
        "segments": [s.model_dump(by_alias=True) for s in segs[offset: offset + limit]],
        "totalCount": len(segs),
        "thresholdKmh": 900.0,
    }


@app.get(
    "/api/v1/risk/events/{event_id}/location",
    response_model=EventLocationDetailResponse,
    response_model_by_alias=True,
    tags=["Threat Map", "Audit", "GeoIP"],
)
async def get_event_location_detail(
    event_id: str,
    authorization: Optional[str] = Header(default=None, description="Supabase Bearer JWT"),
    x_organization_id: Optional[str] = Header(default=None, alias="X-Organization-Id"),
    x_sentinel_grant: Optional[str] = Header(default=None, alias="X-Sentinel-Grant"),
    organization_id: Optional[str] = None,
    db: Optional[AsyncSession] = Depends(get_db),
) -> EventLocationDetailResponse:
    """
    Returns authorized location, GeoIP accuracy metadata, Tor/VPN indicators, and
    impossible-travel context for a single audit event.
    """
    _, authorized_org = await _authorize_map_request(
        authorization, x_organization_id, organization_id, x_sentinel_grant, db
    )

    detail = await get_risk_event_audit_detail_endpoint(
        event_id=event_id,
        authorization=authorization,
        x_organization_id=x_organization_id,
        x_sentinel_grant=x_sentinel_grant,
        organization_id=authorized_org,
        db=db,
    )

    ip_addr = detail.get("ipAddress") or "127.0.0.1"
    _, ip_cat = IPParser.classify_ip(ip_addr)
    rep = IPReputationService.evaluate_reputation(ip_addr)
    factors = detail.get("triggeredFactors") or []
    factor_ids = {
        (f.get("id") if isinstance(f, dict) else getattr(f, "id", ""))
        for f in factors
    }
    loc_dict = detail.get("location") or {}
    if isinstance(loc_dict, dict):
        if ip_cat in ("documentation_test", "private", "loopback", "link_local", "reserved", "multicast", "unspecified") and not detail.get("isSimulated"):
            loc_dict = {
                **loc_dict,
                "latitude": None,
                "longitude": None,
                "resolutionStatus": "private_reserved",
                "message": "Geolocation unavailable — reserved/test IP address.",
            }
        loc_model = LocationModel(**loc_dict)
    else:
        loc_model = loc_dict

    return EventLocationDetailResponse(
        eventId=str(detail.get("id") or detail.get("eventId") or event_id),
        ipAddress=ip_addr,
        ipCategory=ip_cat,
        location=loc_model,
        isVpn=bool(rep.get("isVpn", False) or "FACTOR-IP-VPN" in factor_ids),
        isTor=bool(rep.get("isTor", False) or "FACTOR-IP-TOR" in factor_ids),
        triggeredFactors=factors,
        recommendedAction=detail.get("recommendedAction") or "ALLOW",
        enforcedAction=detail.get("enforcedAction"),
        decision=detail.get("decision") or detail.get("status") or "RECORDED",
        riskScore=int(detail.get("riskScore", 0)),
        severity=detail.get("severity") or "low",
        timestamp=str(detail.get("timestamp") or datetime.now(timezone.utc).isoformat()),
        isSimulated=bool(detail.get("isSimulated", False)),
        impossibleTravelSegment=None,
    )


@app.get("/api/v1/activity/metrics", tags=["Telemetry"])
async def get_activity_metrics(
    authorization: Optional[str] = Header(default=None, description="Supabase Bearer JWT"),
    x_organization_id: Optional[str] = Header(default=None, alias="X-Organization-Id"),
    x_sentinel_grant: Optional[str] = Header(default=None, alias="X-Sentinel-Grant"),
    organization_id: Optional[str] = None,
    db: Optional[AsyncSession] = Depends(get_db),
) -> Dict[str, Any]:
    """
    Returns calculated risk metrics for dashboard aggregation based on persisted events.
    Enforces strict multi-tenant isolation.
    """
    actor = None
    if authorization:
        try:
            actor = get_authenticated_actor(authorization)
        except AuthenticationError as auth_err:
            raise HTTPException(
                status_code=auth_err.status_code,
                detail=f"Authentication failure: {auth_err.message}",
                headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
            )

    target_org_req = x_organization_id or organization_id
    try:
        authorized_org = await resolve_authorized_tenant(
            db=db,
            actor=actor,
            requested_org_id=target_org_req,
            allow_unauthenticated_in_dev=True,
            require_membership=True if actor else False,
        )
    except AuthenticationError as auth_err:
        raise HTTPException(
            status_code=auth_err.status_code,
            detail=auth_err.message,
            headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
        )

    await enforce_endpoint_gate(actor, authorized_org, authorization, x_sentinel_grant, db)

    if db is not None:
        return await persistence_service.get_dashboard_metrics(db=db, organization_id=authorized_org)
    return event_store.get_metrics(organization_id=authorized_org)


@app.get("/api/v1/activity/logins", tags=["Telemetry"])
async def get_login_activities(
    limit: int = 50,
    authorization: Optional[str] = Header(default=None, description="Supabase Bearer JWT"),
    x_organization_id: Optional[str] = Header(default=None, alias="X-Organization-Id"),
    x_sentinel_grant: Optional[str] = Header(default=None, alias="X-Sentinel-Grant"),
    organization_id: Optional[str] = None,
    db: Optional[AsyncSession] = Depends(get_db),
) -> Dict[str, Any]:
    """
    Returns login activity history.
    Enforces strict multi-tenant isolation.
    """
    actor = None
    if authorization:
        try:
            actor = get_authenticated_actor(authorization)
        except AuthenticationError as auth_err:
            raise HTTPException(
                status_code=auth_err.status_code,
                detail=f"Authentication failure: {auth_err.message}",
                headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
            )

    target_org_req = x_organization_id or organization_id
    try:
        authorized_org = await resolve_authorized_tenant(
            db=db,
            actor=actor,
            requested_org_id=target_org_req,
            allow_unauthenticated_in_dev=True,
            require_membership=True if actor else False,
        )
    except AuthenticationError as auth_err:
        raise HTTPException(
            status_code=auth_err.status_code,
            detail=auth_err.message,
            headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
        )

    await enforce_endpoint_gate(actor, authorized_org, authorization, x_sentinel_grant, db)

    if db is not None:
        activities = await persistence_service.get_login_activities(db=db, limit=limit, organization_id=authorized_org)
    else:
        events = event_store.list_events(limit=limit)
        if authorized_org:
            events = [e for e in events if e.get("organization_id") == authorized_org or not e.get("organization_id")]
        activities = [
            {
                "id": evt["id"],
                "userEmail": evt["userEmail"],
                "ipAddress": evt["ipAddress"],
                "location": f"{evt['location'].get('city', 'Unknown')}, {evt['location'].get('country', 'Unknown')}" if isinstance(evt.get("location"), dict) else "Unknown",
                "device": f"{evt['device'].get('browser', 'Client')} ({evt['device'].get('os', 'OS')})" if isinstance(evt.get("device"), dict) else "Client",
                "status": evt["status"],
                "riskScore": evt["riskScore"],
                "timestamp": evt["timestamp"],
                "isSimulated": evt.get("isSimulated", False),
            }
            for evt in events
        ]

    return {
        "items": activities,
        "total": len(activities),
        "isDevelopmentFixtures": any(a.get("isSimulated") for a in activities),
    }


DEFAULT_ZERO_TRUST_POLICIES = [
    {
        "id": "POL-001",
        "name": "Enforce WebAuthn Step-Up on Medium Risk",
        "description": "Demands FIDO2 / Passkey authentication when composite risk score exceeds 30.",
        "isEnabled": True,
        "thresholdScore": 30,
        "action": "STEP_UP_CHALLENGE",
        "enforcementMode": "ENFORCE",
        "configuration": {"challenge_threshold": 30},
        "updatedAt": datetime.now(timezone.utc).isoformat(),
    },
    {
        "id": "POL-002",
        "name": "Block Anonymous Proxy & Velocity Spikes",
        "description": "Automatically blocks authentication attempts originating from flagged proxies exceeding threshold 85.",
        "isEnabled": True,
        "thresholdScore": 85,
        "action": "BLOCK",
        "enforcementMode": "ENFORCE",
        "configuration": {"auto_block_threshold": 85},
        "updatedAt": datetime.now(timezone.utc).isoformat(),
    },
]


@app.get("/api/v1/policies", tags=["Policies"])
async def get_policies(
    authorization: Optional[str] = Header(default=None, description="Supabase Bearer JWT"),
    x_organization_id: Optional[str] = Header(default=None, alias="X-Organization-Id"),
    x_sentinel_grant: Optional[str] = Header(default=None, alias="X-Sentinel-Grant"),
    organization_id: Optional[str] = None,
    db: Optional[AsyncSession] = Depends(get_db),
) -> List[Dict[str, Any]]:
    """
    Returns configured adaptive zero-trust access policies for the authorized organization.
    """
    actor = None
    if authorization:
        try:
            actor = get_authenticated_actor(authorization)
        except AuthenticationError as auth_err:
            raise HTTPException(
                status_code=auth_err.status_code,
                detail=f"Authentication failure: {auth_err.message}",
                headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
            )

    target_org_req = x_organization_id or organization_id
    try:
        authorized_org = await resolve_authorized_tenant(
            db=db,
            actor=actor,
            requested_org_id=target_org_req,
            allow_unauthenticated_in_dev=True,
            require_membership=True if actor else False,
        )
    except AuthenticationError as auth_err:
        raise HTTPException(
            status_code=auth_err.status_code,
            detail=auth_err.message,
            headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
        )

    await enforce_endpoint_gate(actor, authorized_org, authorization, x_sentinel_grant, db)

    if db is not None and authorized_org:
        policies_db = await PolicyService.get_organization_policies(db=db, organization_id=authorized_org)
        if policies_db:
            return [
                {
                    "id": p.id,
                    "name": p.name,
                    "description": p.description or "",
                    "isEnabled": p.is_enabled,
                    "thresholdScore": (p.configuration or {}).get("challenge_threshold", 30),
                    "action": "BLOCK" if p.enforcement_mode == "ENFORCE" else "STEP_UP_CHALLENGE",
                    "enforcementMode": p.enforcement_mode,
                    "configuration": p.configuration or {},
                    "updatedAt": p.updated_at.isoformat() if p.updated_at else datetime.now(timezone.utc).isoformat(),
                }
                for p in policies_db
            ]

    return DEFAULT_ZERO_TRUST_POLICIES


@app.post("/api/v1/policies", status_code=status.HTTP_201_CREATED, tags=["Policies"])
async def create_policy(
    body: CreatePolicyRequest,
    authorization: Optional[str] = Header(default=None, description="Supabase Bearer JWT"),
    x_organization_id: Optional[str] = Header(default=None, alias="X-Organization-Id"),
    x_sentinel_grant: Optional[str] = Header(default=None, alias="X-Sentinel-Grant"),
    organization_id: Optional[str] = None,
    db: Optional[AsyncSession] = Depends(get_db),
) -> Dict[str, Any]:
    """
    Creates a new security policy for the authorized organization.
    """
    actor = None
    if authorization:
        try:
            actor = get_authenticated_actor(authorization)
        except AuthenticationError as auth_err:
            raise HTTPException(
                status_code=auth_err.status_code,
                detail=f"Authentication failure: {auth_err.message}",
                headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
            )

    target_org_req = x_organization_id or organization_id
    try:
        authorized_org = await resolve_authorized_tenant(
            db=db,
            actor=actor,
            requested_org_id=target_org_req,
            allow_unauthenticated_in_dev=True,
            require_membership=True if actor else False,
        )
    except AuthenticationError as auth_err:
        raise HTTPException(
            status_code=auth_err.status_code,
            detail=auth_err.message,
            headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
        )

    await enforce_endpoint_gate(actor, authorized_org, authorization, x_sentinel_grant, db)
    await enforce_organization_role(db, actor, authorized_org, ["owner", "admin"])

    if not authorized_org:
        authorized_org = "00000000-0000-0000-0000-000000000001"

    if db is None:
        raise HTTPException(status_code=503, detail="Database persistence unavailable")

    actor_id = actor.get("id") if actor else None
    policy = await PolicyService.create_policy(
        db=db,
        organization_id=authorized_org,
        name=body.name,
        description=body.description,
        enforcement_mode=body.enforcement_mode,
        configuration=body.configuration,
        is_enabled=body.is_enabled,
        actor_id=actor_id,
    )

    return {
        "id": policy.id,
        "name": policy.name,
        "description": policy.description or "",
        "isEnabled": policy.is_enabled,
        "thresholdScore": (policy.configuration or {}).get("challenge_threshold", 30),
        "action": "BLOCK" if policy.enforcement_mode == "ENFORCE" else "STEP_UP_CHALLENGE",
        "enforcementMode": policy.enforcement_mode,
        "configuration": policy.configuration or {},
        "updatedAt": policy.updated_at.isoformat() if policy.updated_at else datetime.now(timezone.utc).isoformat(),
    }


@app.put("/api/v1/policies/{policy_id}", tags=["Policies"])
async def update_policy(
    policy_id: str,
    body: UpdatePolicyRequest,
    authorization: Optional[str] = Header(default=None, description="Supabase Bearer JWT"),
    x_organization_id: Optional[str] = Header(default=None, alias="X-Organization-Id"),
    x_sentinel_grant: Optional[str] = Header(default=None, alias="X-Sentinel-Grant"),
    organization_id: Optional[str] = None,
    db: Optional[AsyncSession] = Depends(get_db),
) -> Dict[str, Any]:
    """Updates an existing security policy."""
    actor = None
    if authorization:
        try:
            actor = get_authenticated_actor(authorization)
        except AuthenticationError as auth_err:
            raise HTTPException(
                status_code=auth_err.status_code,
                detail=f"Authentication failure: {auth_err.message}",
                headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
            )

    target_org_req = x_organization_id or organization_id
    try:
        authorized_org = await resolve_authorized_tenant(
            db=db,
            actor=actor,
            requested_org_id=target_org_req,
            allow_unauthenticated_in_dev=True,
            require_membership=True if actor else False,
        )
    except AuthenticationError as auth_err:
        raise HTTPException(
            status_code=auth_err.status_code,
            detail=auth_err.message,
            headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
        )

    await enforce_endpoint_gate(actor, authorized_org, authorization, x_sentinel_grant, db)
    await enforce_organization_role(db, actor, authorized_org, ["owner", "admin"])

    if not authorized_org:
        authorized_org = "00000000-0000-0000-0000-000000000001"

    if db is None:
        raise HTTPException(status_code=503, detail="Database persistence unavailable")

    actor_id = actor.get("id") if actor else None
    policy = await PolicyService.update_policy(
        db=db,
        organization_id=authorized_org,
        policy_id=policy_id,
        name=body.name,
        description=body.description,
        enforcement_mode=body.enforcement_mode,
        configuration=body.configuration,
        is_enabled=body.is_enabled,
        actor_id=actor_id,
    )
    if not policy:
        raise HTTPException(status_code=404, detail="Policy not found")

    return {
        "id": policy.id,
        "name": policy.name,
        "description": policy.description or "",
        "isEnabled": policy.is_enabled,
        "thresholdScore": (policy.configuration or {}).get("challenge_threshold", 30),
        "action": "BLOCK" if policy.enforcement_mode == "ENFORCE" else "STEP_UP_CHALLENGE",
        "enforcementMode": policy.enforcement_mode,
        "configuration": policy.configuration or {},
        "updatedAt": policy.updated_at.isoformat() if policy.updated_at else datetime.now(timezone.utc).isoformat(),
    }


@app.patch("/api/v1/policies/{policy_id}/toggle", tags=["Policies"])
async def toggle_policy(
    policy_id: str,
    body: TogglePolicyRequest,
    authorization: Optional[str] = Header(default=None, description="Supabase Bearer JWT"),
    x_organization_id: Optional[str] = Header(default=None, alias="X-Organization-Id"),
    x_sentinel_grant: Optional[str] = Header(default=None, alias="X-Sentinel-Grant"),
    organization_id: Optional[str] = None,
    db: Optional[AsyncSession] = Depends(get_db),
) -> Dict[str, Any]:
    """Toggles policy enabled/disabled state."""
    actor = None
    if authorization:
        try:
            actor = get_authenticated_actor(authorization)
        except AuthenticationError as auth_err:
            raise HTTPException(
                status_code=auth_err.status_code,
                detail=f"Authentication failure: {auth_err.message}",
                headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
            )

    target_org_req = x_organization_id or organization_id
    try:
        authorized_org = await resolve_authorized_tenant(
            db=db,
            actor=actor,
            requested_org_id=target_org_req,
            allow_unauthenticated_in_dev=True,
            require_membership=True if actor else False,
        )
    except AuthenticationError as auth_err:
        raise HTTPException(
            status_code=auth_err.status_code,
            detail=auth_err.message,
            headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
        )

    await enforce_endpoint_gate(actor, authorized_org, authorization, x_sentinel_grant, db)
    await enforce_organization_role(db, actor, authorized_org, ["owner", "admin"])

    if not authorized_org:
        authorized_org = "00000000-0000-0000-0000-000000000001"

    if db is None:
        raise HTTPException(status_code=503, detail="Database persistence unavailable")

    actor_id = actor.get("id") if actor else None
    policy = await PolicyService.toggle_policy(
        db=db,
        organization_id=authorized_org,
        policy_id=policy_id,
        is_enabled=body.is_enabled,
        actor_id=actor_id,
    )
    if not policy:
        raise HTTPException(status_code=404, detail="Policy not found")

    return {
        "id": policy.id,
        "name": policy.name,
        "description": policy.description or "",
        "isEnabled": policy.is_enabled,
        "thresholdScore": (policy.configuration or {}).get("challenge_threshold", 30),
        "action": "BLOCK" if policy.enforcement_mode == "ENFORCE" else "STEP_UP_CHALLENGE",
        "enforcementMode": policy.enforcement_mode,
        "configuration": policy.configuration or {},
        "updatedAt": policy.updated_at.isoformat() if policy.updated_at else datetime.now(timezone.utc).isoformat(),
    }


@app.delete("/api/v1/policies/{policy_id}", tags=["Policies"])
async def delete_policy(
    policy_id: str,
    authorization: Optional[str] = Header(default=None, description="Supabase Bearer JWT"),
    x_organization_id: Optional[str] = Header(default=None, alias="X-Organization-Id"),
    x_sentinel_grant: Optional[str] = Header(default=None, alias="X-Sentinel-Grant"),
    organization_id: Optional[str] = None,
    db: Optional[AsyncSession] = Depends(get_db),
) -> Dict[str, Any]:
    """Deletes a security policy."""
    actor = None
    if authorization:
        try:
            actor = get_authenticated_actor(authorization)
        except AuthenticationError as auth_err:
            raise HTTPException(
                status_code=auth_err.status_code,
                detail=f"Authentication failure: {auth_err.message}",
                headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
            )

    target_org_req = x_organization_id or organization_id
    try:
        authorized_org = await resolve_authorized_tenant(
            db=db,
            actor=actor,
            requested_org_id=target_org_req,
            allow_unauthenticated_in_dev=True,
            require_membership=True if actor else False,
        )
    except AuthenticationError as auth_err:
        raise HTTPException(
            status_code=auth_err.status_code,
            detail=auth_err.message,
            headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
        )

    await enforce_endpoint_gate(actor, authorized_org, authorization, x_sentinel_grant, db)
    await enforce_organization_role(db, actor, authorized_org, ["owner", "admin"])

    if not authorized_org:
        authorized_org = "00000000-0000-0000-0000-000000000001"

    if db is None:
        raise HTTPException(status_code=503, detail="Database persistence unavailable")

    actor_id = actor.get("id") if actor else None
    deleted = await PolicyService.delete_policy(
        db=db,
        organization_id=authorized_org,
        policy_id=policy_id,
        actor_id=actor_id,
    )
    if not deleted:
        raise HTTPException(status_code=404, detail="Policy not found")

    return {"status": "deleted", "id": policy_id}


# ============================================================================
# Trusted Devices Endpoints
# ============================================================================

@app.get("/api/v1/devices", tags=["Devices"])
async def get_devices(
    limit: int = 50,
    authorization: Optional[str] = Header(default=None, description="Supabase Bearer JWT"),
    x_organization_id: Optional[str] = Header(default=None, alias="X-Organization-Id"),
    x_sentinel_grant: Optional[str] = Header(default=None, alias="X-Sentinel-Grant"),
    organization_id: Optional[str] = None,
    db: Optional[AsyncSession] = Depends(get_db),
) -> List[Dict[str, Any]]:
    """Returns trusted hardware devices for the authorized organization."""
    actor = None
    if authorization:
        try:
            actor = get_authenticated_actor(authorization)
        except AuthenticationError as auth_err:
            raise HTTPException(
                status_code=auth_err.status_code,
                detail=f"Authentication failure: {auth_err.message}",
                headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
            )

    target_org_req = x_organization_id or organization_id
    try:
        authorized_org = await resolve_authorized_tenant(
            db=db,
            actor=actor,
            requested_org_id=target_org_req,
            allow_unauthenticated_in_dev=True,
            require_membership=True if actor else False,
        )
    except AuthenticationError as auth_err:
        raise HTTPException(
            status_code=auth_err.status_code,
            detail=auth_err.message,
            headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
        )

    await enforce_endpoint_gate(actor, authorized_org, authorization, x_sentinel_grant, db)

    if db is not None and authorized_org:
        devices_db = await DeviceService.list_devices(db=db, organization_id=authorized_org, limit=limit)
        return [
            {
                "id": d.id,
                "deviceId": d.device_id,
                "deviceName": d.device_name,
                "browser": d.browser,
                "os": d.os,
                "ipAddress": d.ip_address or "Unknown",
                "isTrusted": d.is_trusted,
                "isCurrentDevice": False,
                "lastUsedAt": d.last_used_at.isoformat() if d.last_used_at else datetime.now(timezone.utc).isoformat(),
                "trustedSince": d.created_at.isoformat() if d.created_at else datetime.now(timezone.utc).isoformat(),
            }
            for d in devices_db
        ]

    # Return baseline sample device if database not available or empty in dev
    return [
        {
            "id": "DEV-001",
            "deviceId": "DEV-SAMPLE-FINGERPRINT",
            "deviceName": "Chrome on macOS",
            "browser": "Chrome 120",
            "os": "macOS Sonoma",
            "ipAddress": "127.0.0.1",
            "isTrusted": True,
            "isCurrentDevice": True,
            "lastUsedAt": datetime.now(timezone.utc).isoformat(),
            "trustedSince": datetime.now(timezone.utc).isoformat(),
        }
    ]


@app.post("/api/v1/devices/{device_id}/revoke", tags=["Devices"])
async def revoke_device(
    device_id: str,
    authorization: Optional[str] = Header(default=None, description="Supabase Bearer JWT"),
    x_organization_id: Optional[str] = Header(default=None, alias="X-Organization-Id"),
    x_sentinel_grant: Optional[str] = Header(default=None, alias="X-Sentinel-Grant"),
    organization_id: Optional[str] = None,
    db: Optional[AsyncSession] = Depends(get_db),
) -> Dict[str, Any]:
    """Revokes trust for a hardware device."""
    actor = None
    if authorization:
        try:
            actor = get_authenticated_actor(authorization)
        except AuthenticationError as auth_err:
            raise HTTPException(
                status_code=auth_err.status_code,
                detail=f"Authentication failure: {auth_err.message}",
                headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
            )

    target_org_req = x_organization_id or organization_id
    try:
        authorized_org = await resolve_authorized_tenant(
            db=db,
            actor=actor,
            requested_org_id=target_org_req,
            allow_unauthenticated_in_dev=True,
            require_membership=True if actor else False,
        )
    except AuthenticationError as auth_err:
        raise HTTPException(
            status_code=auth_err.status_code,
            detail=auth_err.message,
            headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
        )

    await enforce_endpoint_gate(actor, authorized_org, authorization, x_sentinel_grant, db)
    await enforce_organization_role(db, actor, authorized_org, ["owner", "admin"])

    if not authorized_org:
        authorized_org = "00000000-0000-0000-0000-000000000001"

    if db is None:
        return {"status": "revoked", "deviceId": device_id, "mock": True}

    actor_id = actor.get("id") if actor else None
    revoked = await DeviceService.revoke_device(
        db=db,
        organization_id=authorized_org,
        device_record_id=device_id,
        actor_id=actor_id,
    )
    if not revoked:
        raise HTTPException(status_code=404, detail="Device not found")

    return {"status": "revoked", "deviceId": device_id}


# ============================================================================
# Security Alerts Endpoints
# ============================================================================

@app.get("/api/v1/alerts", tags=["Alerts"])
async def get_alerts(
    unresolved_only: bool = False,
    limit: int = 50,
    offset: int = 0,
    authorization: Optional[str] = Header(default=None, description="Supabase Bearer JWT"),
    x_organization_id: Optional[str] = Header(default=None, alias="X-Organization-Id"),
    x_sentinel_grant: Optional[str] = Header(default=None, alias="X-Sentinel-Grant"),
    organization_id: Optional[str] = None,
    db: Optional[AsyncSession] = Depends(get_db),
) -> Dict[str, Any]:
    """Returns high-risk security alerts."""
    actor = None
    if authorization:
        try:
            actor = get_authenticated_actor(authorization)
        except AuthenticationError as auth_err:
            raise HTTPException(
                status_code=auth_err.status_code,
                detail=f"Authentication failure: {auth_err.message}",
                headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
            )

    target_org_req = x_organization_id or organization_id
    try:
        authorized_org = await resolve_authorized_tenant(
            db=db,
            actor=actor,
            requested_org_id=target_org_req,
            allow_unauthenticated_in_dev=True,
            require_membership=True if actor else False,
        )
    except AuthenticationError as auth_err:
        raise HTTPException(
            status_code=auth_err.status_code,
            detail=auth_err.message,
            headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
        )

    await enforce_endpoint_gate(actor, authorized_org, authorization, x_sentinel_grant, db)

    if db is not None and authorized_org:
        alerts_db = await AlertService.get_alerts(
            db=db,
            organization_id=authorized_org,
            unresolved_only=unresolved_only,
            limit=limit,
            offset=offset,
        )
        items = [
            {
                "id": a.id,
                "userEmail": a.user_email,
                "alertType": a.alert_type,
                "severity": a.severity,
                "title": a.title,
                "description": a.description,
                "isResolved": a.is_resolved,
                "resolvedBy": a.resolved_by,
                "resolvedAt": a.resolved_at.isoformat() if a.resolved_at else None,
                "createdAt": a.created_at.isoformat() if a.created_at else datetime.now(timezone.utc).isoformat(),
            }
            for a in alerts_db
        ]
        return {"items": items, "total": len(items)}

    return {"items": [], "total": 0}


@app.post("/api/v1/alerts/{alert_id}/resolve", tags=["Alerts"])
async def resolve_alert(
    alert_id: str,
    body: Optional[ResolveAlertRequest] = None,
    authorization: Optional[str] = Header(default=None, description="Supabase Bearer JWT"),
    x_organization_id: Optional[str] = Header(default=None, alias="X-Organization-Id"),
    x_sentinel_grant: Optional[str] = Header(default=None, alias="X-Sentinel-Grant"),
    organization_id: Optional[str] = None,
    db: Optional[AsyncSession] = Depends(get_db),
) -> Dict[str, Any]:
    """Resolves an active security alert."""
    actor = None
    if authorization:
        try:
            actor = get_authenticated_actor(authorization)
        except AuthenticationError as auth_err:
            raise HTTPException(
                status_code=auth_err.status_code,
                detail=f"Authentication failure: {auth_err.message}",
                headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
            )

    target_org_req = x_organization_id or organization_id
    try:
        authorized_org = await resolve_authorized_tenant(
            db=db,
            actor=actor,
            requested_org_id=target_org_req,
            allow_unauthenticated_in_dev=True,
            require_membership=True if actor else False,
        )
    except AuthenticationError as auth_err:
        raise HTTPException(
            status_code=auth_err.status_code,
            detail=auth_err.message,
            headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
        )

    await enforce_endpoint_gate(actor, authorized_org, authorization, x_sentinel_grant, db)
    await enforce_organization_role(db, actor, authorized_org, ["owner", "admin", "analyst"])

    if not authorized_org:
        authorized_org = "00000000-0000-0000-0000-000000000001"

    if db is None:
        return {"status": "resolved", "alertId": alert_id, "mock": True}

    actor_id = actor.get("id") if actor else None
    resolved_alert = await AlertService.resolve_alert(
        db=db,
        organization_id=authorized_org,
        alert_id=alert_id,
        resolved_by=actor_id,
    )
    if not resolved_alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    return {"status": "resolved", "alertId": alert_id}


# ============================================================================
# Audit Logs Endpoints
# ============================================================================

@app.get("/api/v1/audit-logs", tags=["Audit"])
async def get_audit_logs(
    limit: int = 50,
    offset: int = 0,
    resource_type: Optional[str] = None,
    authorization: Optional[str] = Header(default=None, description="Supabase Bearer JWT"),
    x_organization_id: Optional[str] = Header(default=None, alias="X-Organization-Id"),
    x_sentinel_grant: Optional[str] = Header(default=None, alias="X-Sentinel-Grant"),
    organization_id: Optional[str] = None,
    db: Optional[AsyncSession] = Depends(get_db),
) -> Dict[str, Any]:
    """Returns immutable administrative audit logs for the organization."""
    actor = None
    if authorization:
        try:
            actor = get_authenticated_actor(authorization)
        except AuthenticationError as auth_err:
            raise HTTPException(
                status_code=auth_err.status_code,
                detail=f"Authentication failure: {auth_err.message}",
                headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
            )

    target_org_req = x_organization_id or organization_id
    try:
        authorized_org = await resolve_authorized_tenant(
            db=db,
            actor=actor,
            requested_org_id=target_org_req,
            allow_unauthenticated_in_dev=True,
            require_membership=True if actor else False,
        )
    except AuthenticationError as auth_err:
        raise HTTPException(
            status_code=auth_err.status_code,
            detail=auth_err.message,
            headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
        )

    await enforce_endpoint_gate(actor, authorized_org, authorization, x_sentinel_grant, db)

    if db is not None and authorized_org:
        logs_db = await AuditLogRepository.get_audit_logs(
            db=db,
            organization_id=authorized_org,
            limit=limit,
            offset=offset,
            resource_type=resource_type,
        )
        items = [
            {
                "id": log.id,
                "actorId": log.actor_id,
                "action": log.action,
                "resourceType": log.resource_type,
                "resourceId": log.resource_id,
                "details": log.details,
                "timestamp": log.timestamp.isoformat() if log.timestamp else datetime.now(timezone.utc).isoformat(),
            }
            for log in logs_db
        ]
        return {"items": items, "total": len(items)}

    return {"items": [], "total": 0}


# ============================================================================
# PHASE 3: PROTECTED APPLICATIONS & OAUTH 2.0 PKCE ENDPOINTS
# ============================================================================

@app.post("/api/v1/apps", tags=["Protected Apps"], response_model=RegisterAppResponse)
async def register_protected_app(
    body: RegisterAppRequest,
    authorization: Optional[str] = Header(default=None, description="Supabase Bearer JWT"),
    x_organization_id: Optional[str] = Header(default=None, alias="X-Organization-Id"),
    x_sentinel_grant: Optional[str] = Header(default=None, alias="X-Sentinel-Grant"),
    db: Optional[AsyncSession] = Depends(get_db),
) -> Dict[str, Any]:
    """Register a new protected client application under the authorized organization."""
    actor = None
    if authorization:
        try:
            actor = get_authenticated_actor(authorization)
        except AuthenticationError as auth_err:
            raise HTTPException(
                status_code=auth_err.status_code,
                detail=f"Authentication failure: {auth_err.message}",
                headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
            )

    try:
        authorized_org = await resolve_authorized_tenant(
            db=db,
            actor=actor,
            requested_org_id=x_organization_id,
            allow_unauthenticated_in_dev=True,
            require_membership=True if actor else False,
        )
    except AuthenticationError as auth_err:
        raise HTTPException(
            status_code=auth_err.status_code,
            detail=auth_err.message,
            headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
        )

    await enforce_endpoint_gate(actor, authorized_org, authorization, x_sentinel_grant, db)
    await enforce_organization_role(db, actor, authorized_org, ["owner", "admin"])
    org_id = authorized_org or "00000000-0000-0000-0000-000000000001"

    try:
        return await OAuthService.register_application(
            db=db,
            organization_id=org_id,
            name=body.name,
            app_type=body.app_type,
            allowed_callback_urls=body.allowed_callback_urls,
            created_by=actor.get("id") if actor else None,
            metadata=body.metadata,
        )
    except AuthenticationError as auth_err:
        raise HTTPException(status_code=auth_err.status_code, detail=auth_err.message)


@app.get("/api/v1/apps", tags=["Protected Apps"])
async def list_protected_apps(
    authorization: Optional[str] = Header(default=None, description="Supabase Bearer JWT"),
    x_organization_id: Optional[str] = Header(default=None, alias="X-Organization-Id"),
    x_sentinel_grant: Optional[str] = Header(default=None, alias="X-Sentinel-Grant"),
    db: Optional[AsyncSession] = Depends(get_db),
) -> Dict[str, Any]:
    """Lists registered applications for the authorized organization."""
    actor = None
    if authorization:
        try:
            actor = get_authenticated_actor(authorization)
        except AuthenticationError as auth_err:
            raise HTTPException(
                status_code=auth_err.status_code,
                detail=f"Authentication failure: {auth_err.message}",
                headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
            )

    try:
        authorized_org = await resolve_authorized_tenant(
            db=db,
            actor=actor,
            requested_org_id=x_organization_id,
            allow_unauthenticated_in_dev=True,
            require_membership=True if actor else False,
        )
    except AuthenticationError as auth_err:
        raise HTTPException(
            status_code=auth_err.status_code,
            detail=auth_err.message,
            headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
        )

    await enforce_endpoint_gate(actor, authorized_org, authorization, x_sentinel_grant, db)
    org_id = authorized_org or "00000000-0000-0000-0000-000000000001"

    apps = await OAuthService.list_applications(db=db, organization_id=org_id)
    return {"items": apps, "total": len(apps)}


@app.delete("/api/v1/apps/{app_id}", tags=["Protected Apps"])
async def delete_protected_app(
    app_id: str,
    authorization: Optional[str] = Header(default=None, description="Supabase Bearer JWT"),
    x_organization_id: Optional[str] = Header(default=None, alias="X-Organization-Id"),
    x_sentinel_grant: Optional[str] = Header(default=None, alias="X-Sentinel-Grant"),
    db: Optional[AsyncSession] = Depends(get_db),
) -> Dict[str, Any]:
    """Deletes/deactivates a protected application."""
    actor = None
    if authorization:
        try:
            actor = get_authenticated_actor(authorization)
        except AuthenticationError as auth_err:
            raise HTTPException(
                status_code=auth_err.status_code,
                detail=f"Authentication failure: {auth_err.message}",
                headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
            )

    try:
        authorized_org = await resolve_authorized_tenant(
            db=db,
            actor=actor,
            requested_org_id=x_organization_id,
            allow_unauthenticated_in_dev=True,
            require_membership=True if actor else False,
        )
    except AuthenticationError as auth_err:
        raise HTTPException(
            status_code=auth_err.status_code,
            detail=auth_err.message,
            headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
        )

    await enforce_endpoint_gate(actor, authorized_org, authorization, x_sentinel_grant, db)
    await enforce_organization_role(db, actor, authorized_org, ["owner", "admin"])
    org_id = authorized_org or "00000000-0000-0000-0000-000000000001"

    deleted = await OAuthService.delete_application(
        db=db, organization_id=org_id, app_id=app_id, actor_id=actor.get("id") if actor else None
    )
    if not deleted:
        raise HTTPException(status_code=404, detail="Application not found or unauthorized.")

    return {"status": "deleted", "appId": app_id}


@app.get("/api/v1/oauth/authorize", tags=["OAuth 2.0 PKCE"])
async def oauth_authorize(
    client_id: str,
    redirect_uri: str,
    code_challenge: str,
    code_challenge_method: str = "S256",
    response_type: str = "code",
    state: Optional[str] = None,
    user_email: Optional[str] = None,
    simulation_ip: Optional[str] = None,
    authorization: Optional[str] = Header(default=None),
    x_sentinel_grant: Optional[str] = Header(default=None, alias="X-Sentinel-Grant"),
    format: Optional[str] = None,
    db: Optional[AsyncSession] = Depends(get_db),
) -> Response:
    """OAuth 2.0 Authorization Endpoint with PKCE (RFC 7636)."""
    try:
        app = await OAuthService.validate_authorize_request(
            db=db,
            client_id=client_id,
            redirect_uri=redirect_uri,
            response_type=response_type,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
        )
    except AuthenticationError as auth_err:
        raise HTTPException(status_code=auth_err.status_code, detail=auth_err.message)

    # Resolve user identity
    actor = None
    if authorization:
        try:
            actor = get_authenticated_actor(authorization)
        except Exception:
            pass

    email = actor.get("email") if actor else (user_email or "user@sentinelauth.io")
    user_id = actor.get("id") if actor else str(uuid.uuid4())
    org_id = app["organization_id"]

    if actor and db is not None and is_postgresql_session(db):
        try:
            await set_session_tenant_context(db, user_id=str(user_id), org_id=str(org_id))
        except AuthenticationError as auth_err:
            raise HTTPException(status_code=auth_err.status_code, detail=auth_err.message)

    # Evaluate risk for this login/authorization request
    eval_req = RiskEvaluationRequest(
        userEmail=email,
        ipAddress=simulation_ip or "127.0.0.1",
        isKnownDevice=True,
    )
    eval_res = evaluate_login_risk(eval_req)

    # If action is BLOCK
    if eval_res.recommendedAction == "BLOCK":
        error_url = f"{redirect_uri}?error=access_denied&error_description=Blocked+by+SentinelAuth+Risk+Engine"
        if state:
            error_url += f"&state={state}"
        if format == "json":
            return JSONResponse(status_code=403, content={"error": "access_denied", "redirect_url": error_url})
        return Response(status_code=302, headers={"Location": error_url})

    # If STEP_UP_CHALLENGE is required and no valid grant was provided
    has_valid_grant = False
    if x_sentinel_grant:
        try:
            await GateService.verify_authorization_grant(grant_token=x_sentinel_grant, db=db)
            has_valid_grant = True
        except Exception:
            pass

    if eval_res.recommendedAction == "STEP_UP_CHALLENGE" and not has_valid_grant:
        challenge = await GateService.create_step_up_challenge(
            db=db,
            organization_id=org_id,
            user_id=user_id,
            user_email=email,
            login_event_id=None,
        )
        challenge_url = f"{redirect_uri}?challenge_required=true&challenge_id={challenge['challengeId']}"
        if state:
            challenge_url += f"&state={state}"
        if format == "json":
            return JSONResponse(
                status_code=200,
                content={
                    "status": "CHALLENGE_REQUIRED",
                    "challenge": challenge,
                    "redirect_url": challenge_url,
                },
            )
        return Response(status_code=302, headers={"Location": challenge_url})

    # Issue Authorization Code
    code = await OAuthService.issue_authorization_code(
        db=db,
        app=app,
        user={"id": user_id, "email": email},
        organization_id=org_id,
        redirect_uri=redirect_uri,
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method,
        risk_score=eval_res.riskScore,
        recommended_action=eval_res.recommendedAction,
    )

    sep = "&" if "?" in redirect_uri else "?"
    redirect_target = f"{redirect_uri}{sep}code={code}"
    if state:
        redirect_target += f"&state={state}"

    if format == "json":
        return JSONResponse(status_code=200, content={"code": code, "state": state, "redirect_url": redirect_target})

    return Response(status_code=302, headers={"Location": redirect_target})


@app.post("/api/v1/oauth/token", tags=["OAuth 2.0 PKCE"], response_model=OAuthTokenResponse)
async def oauth_token(
    body: OAuthTokenRequest,
    db: Optional[AsyncSession] = Depends(get_db),
) -> Dict[str, Any]:
    """OAuth 2.0 PKCE Token Exchange Endpoint (RFC 7636)."""
    try:
        return await OAuthService.exchange_code_for_token(
            db=db,
            grant_type=body.grant_type,
            client_id=body.client_id,
            code=body.code,
            code_verifier=body.code_verifier,
            redirect_uri=body.redirect_uri,
            client_secret=body.client_secret,
        )
    except AuthenticationError as auth_err:
        raise HTTPException(
            status_code=auth_err.status_code,
            detail=auth_err.message,
            headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
        )


@app.post("/api/v1/oauth/introspect", tags=["OAuth 2.0 PKCE"], response_model=TokenIntrospectResponse)
async def oauth_introspect(
    body: TokenIntrospectRequest,
    db: Optional[AsyncSession] = Depends(get_db),
) -> Dict[str, Any]:
    """Token Introspection Endpoint (RFC 7662)."""
    return await OAuthService.introspect_token(
        token=body.token,
        db=db,
        client_id=body.client_id,
        client_secret=body.client_secret,
    )


# ============================================================================
# PHASE 3: EMERGENCY MFA RECOVERY CODES & LOCKOUT ENDPOINTS
# ============================================================================

@app.post("/api/v1/auth/recovery-codes/generate", tags=["Authentication & MFA"], response_model=GenerateRecoveryCodesResponse)
async def generate_recovery_codes(
    authorization: Optional[str] = Header(default=None, description="Supabase Bearer JWT"),
    x_organization_id: Optional[str] = Header(default=None, alias="X-Organization-Id"),
    x_sentinel_grant: Optional[str] = Header(default=None, alias="X-Sentinel-Grant"),
    db: Optional[AsyncSession] = Depends(get_db),
) -> Dict[str, Any]:
    """Generates 10 single-use emergency recovery codes for the authenticated user."""
    actor = None
    if authorization:
        try:
            actor = get_authenticated_actor(authorization)
        except AuthenticationError as auth_err:
            raise HTTPException(
                status_code=auth_err.status_code,
                detail=f"Authentication failure: {auth_err.message}",
                headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
            )

    if not actor:
        raise HTTPException(status_code=401, detail="Authentication required to generate recovery codes.")

    try:
        authorized_org = await resolve_authorized_tenant(
            db=db,
            actor=actor,
            requested_org_id=x_organization_id,
            allow_unauthenticated_in_dev=False,
            require_membership=True,
        )
    except AuthenticationError as auth_err:
        raise HTTPException(status_code=auth_err.status_code, detail=auth_err.message)

    await enforce_endpoint_gate(actor, authorized_org, authorization, x_sentinel_grant, db)

    codes = await GateService.generate_recovery_codes(
        db=db,
        organization_id=authorized_org,
        user_id=actor["id"],
    )

    return {
        "recoveryCodes": codes,
        "count": len(codes),
        "message": "Store these emergency recovery codes securely. Each can only be used once.",
    }


@app.post("/api/v1/auth/recovery-codes/verify", tags=["Authentication & MFA"], response_model=VerifyChallengeResponse)
async def verify_recovery_code(
    body: VerifyRecoveryCodeRequest,
    authorization: Optional[str] = Header(default=None, description="Supabase Bearer JWT"),
    x_organization_id: Optional[str] = Header(default=None, alias="X-Organization-Id"),
    db: Optional[AsyncSession] = Depends(get_db),
) -> Dict[str, Any]:
    """Consumes an emergency recovery code to satisfy a pending step-up challenge."""
    actor = None
    if authorization:
        try:
            actor = get_authenticated_actor(authorization)
        except AuthenticationError as auth_err:
            raise HTTPException(
                status_code=auth_err.status_code,
                detail=f"Authentication failure: {auth_err.message}",
                headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
            )

    if not actor:
        raise HTTPException(status_code=401, detail="Authentication required to verify recovery code.")

    try:
        authorized_org = await resolve_authorized_tenant(
            db=db,
            actor=actor,
            requested_org_id=x_organization_id,
            allow_unauthenticated_in_dev=False,
            require_membership=True,
        )
    except AuthenticationError as auth_err:
        raise HTTPException(status_code=auth_err.status_code, detail=auth_err.message)

    try:
        return await GateService.verify_recovery_code(
            db=db,
            challenge_id=body.challenge_id,
            recovery_code=body.recovery_code,
            actor=actor,
            organization_id=authorized_org,
            bearer_token=authorization,
        )
    except AuthenticationError as auth_err:
        raise HTTPException(
            status_code=auth_err.status_code,
            detail=auth_err.message,
            headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
        )


@app.post("/api/v1/auth/lockouts/{target_user_id}/unlock", tags=["Authentication & MFA"])
async def unlock_user_account(
    target_user_id: str,
    authorization: Optional[str] = Header(default=None, description="Supabase Bearer JWT"),
    x_organization_id: Optional[str] = Header(default=None, alias="X-Organization-Id"),
    x_sentinel_grant: Optional[str] = Header(default=None, alias="X-Sentinel-Grant"),
    db: Optional[AsyncSession] = Depends(get_db),
) -> Dict[str, Any]:
    """
    Administrative account unlock for an organization member.
    Restricted to organization 'owner' and 'admin' roles.
    """
    if not authorization:
        raise HTTPException(status_code=401, detail="Authentication required to unlock accounts.")

    try:
        actor = get_authenticated_actor(authorization)
    except AuthenticationError as auth_err:
        raise HTTPException(
            status_code=auth_err.status_code,
            detail=f"Authentication failure: {auth_err.message}",
            headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
        )

    if not actor:
        raise HTTPException(status_code=401, detail="Valid authenticated actor required.")

    try:
        authorized_org = await resolve_authorized_tenant(
            db=db,
            actor=actor,
            requested_org_id=x_organization_id,
            allow_unauthenticated_in_dev=False,
            require_membership=True,
        )
    except AuthenticationError as auth_err:
        raise HTTPException(status_code=auth_err.status_code, detail=auth_err.message)

    await enforce_endpoint_gate(actor, authorized_org, authorization, x_sentinel_grant, db)
    await enforce_organization_role(db, actor, authorized_org, ["owner", "admin"])

    try:
        parsed_target = str(uuid.UUID(str(target_user_id)))
    except ValueError:
        raise HTTPException(status_code=422, detail="Invalid target user UUID format.")

    if db is not None:
        is_member = await OrganizationRepository.is_user_in_organization(
            db=db,
            user_id=parsed_target,
            organization_id=str(authorized_org),
        )
        if not is_member:
            raise HTTPException(
                status_code=404,
                detail="Target user is not a member of the authorized organization.",
            )
        await LockoutRepository.reset_failures(
            db=db,
            organization_id=str(authorized_org),
            user_id=parsed_target,
        )
        await AuditLogRepository.record_audit_log(
            db=db,
            organization_id=str(authorized_org),
            actor_id=str(actor["id"]),
            action="ADMIN_UNLOCK_ACCOUNT",
            resource_type="account_lockout",
            resource_id=parsed_target,
            details={
                "target_user_id": parsed_target,
                "unlocked_by": str(actor["id"]),
                "organization_id": str(authorized_org),
            },
        )
    else:
        GateService._in_memory_lockouts.pop((str(authorized_org), parsed_target), None)

    return {
        "status": "unlocked",
        "targetUserId": parsed_target,
        "organizationId": str(authorized_org),
    }
# ============================================================================

@app.post("/api/v1/alerts/{alert_id}/assign", tags=["Security Alerts"], response_model=TriageAlertResponse)
async def assign_alert(
    alert_id: str,
    body: AssignAlertRequest,
    authorization: Optional[str] = Header(default=None, description="Supabase Bearer JWT"),
    x_organization_id: Optional[str] = Header(default=None, alias="X-Organization-Id"),
    x_sentinel_grant: Optional[str] = Header(default=None, alias="X-Sentinel-Grant"),
    db: Optional[AsyncSession] = Depends(get_db),
) -> Dict[str, Any]:
    """Assigns an alert to a security analyst and moves status to 'investigating'."""
    actor = None
    if authorization:
        try:
            actor = get_authenticated_actor(authorization)
        except AuthenticationError as auth_err:
            raise HTTPException(
                status_code=auth_err.status_code,
                detail=f"Authentication failure: {auth_err.message}",
                headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
            )

    try:
        authorized_org = await resolve_authorized_tenant(
            db=db,
            actor=actor,
            requested_org_id=x_organization_id,
            allow_unauthenticated_in_dev=True,
            require_membership=True if actor else False,
        )
    except AuthenticationError as auth_err:
        raise HTTPException(status_code=auth_err.status_code, detail=auth_err.message)

    await enforce_endpoint_gate(actor, authorized_org, authorization, x_sentinel_grant, db)
    await enforce_organization_role(db, actor, authorized_org, ["owner", "admin", "analyst"])
    org_id = authorized_org or "00000000-0000-0000-0000-000000000001"

    if db is not None:
        alert = await AlertRepository.assign_alert(
            db=db,
            alert_id=alert_id,
            organization_id=org_id,
            assigned_to=body.assigned_to,
            notes=body.notes,
        )
        if not alert:
            raise HTTPException(status_code=404, detail="Alert not found.")
        return {
            "id": alert.id,
            "status": alert.status,
            "assignedTo": alert.assigned_to,
            "resolutionNotes": alert.resolution_notes,
            "isResolved": alert.is_resolved,
            "updatedAt": datetime.now(timezone.utc).isoformat(),
        }

    return {
        "id": alert_id,
        "status": "investigating",
        "assignedTo": body.assigned_to,
        "resolutionNotes": body.notes,
        "isResolved": False,
        "updatedAt": datetime.now(timezone.utc).isoformat(),
    }


@app.post("/api/v1/alerts/{alert_id}/dismiss", tags=["Security Alerts"], response_model=TriageAlertResponse)
async def dismiss_alert(
    alert_id: str,
    body: DismissAlertRequest,
    authorization: Optional[str] = Header(default=None, description="Supabase Bearer JWT"),
    x_organization_id: Optional[str] = Header(default=None, alias="X-Organization-Id"),
    x_sentinel_grant: Optional[str] = Header(default=None, alias="X-Sentinel-Grant"),
    db: Optional[AsyncSession] = Depends(get_db),
) -> Dict[str, Any]:
    """Dismisses an alert as false-positive or non-actionable."""
    actor = None
    if authorization:
        try:
            actor = get_authenticated_actor(authorization)
        except AuthenticationError as auth_err:
            raise HTTPException(
                status_code=auth_err.status_code,
                detail=f"Authentication failure: {auth_err.message}",
                headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
            )

    try:
        authorized_org = await resolve_authorized_tenant(
            db=db,
            actor=actor,
            requested_org_id=x_organization_id,
            allow_unauthenticated_in_dev=True,
            require_membership=True if actor else False,
        )
    except AuthenticationError as auth_err:
        raise HTTPException(status_code=auth_err.status_code, detail=auth_err.message)

    await enforce_endpoint_gate(actor, authorized_org, authorization, x_sentinel_grant, db)
    await enforce_organization_role(db, actor, authorized_org, ["owner", "admin", "analyst"])
    org_id = authorized_org or "00000000-0000-0000-0000-000000000001"

    if db is not None:
        alert = await AlertRepository.dismiss_alert(
            db=db,
            alert_id=alert_id,
            organization_id=org_id,
            notes=body.reason,
        )
        if not alert:
            raise HTTPException(status_code=404, detail="Alert not found.")
        return {
            "id": alert.id,
            "status": alert.status,
            "assignedTo": alert.assigned_to,
            "resolutionNotes": alert.resolution_notes,
            "isResolved": alert.is_resolved,
            "updatedAt": datetime.now(timezone.utc).isoformat(),
        }

    return {
        "id": alert_id,
        "status": "dismissed",
        "assignedTo": None,
        "resolutionNotes": body.reason,
        "isResolved": True,
        "updatedAt": datetime.now(timezone.utc).isoformat(),
    }


# ============================================================================
# PHASE 3: UNIFIED SECURITY TIMELINE & AUDIT EXPORTS
# ============================================================================

@app.get("/api/v1/activity/timeline", tags=["Observability"], response_model=TimelineResponse)
async def get_activity_timeline(
    user_email: Optional[str] = None,
    limit: int = 50,
    authorization: Optional[str] = Header(default=None, description="Supabase Bearer JWT"),
    x_organization_id: Optional[str] = Header(default=None, alias="X-Organization-Id"),
    x_sentinel_grant: Optional[str] = Header(default=None, alias="X-Sentinel-Grant"),
    db: Optional[AsyncSession] = Depends(get_db),
) -> Dict[str, Any]:
    """Returns a unified, chronological timeline of security activities for the organization."""
    actor = None
    if authorization:
        try:
            actor = get_authenticated_actor(authorization)
        except AuthenticationError as auth_err:
            raise HTTPException(
                status_code=auth_err.status_code,
                detail=f"Authentication failure: {auth_err.message}",
                headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
            )

    try:
        authorized_org = await resolve_authorized_tenant(
            db=db,
            actor=actor,
            requested_org_id=x_organization_id,
            allow_unauthenticated_in_dev=True,
            require_membership=True if actor else False,
        )
    except AuthenticationError as auth_err:
        raise HTTPException(status_code=auth_err.status_code, detail=auth_err.message)

    await enforce_endpoint_gate(actor, authorized_org, authorization, x_sentinel_grant, db)
    org_id = authorized_org or "00000000-0000-0000-0000-000000000001"

    events = []
    if db is not None:
        try:
            # Login events
            login_events = await LoginEventRepository.get_login_events(
                db=db, organization_id=org_id, limit=limit
            )
            for le in login_events:
                events.append({
                    "id": str(le.id),
                    "timestamp": le.timestamp.isoformat() if le.timestamp else datetime.now(timezone.utc).isoformat(),
                    "eventType": "login_attempt",
                    "severity": "high" if le.status == "BLOCKED" else ("medium" if le.status == "CHALLENGED" else "low"),
                    "actorEmail": le.user_email,
                    "action": f"Login {le.status}",
                    "details": {
                        "ip": le.ip_address,
                        "status": le.status,
                        "device": le.device,
                        "location": le.location,
                    },
                })

            # Audit logs
            audit_logs = await AuditLogRepository.get_audit_logs(
                db=db, organization_id=org_id, limit=limit
            )
            for al in audit_logs:
                events.append({
                    "id": str(al.id),
                    "timestamp": al.timestamp.isoformat() if al.timestamp else datetime.now(timezone.utc).isoformat(),
                    "eventType": "audit_log",
                    "severity": "medium",
                    "actorEmail": None,
                    "action": al.action,
                    "details": al.details or {},
                })
        except Exception:
            pass

    # Sort newest first
    events.sort(key=lambda x: x["timestamp"], reverse=True)
    sliced = events[:limit]
    return {"events": sliced, "totalCount": len(sliced)}


@app.get("/api/v1/reports/export", tags=["Observability"])
async def export_security_report(
    format: str = "json",
    authorization: Optional[str] = Header(default=None, description="Supabase Bearer JWT"),
    x_organization_id: Optional[str] = Header(default=None, alias="X-Organization-Id"),
    x_sentinel_grant: Optional[str] = Header(default=None, alias="X-Sentinel-Grant"),
    db: Optional[AsyncSession] = Depends(get_db),
) -> Response:
    """Exports organization security telemetry and audit reports as JSON or CSV."""
    actor = None
    if authorization:
        try:
            actor = get_authenticated_actor(authorization)
        except AuthenticationError as auth_err:
            raise HTTPException(
                status_code=auth_err.status_code,
                detail=f"Authentication failure: {auth_err.message}",
                headers={"WWW-Authenticate": f'Bearer error="{auth_err.error_code}"'},
            )

    try:
        authorized_org = await resolve_authorized_tenant(
            db=db,
            actor=actor,
            requested_org_id=x_organization_id,
            allow_unauthenticated_in_dev=True,
            require_membership=True if actor else False,
        )
    except AuthenticationError as auth_err:
        raise HTTPException(status_code=auth_err.status_code, detail=auth_err.message)

    await enforce_endpoint_gate(actor, authorized_org, authorization, x_sentinel_grant, db)
    org_id = authorized_org or "00000000-0000-0000-0000-000000000001"

    records = []
    if db is not None:
        try:
            login_events = await LoginEventRepository.get_login_events(db=db, organization_id=org_id, limit=200)
            for le in login_events:
                records.append({
                    "id": str(le.id),
                    "timestamp": le.timestamp.isoformat() if le.timestamp else "",
                    "user_email": le.user_email or "",
                    "ip_address": le.ip_address or "",
                    "status": le.status,
                    "city": le.city or "",
                    "country": le.country_code or "",
                })
        except Exception:
            pass

    if format.lower() == "csv":
        import io, csv
        output = io.StringIO()
        writer = csv.DictWriter(output, fieldnames=["id", "timestamp", "user_email", "ip_address", "status", "city", "country"])
        writer.writeheader()
        for r in records:
            writer.writerow(r)
        csv_data = output.getvalue()
        return Response(
            content=csv_data,
            media_type="text/csv",
            headers={"Content-Disposition": f"attachment; filename=sentinelauth_report_{org_id[:8]}.csv"},
        )

    import json
    return JSONResponse(
        content={
            "organizationId": org_id,
            "exportedAt": datetime.now(timezone.utc).isoformat(),
            "recordCount": len(records),
            "records": records,
        },
        headers={"Content-Disposition": f"attachment; filename=sentinelauth_report_{org_id[:8]}.json"},
    )

