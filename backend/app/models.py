from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, ConfigDict, Field

# Domain Enums matching PostgreSQL CHECK Constraints
RoleType = Literal["owner", "admin", "analyst", "viewer"]
SeverityType = Literal["low", "medium", "high", "critical"]
ActionType = Literal["ALLOW", "STEP_UP_CHALLENGE", "FLAG_FOR_REVIEW", "BLOCK"]
EnforcementModeType = Literal["ENFORCE", "MONITOR", "DISABLED"]
AppType = Literal["web_app", "api_service", "sso_saml", "oidc_client", "internal_portal"]
EventStatusType = Literal["SUCCESS", "CHALLENGED", "FLAGGED", "BLOCKED", "FAILED"]


class DeviceModel(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    browser: str = Field(default="Unknown", description="Client browser identifier")
    os: str = Field(default="Unknown", description="Operating system")
    device_type: str = Field(default="desktop", alias="deviceType", description="Device form factor")


class LocationModel(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    city: str = Field(default="Unknown", description="City name")
    country: str = Field(default="Unknown", description="Country name or ISO code")
    country_code: Optional[str] = Field(
        default=None,
        alias="countryCode",
        description="ISO 3166-1 alpha-2 country code",
    )
    region: Optional[str] = Field(default=None, description="Region, state, or province")
    timezone: Optional[str] = Field(default=None, description="Timezone name")
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    accuracy_radius: Optional[int] = Field(
        default=None,
        alias="accuracyRadius",
        description="Estimated location accuracy radius in kilometers, if provided by GeoIP source",
    )
    isp: Optional[str] = Field(default=None, description="ISP or organization name if available")
    asn: Optional[int] = Field(default=None, description="Autonomous System Number if available")
    network_provider: Optional[str] = Field(
        default=None,
        alias="networkProvider",
        description="Network provider / AS organization if available",
    )
    resolution_status: Optional[str] = Field(
        default=None,
        alias="resolutionStatus",
        description="Resolution state: 'resolved', 'unknown', 'private_reserved', 'provider_unavailable', 'invalid', or 'simulated'",
    )
    provider: Optional[str] = Field(default=None, description="GeoIP provider source used for resolution")
    is_test_database: Optional[bool] = Field(
        default=None,
        alias="isTestDatabase",
        description="True when results come from a test/fixture MaxMind database",
    )
    message: Optional[str] = Field(
        default=None,
        description="Human-readable geolocation status or safety notice",
    )


class RiskFactorModel(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: str
    name: str
    description: str
    impactScore: int = Field(alias="impact_score", serialization_alias="impactScore")
    category: str


class RiskEvaluationRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    user_email: str = Field(alias="userEmail", min_length=3, description="User email identifier")
    ip_address: str = Field(alias="ipAddress", min_length=3, description="Client IPv4 or IPv6 address")
    device: Optional[DeviceModel] = None
    location: Optional[LocationModel] = None
    is_known_device: bool = Field(default=False, alias="isKnownDevice")
    is_vpn_or_tor: bool = Field(default=False, alias="isVpnOrTor")
    failed_attempts: int = Field(default=0, ge=0, alias="failedAttempts")


class RiskEvaluationResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    riskScore: int = Field(alias="risk_score", serialization_alias="riskScore", ge=0, le=100)
    severity: str  # "low", "medium", "high", "critical"
    recommendedAction: str = Field(alias="recommended_action", serialization_alias="recommendedAction")  # "ALLOW", "STEP_UP_CHALLENGE", "FLAG_FOR_REVIEW", "BLOCK"
    triggeredFactors: List[RiskFactorModel] = Field(default_factory=list, alias="triggered_factors", serialization_alias="triggeredFactors")
    triggeredReasons: List[str] = Field(default_factory=list, alias="triggered_reasons", serialization_alias="triggeredReasons")
    evaluatedAt: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat(), alias="evaluated_at", serialization_alias="evaluatedAt")
    isDevelopmentEngine: bool = Field(default=True, alias="is_development_engine", serialization_alias="isDevelopmentEngine")
    explanation: str


class HealthResponse(BaseModel):
    status: str = "healthy"
    service: str = "sentinelauth-x-risk-engine"
    version: str = "0.1.0"
    environment: str = "development"
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    database: Optional[Dict[str, Any]] = None
    rate_limiter: Optional[Dict[str, Any]] = Field(default=None, alias="rateLimiter")
    geoip: Optional[Dict[str, Any]] = None


# ============================================================================
# Multi-Tenant Database Domain Models (Phase 2 Minimal Schema)
# ============================================================================

class ProfileModel(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: str = Field(description="UUID referencing auth.users(id)")
    display_name: Optional[str] = None
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class OrganizationModel(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: Optional[str] = None
    name: str = Field(min_length=2, max_length=120)
    created_by: Optional[str] = None
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class OrganizationMemberModel(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: Optional[str] = None
    organization_id: str
    user_id: str
    role: RoleType = Field(description="'owner', 'admin', 'analyst', or 'viewer'")
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class ProtectedAppModel(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: Optional[str] = None
    organization_id: str
    name: str = Field(min_length=1, max_length=100)
    app_type: AppType
    metadata: Dict[str, Any] = Field(default_factory=dict)
    client_id: Optional[str] = None
    client_secret_hash: Optional[str] = None
    allowed_callback_urls: List[str] = Field(default_factory=list)
    is_active: bool = True
    created_by: Optional[str] = None
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class LoginEventModel(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: Optional[str] = None
    organization_id: str
    protected_app_id: Optional[str] = None
    user_id: Optional[str] = None
    ip_address: Optional[str] = None
    device: Dict[str, Any] = Field(default_factory=dict)
    location: Dict[str, Any] = Field(default_factory=dict)
    status: EventStatusType
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class RiskAssessmentModel(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: Optional[str] = None
    organization_id: str
    login_event_id: Optional[str] = None
    risk_score: int = Field(ge=0, le=100, description="Risk score strictly constrained to 0-100")
    severity: SeverityType
    recommended_action: ActionType
    triggered_factors: List[Dict[str, Any]] = Field(default_factory=list)
    explanation: Optional[str] = None
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class SecurityPolicyModel(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: Optional[str] = None
    organization_id: str
    name: str = Field(min_length=1, max_length=150)
    description: Optional[str] = None
    is_enabled: bool = True
    enforcement_mode: EnforcementModeType = "ENFORCE"
    configuration: Dict[str, Any] = Field(default_factory=dict)
    created_by: Optional[str] = None
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class AuditLogModel(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: Optional[str] = None
    organization_id: Optional[str] = None
    actor_id: Optional[str] = None
    action: str = Field(min_length=1)
    resource_type: str = Field(min_length=1)
    resource_id: Optional[str] = None
    details: Dict[str, Any] = Field(default_factory=dict)
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class TrustedDeviceModel(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: Optional[str] = None
    organization_id: str = Field(alias="organizationId", default="")
    user_id: Optional[str] = Field(alias="userId", default=None)
    device_id: str = Field(alias="deviceId")
    device_name: str = Field(alias="deviceName")
    browser: str = Field(default="Unknown")
    os: str = Field(default="Unknown")
    ip_address: Optional[str] = Field(alias="ipAddress", default=None)
    is_trusted: bool = Field(alias="isTrusted", default=True)
    last_used_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat(), alias="lastUsedAt")
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat(), alias="createdAt")


class SecurityAlertModel(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: Optional[str] = None
    organization_id: str = Field(alias="organizationId", default="")
    login_event_id: Optional[str] = Field(alias="loginEventId", default=None)
    user_email: str = Field(alias="userEmail")
    alert_type: str = Field(alias="alertType")
    severity: SeverityType = Field(default="medium")
    title: str
    description: str
    is_resolved: bool = Field(alias="isResolved", default=False)
    resolved_by: Optional[str] = Field(alias="resolvedBy", default=None)
    resolved_at: Optional[str] = Field(alias="resolvedAt", default=None)
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat(), alias="createdAt")


class CreatePolicyRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    name: str = Field(min_length=2, max_length=150)
    description: Optional[str] = None
    enforcement_mode: EnforcementModeType = Field(default="ENFORCE", alias="enforcementMode")
    configuration: Dict[str, Any] = Field(default_factory=dict)
    is_enabled: bool = Field(default=True, alias="isEnabled")


class UpdatePolicyRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    name: Optional[str] = None
    description: Optional[str] = None
    enforcement_mode: Optional[EnforcementModeType] = Field(default=None, alias="enforcementMode")
    configuration: Optional[Dict[str, Any]] = None
    is_enabled: Optional[bool] = Field(default=None, alias="isEnabled")


class TogglePolicyRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    is_enabled: bool = Field(alias="isEnabled")


class ResolveAlertRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    is_resolved: bool = Field(default=True, alias="isResolved")



# ============================================================================
# Aegis Telemetry & Demo Domain Models
# ============================================================================

class LoginTelemetryRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    email: str = Field(min_length=3, max_length=255)
    device: Optional[DeviceModel] = None
    is_simulation: bool = Field(default=False, alias="isSimulation")
    simulation_ip: Optional[str] = Field(default=None, alias="simulationIp")
    simulation_location: Optional[LocationModel] = Field(default=None, alias="simulationLocation")


class FailedLoginTelemetryRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    email: str = Field(min_length=3, max_length=255)
    device: Optional[DeviceModel] = None
    error_reason: Optional[str] = Field(default="Invalid login credentials", alias="errorReason")
    is_simulation: bool = Field(default=False, alias="isSimulation")
    simulation_ip: Optional[str] = Field(default=None, alias="simulationIp")
    simulation_location: Optional[LocationModel] = Field(default=None, alias="simulationLocation")


class TelemetryResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    event_id: str = Field(alias="eventId")
    status: str
    risk_score: int = Field(alias="riskScore", ge=0, le=100)
    severity: SeverityType
    recommended_action: ActionType = Field(alias="recommendedAction")
    triggered_factors: List[RiskFactorModel] = Field(default_factory=list, alias="triggeredFactors")
    triggered_reasons: List[str] = Field(default_factory=list, alias="triggeredReasons")
    explanation: str
    is_simulated: bool = Field(default=False, alias="isSimulated")
    evaluated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat(), alias="evaluatedAt")
    grant: Optional[str] = None
    grant_id: Optional[str] = Field(default=None, alias="grantId")


class DemoScenarioRunRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    scenario_id: str = Field(alias="scenarioId", description="normal, repeated_failures, impossible_travel, or unfamiliar_location")
    user_email: Optional[str] = Field(default="operator@sentinelauth.io", alias="userEmail")


# ============================================================================
# Phase 2.5 Active Gatekeeper & Access Enforcement Domain Models
# ============================================================================

class AuthGateRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    email: str = Field(min_length=3, max_length=255)
    device: Optional[DeviceModel] = None
    is_simulation: bool = Field(default=False, alias="isSimulation")
    simulation_ip: Optional[str] = Field(default=None, alias="simulationIp")
    simulation_location: Optional[LocationModel] = Field(default=None, alias="simulationLocation")


class AuthGateResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    status: str  # 'APPROVED', 'CHALLENGE_REQUIRED', 'BLOCKED'
    code: str  # 'ACCESS_GRANTED', 'MFA_REQUIRED', 'ACCESS_BLOCKED'
    grant: Optional[str] = None
    grant_id: Optional[str] = Field(default=None, alias="grantId")
    expires_at: Optional[str] = Field(default=None, alias="expiresAt")
    challenge_id: Optional[str] = Field(default=None, alias="challengeId")
    challenge_type: Optional[str] = Field(default=None, alias="challengeType")
    totp_uri: Optional[str] = Field(default=None, alias="totpUri")
    qr_secret: Optional[str] = Field(default=None, alias="qrSecret")
    risk_score: int = Field(alias="riskScore", ge=0, le=100)
    severity: SeverityType
    recommended_action: ActionType = Field(alias="recommendedAction")
    event_id: str = Field(alias="eventId")
    explanation: str
    triggered_factors: List[RiskFactorModel] = Field(default_factory=list, alias="triggeredFactors")
    evaluated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat(), alias="evaluatedAt")


class VerifyChallengeRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    challenge_id: str = Field(alias="challengeId")
    code: str = Field(min_length=4, max_length=16)


class VerifyChallengeResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    status: str  # 'APPROVED', 'FAILED'
    code: str  # 'VERIFICATION_SUCCESS', 'INVALID_CODE', 'CHALLENGE_EXPIRED', 'MAX_ATTEMPTS_EXCEEDED'
    grant: Optional[str] = None
    grant_id: Optional[str] = Field(default=None, alias="grantId")
    expires_at: Optional[str] = Field(default=None, alias="expiresAt")
    remaining_attempts: Optional[int] = Field(default=None, alias="remainingAttempts")
    message: str


class RevokeGrantRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    grant_id: Optional[str] = Field(default=None, alias="grantId")


class RevokeGrantResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    status: str = "revoked"
    message: str


# ============================================================================
# Phase 3 Production Hardening & OAuth 2.0 PKCE Models
# ============================================================================

class RegisterAppRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    name: str = Field(min_length=1, max_length=100)
    app_type: AppType = Field(default="web_app", alias="appType")
    allowed_callback_urls: List[str] = Field(default_factory=list, alias="allowedCallbackUrls")
    metadata: Dict[str, Any] = Field(default_factory=dict)


class RegisterAppResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: str
    organization_id: str = Field(alias="organizationId")
    name: str
    app_type: AppType = Field(alias="appType")
    client_id: str = Field(alias="clientId")
    client_secret: str = Field(alias="clientSecret")  # Only returned once upon registration
    allowed_callback_urls: List[str] = Field(alias="allowedCallbackUrls")
    is_active: bool = Field(alias="isActive")
    created_at: str = Field(alias="createdAt")


class AppDetailResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: str
    organization_id: str = Field(alias="organizationId")
    name: str
    app_type: AppType = Field(alias="appType")
    client_id: str = Field(alias="clientId")
    allowed_callback_urls: List[str] = Field(alias="allowedCallbackUrls")
    is_active: bool = Field(alias="isActive")
    created_at: str = Field(alias="createdAt")
    updated_at: str = Field(alias="updatedAt")


class OAuthTokenRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    grant_type: str = Field(default="authorization_code", alias="grantType")
    client_id: str = Field(alias="clientId")
    client_secret: Optional[str] = Field(default=None, alias="clientSecret")
    code: str
    redirect_uri: str = Field(alias="redirectUri")
    code_verifier: str = Field(alias="codeVerifier")


class OAuthTokenResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    access_token: str = Field(alias="accessToken")
    token_type: str = Field(default="Bearer", alias="tokenType")
    expires_in: int = Field(default=3600, alias="expiresIn")
    scope: str = "openid profile email"
    user: Dict[str, Any]
    grant_id: str = Field(alias="grantId")
    risk_score: int = Field(alias="riskScore")
    recommended_action: str = Field(alias="recommendedAction")


class TokenIntrospectRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    token: str
    client_id: Optional[str] = Field(default=None, alias="clientId")
    client_secret: Optional[str] = Field(default=None, alias="clientSecret")


class TokenIntrospectResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    active: bool
    scope: Optional[str] = "openid profile email"
    client_id: Optional[str] = Field(default=None, alias="clientId")
    user_id: Optional[str] = Field(default=None, alias="userId")
    user_email: Optional[str] = Field(default=None, alias="userEmail")
    organization_id: Optional[str] = Field(default=None, alias="organizationId")
    risk_score: Optional[int] = Field(default=None, alias="riskScore")
    recommended_action: Optional[str] = Field(default=None, alias="recommendedAction")
    exp: Optional[int] = None


class GenerateRecoveryCodesResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    recovery_codes: List[str] = Field(alias="recoveryCodes")
    count: int
    message: str


class VerifyRecoveryCodeRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    challenge_id: str = Field(alias="challengeId")
    recovery_code: str = Field(alias="recoveryCode")


class AssignAlertRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    assigned_to: str = Field(alias="assignedTo")
    notes: Optional[str] = None


class DismissAlertRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    reason: Optional[str] = None


class TriageAlertResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: str
    status: str
    assigned_to: Optional[str] = Field(default=None, alias="assignedTo")
    resolution_notes: Optional[str] = Field(default=None, alias="resolutionNotes")
    is_resolved: bool = Field(alias="isResolved")
    updated_at: str = Field(alias="updatedAt")


class TimelineEventItem(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: str
    timestamp: str
    event_type: str = Field(alias="eventType")
    severity: Optional[str] = None
    actor_email: Optional[str] = Field(default=None, alias="actorEmail")
    action: str
    details: Dict[str, Any] = Field(default_factory=dict)


class TimelineResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    events: List[TimelineEventItem]
    total_count: int = Field(alias="totalCount")


# ============================================================================
# Phase 4 — IP Geolocation & Live Threat Map Domain Models
# ============================================================================

class IPIntelligenceResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    ip_address: str = Field(alias="ipAddress")
    ip_version: Optional[int] = Field(default=None, alias="ipVersion")
    ip_category: str = Field(default="unknown", alias="ipCategory")
    eligible: bool = False
    resolution_status: str = Field(alias="resolutionStatus")
    message: Optional[str] = None
    country: str = "Unknown"
    country_code: Optional[str] = Field(default=None, alias="countryCode")
    region: Optional[str] = None
    city: str = "Unknown"
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    timezone: Optional[str] = None
    accuracy_radius: Optional[int] = Field(default=None, alias="accuracyRadius")
    isp: Optional[str] = None
    asn: Optional[int] = None
    network_provider: Optional[str] = Field(default=None, alias="networkProvider")
    is_vpn: bool = Field(default=False, alias="isVpn")
    is_tor: bool = Field(default=False, alias="isTor")
    provider: Optional[str] = None
    database_type: Optional[str] = Field(default=None, alias="databaseType")
    is_test_database: bool = Field(default=False, alias="isTestDatabase")
    privacy_notice: str = Field(
        default="IP geolocation provides an approximate geographic estimate, not an exact physical address.",
        alias="privacyNotice",
    )


class MapEventItem(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: str
    event_id: str = Field(alias="eventId")
    user_id: Optional[str] = Field(default=None, alias="userId")
    user_email: str = Field(alias="userEmail")
    organization_id: Optional[str] = Field(default=None, alias="organizationId")
    ip_address: str = Field(alias="ipAddress")
    location: LocationModel
    device: DeviceModel
    risk_score: int = Field(alias="riskScore")
    severity: str
    recommended_action: str = Field(alias="recommendedAction")
    enforced_action: Optional[str] = Field(default=None, alias="enforcedAction")
    triggered_factors: List[RiskFactorModel] = Field(default_factory=list, alias="triggeredFactors")
    status: str = "RECORDED"
    timestamp: str
    is_simulated: bool = Field(default=False, alias="isSimulated")
    is_vpn: bool = Field(default=False, alias="isVpn")
    is_tor: bool = Field(default=False, alias="isTor")
    has_impossible_travel: bool = Field(default=False, alias="hasImpossibleTravel")


class ImpossibleTravelSegment(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: str
    user_id: Optional[str] = Field(default=None, alias="userId")
    user_email: str = Field(alias="userEmail")
    from_event_id: str = Field(alias="fromEventId")
    to_event_id: str = Field(alias="toEventId")
    from_location: LocationModel = Field(alias="fromLocation")
    to_location: LocationModel = Field(alias="toLocation")
    from_ip: str = Field(alias="fromIp")
    to_ip: str = Field(alias="toIp")
    from_timestamp: str = Field(alias="fromTimestamp")
    to_timestamp: str = Field(alias="toTimestamp")
    distance_km: float = Field(alias="distanceKm")
    time_delta_seconds: float = Field(alias="timeDeltaSeconds")
    implied_velocity_kmh: float = Field(alias="impliedVelocityKmh")
    is_suspicious: bool = Field(alias="isSuspicious")
    threshold_kmh: float = Field(default=900.0, alias="thresholdKmh")
    is_simulated: bool = Field(default=False, alias="isSimulated")


class ThreatMapEventsResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    events: List[MapEventItem]
    impossible_travel_segments: List[ImpossibleTravelSegment] = Field(
        default_factory=list,
        alias="impossibleTravelSegments",
    )
    total_count: int = Field(alias="totalCount")
    limit: int
    offset: int
    geoip_status: Dict[str, Any] = Field(default_factory=dict, alias="geoipStatus")
    privacy_notice: str = Field(
        default="IP geolocation provides an approximate geographic estimate, not an exact physical address.",
        alias="privacyNotice",
    )


class EventLocationDetailResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    event_id: str = Field(alias="eventId")
    ip_address: str = Field(alias="ipAddress")
    ip_category: str = Field(default="unknown", alias="ipCategory")
    location: LocationModel
    is_vpn: bool = Field(default=False, alias="isVpn")
    is_tor: bool = Field(default=False, alias="isTor")
    triggered_factors: List[RiskFactorModel] = Field(default_factory=list, alias="triggeredFactors")
    recommended_action: str = Field(alias="recommendedAction")
    enforced_action: Optional[str] = Field(default=None, alias="enforcedAction")
    decision: str
    risk_score: int = Field(alias="riskScore")
    severity: str
    timestamp: str
    is_simulated: bool = Field(default=False, alias="isSimulated")
    impossible_travel_segment: Optional[ImpossibleTravelSegment] = Field(
        default=None,
        alias="impossibleTravelSegment",
    )
    privacy_notice: str = Field(
        default="IP geolocation provides an approximate geographic estimate, not an exact physical address.",
        alias="privacyNotice",
    )




