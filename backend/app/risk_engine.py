"""
SentinelAuth X — Aegis-Inspired Zero-Trust Risk Scoring Engine

This module provides a deterministic, explainable risk evaluation algorithm
modeled after Aegis Zero Trust threat detection principles:
  1. Per-request composite risk score (0-100), mapped to clear severity tiers and recommended actions.
  2. Velocity & repeated failed authentication detection (brute-force / credential stuffing defense).
  3. GeoIP location anomaly detection (first-seen / unfamiliar countries and cities).
  4. Great-circle Haversine impossible-travel detection (physical speed threshold > 900 km/h).
  5. IP reputation and proxy/VPN identification.
  6. Device fingerprint and hardware trust verification.

Notice: Detections are transparent and explainable. Real users are never
automatically blocked on raw experimental telemetry alone.
"""

import math
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

try:
    from app.models import (
        RiskEvaluationRequest,
        RiskEvaluationResponse,
        RiskFactorModel,
    )
except ImportError:
    from .models import (
        RiskEvaluationRequest,
        RiskEvaluationResponse,
        RiskFactorModel,
    )

# Baseline Scoring Parameters
BASE_RISK_SCORE = 10
ANONYMOUS_IP_WEIGHT = 35
UNKNOWN_DEVICE_WEIGHT = 20
FAILED_ATTEMPT_WEIGHT = 15
ANOMALOUS_GEO_WEIGHT = 25
UNFAMILIAR_LOCATION_WEIGHT = 25
IMPOSSIBLE_TRAVEL_WEIGHT = 50

# Physical Speed Threshold: Commercial jet airliner maximum speed ~900 km/h
MAX_PLAUSIBLE_VELOCITY_KMH = 900.0
MIN_IMPOSSIBLE_TRAVEL_DISTANCE_KM = 100.0

# High-risk / suspicious sample indicators for deterministic development simulation
KNOWN_TOR_VPN_PREFIXES = ("10.99.", "198.51.100.", "203.0.113.", "185.220.", "194.26.")
SUSPICIOUS_GEO_COUNTRIES = ("RU", "KP", "IR", "SY")


def haversine_distance_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """
    Computes great-circle distance between two geographic coordinates using Haversine formula.
    Returns distance in kilometers.
    """
    R = 6371.0  # Earth's mean radius in km
    phi1 = math.radians(lat1)
    phi2 = math.radians(lat2)
    delta_phi = math.radians(lat2 - lat1)
    delta_lambda = math.radians(lon2 - lon1)

    a = (
        math.sin(delta_phi / 2.0) ** 2
        + math.cos(phi1) * math.cos(phi2) * (math.sin(delta_lambda / 2.0) ** 2)
    )
    c = 2.0 * math.atan2(math.sqrt(a), math.sqrt(1.0 - a))
    return R * c


def evaluate_login_risk(
    request: RiskEvaluationRequest,
    last_event: Optional[Dict[str, Any]] = None,
    known_countries: Optional[List[str]] = None,
    recent_failed_attempts: Optional[int] = None,
    current_time: Optional[datetime] = None,
    policy: Optional[Dict[str, Any]] = None,
) -> RiskEvaluationResponse:
    """
    Evaluates authentication telemetry signals against Aegis Zero Trust detection rules
    and produces a composite risk score (0-100), severity tier, and explainable factors.
    Supports organization-specific policy configurations and enforcement modes.
    """
    score = BASE_RISK_SCORE
    factors: List[RiskFactorModel] = []
    reasons: List[str] = []
    eval_time = current_time or datetime.now(timezone.utc)

    policy_config = (policy.get("configuration") or {}) if isinstance(policy, dict) else {}
    enforcement_mode = (
        (policy.get("enforcement_mode") or "ENFORCE").upper()
        if isinstance(policy, dict)
        else "ENFORCE"
    )

    # 1. IP Anonymization & Reputation Check
    is_rep_vpn = False
    is_rep_tor = False
    try:
        from app.services.location_service import IPReputationService
        is_rep_tor = IPReputationService.is_tor_exit_node(request.ip_address)
        is_rep_vpn = IPReputationService.is_vpn_or_datacenter(request.ip_address)
    except Exception:
        pass

    is_vpn_detected = (
        request.is_vpn_or_tor
        or is_rep_vpn
        or is_rep_tor
        or any(request.ip_address.startswith(prefix) for prefix in KNOWN_TOR_VPN_PREFIXES)
    )
    if is_vpn_detected:
        score += ANONYMOUS_IP_WEIGHT
        factors.append(
            RiskFactorModel(
                id="FACTOR-IP-VPN",
                name="Anonymization Proxy / VPN Detected",
                description="Client IP belongs to a known commercial VPN exit node or anonymizing proxy",
                impactScore=ANONYMOUS_IP_WEIGHT,
                category="IP_REPUTATION",
            )
        )
        reasons.append("Connection routed through anonymizing proxy or VPN exit node")

    if is_rep_tor:
        tor_penalty = 45
        score += tor_penalty
        factors.append(
            RiskFactorModel(
                id="FACTOR-IP-TOR",
                name="Tor Exit Node Relay Detected",
                description="Client IP is an active Tor exit relay associated with high-risk anonymized traffic",
                impactScore=tor_penalty,
                category="IP_REPUTATION",
            )
        )
        reasons.append("Client IP matches a confirmed Tor exit node relay")

    # 2. Hardware / Device Fingerprint Verification
    if not request.is_known_device:
        score += UNKNOWN_DEVICE_WEIGHT
        factors.append(
            RiskFactorModel(
                id="FACTOR-DEV-UNRECOGNIZED",
                name="Unrecognized Hardware Identity",
                description="Hardware biometric token or device certificate has not been previously enrolled",
                impactScore=UNKNOWN_DEVICE_WEIGHT,
                category="DEVICE_FINGERPRINT",
            )
        )
        reasons.append("Unrecognized browser fingerprint or hardware device")

    # 3. Authentication Velocity & Repeated Failed Logins
    effective_failures = max(request.failed_attempts, recent_failed_attempts or 0)
    if effective_failures > 0:
        if effective_failures >= 5:
            penalty = 50
            reasons.append(f"Brute-force velocity threshold exceeded: {effective_failures} failed attempts in evaluation window")
        elif effective_failures >= 3:
            penalty = 40
            reasons.append(f"{effective_failures} prior failed authentication attempts in evaluation cycle")
        else:
            penalty = effective_failures * FAILED_ATTEMPT_WEIGHT
            reasons.append(f"{effective_failures} prior failed authentication attempt(s) in evaluation cycle")

        score += penalty
        factors.append(
            RiskFactorModel(
                id="FACTOR-VEL-FAILURES",
                name="Consecutive Authentication Failures",
                description=f"{effective_failures} failed login attempt(s) recorded within the evaluation window",
                impactScore=penalty,
                category="VELOCITY",
            )
        )

    # 4. Geolocation Context: High-Risk Sanctioned / Anomalous Country
    current_country = None
    current_city = None
    res_status = None
    if request.location:
        current_country = (request.location.country or "").strip().upper()
        current_city = request.location.city or "Unknown"
        res_status = getattr(request.location, "resolution_status", None)

        if current_country in SUSPICIOUS_GEO_COUNTRIES:
            score += ANOMALOUS_GEO_WEIGHT
            factors.append(
                RiskFactorModel(
                    id="FACTOR-GEO-ANOMALY",
                    name="High-Risk Geographical Origin",
                    description=f"Originating country ({current_country}) is outside standard operational baseline",
                    impactScore=ANOMALOUS_GEO_WEIGHT,
                    category="GEO_ANOMALY",
                )
            )
            reasons.append(f"Originating country {current_country} flagged as anomalous")

    # 5. Geolocation Context: Policy-Driven Allowed Countries Whitelist
    allowed_countries = policy_config.get("allowed_countries")
    if (
        allowed_countries
        and isinstance(allowed_countries, list)
        and len(allowed_countries) > 0
        and current_country
        and current_country not in ("UNKNOWN", "PRIVATE", "")
    ):
        allowed_normalized = [str(c).strip().upper() for c in allowed_countries]
        if current_country not in allowed_normalized:
            geo_policy_penalty = 40
            score += geo_policy_penalty
            factors.append(
                RiskFactorModel(
                    id="FACTOR-POLICY-GEO-DISALLOWED",
                    name="Disallowed Geographical Origin",
                    description=f"Originating country ({current_country}) is not permitted by active organization security policy",
                    impactScore=geo_policy_penalty,
                    category="POLICY_VIOLATION",
                )
            )
            reasons.append(f"Originating country {current_country} violates organization allowed countries policy")

    # 6. Aegis Anomaly: New or Unfamiliar Location for User Identity
    valid_known_countries = [
        str(c).strip().upper()
        for c in (known_countries or [])
        if c and str(c).strip().upper() not in ("UNKNOWN", "PRIVATE", "UNAVAILABLE")
    ]
    if (
        valid_known_countries
        and current_country
        and current_country not in ("UNKNOWN", "PRIVATE", "UNAVAILABLE", "")
        and current_country not in valid_known_countries
    ):
        score += UNFAMILIAR_LOCATION_WEIGHT
        factors.append(
            RiskFactorModel(
                id="FACTOR-GEO-UNFAMILIAR",
                name="Unfamiliar Geographical Origin",
                description=f"First authentication observed from {current_country} ({current_city}) for this identity",
                impactScore=UNFAMILIAR_LOCATION_WEIGHT,
                category="GEO_ANOMALY",
            )
        )
        reasons.append(f"Authentication originating from unfamiliar country: {current_country}")

    # 7. Aegis Anomaly: Impossible Travel Detection (never evaluate (0,0) or non-resolved unknown/private locations)
    def _valid_geo_coords(lat: Any, lon: Any) -> bool:
        if lat is None or lon is None:
            return False
        try:
            f_lat, f_lon = float(lat), float(lon)
            return (-90.0 <= f_lat <= 90.0 and -180.0 <= f_lon <= 180.0 and not (abs(f_lat) < 1e-6 and abs(f_lon) < 1e-6))
        except (TypeError, ValueError):
            return False

    if (
        request.location
        and res_status not in ("unknown", "private_reserved", "provider_unavailable")
        and _valid_geo_coords(request.location.latitude, request.location.longitude)
    ):
        if last_event:
            prev_lat = last_event.get("latitude")
            prev_lon = last_event.get("longitude")
            prev_ts_raw = last_event.get("timestamp")

            if _valid_geo_coords(prev_lat, prev_lon) and prev_ts_raw:
                try:
                    prev_ts = datetime.fromisoformat(prev_ts_raw)
                    delta_seconds = abs((eval_time - prev_ts).total_seconds())
                    distance_km = haversine_distance_km(
                        prev_lat, prev_lon, request.location.latitude, request.location.longitude
                    )

                    if distance_km >= MIN_IMPOSSIBLE_TRAVEL_DISTANCE_KM:
                        delta_hours = max(delta_seconds / 3600.0, 0.00028)  # at least ~1 sec
                        velocity_kmh = distance_km / delta_hours

                        if velocity_kmh > MAX_PLAUSIBLE_VELOCITY_KMH:
                            score += IMPOSSIBLE_TRAVEL_WEIGHT
                            delta_minutes = round(delta_seconds / 60.0, 1)
                            desc = (
                                f"Physical displacement anomaly: traversed {distance_km:,.0f} km in "
                                f"{delta_minutes} min (required velocity: {velocity_kmh:,.0f} km/h "
                                f"exceeds maximum physical threshold of {MAX_PLAUSIBLE_VELOCITY_KMH:.0f} km/h)"
                            )
                            factors.append(
                                RiskFactorModel(
                                    id="FACTOR-GEO-IMPOSSIBLE-TRAVEL",
                                    name="Impossible Travel Anomaly",
                                    description=desc,
                                    impactScore=IMPOSSIBLE_TRAVEL_WEIGHT,
                                    category="GEO_IMPOSSIBLE_TRAVEL",
                                )
                            )
                            reasons.append(f"Impossible travel detected: {distance_km:,.0f} km in {delta_minutes} min ({velocity_kmh:,.0f} km/h)")
                except (ValueError, TypeError):
                    pass

    # Clamp score between 0 and 100
    final_score = max(0, min(100, score))

    # Determine Severity & Recommended Action based on thresholds and enforcement mode
    severity, recommended_action = classify_risk(final_score, policy_config)

    # Adaptive Authentication Policy Mode Enforcement
    if enforcement_mode == "MONITOR":
        # In MONITOR mode, calculate and display risk, but do not challenge or block
        recommended_action = "ALLOW"
    elif enforcement_mode == "CHALLENGE":
        challenge_th = policy_config.get("challenge_threshold", 30)
        if final_score >= challenge_th:
            recommended_action = "STEP_UP_CHALLENGE"
        else:
            recommended_action = "ALLOW"
    elif enforcement_mode == "ENFORCE":
        # Disallowed country policy strictly blocks in ENFORCE mode
        if any(f.id == "FACTOR-POLICY-GEO-DISALLOWED" for f in factors):
            recommended_action = "BLOCK"
            severity = "critical"

    factor_summary = ", ".join(f.name for f in factors) if factors else "none"
    mode_annotation = f" [Enforcement: {enforcement_mode}]" if policy else ""
    geo_note = " [GeoIP provider unavailable; geographic checks skipped]" if res_status == "provider_unavailable" else ""
    explanation = (
        f"Aegis Zero-Trust Risk Engine evaluated {len(factors)} security signal(s). "
        f"Base score: {BASE_RISK_SCORE}, Final score: {final_score}. "
        f"Triggered: [{factor_summary}]. "
        f"Recommended posture: {recommended_action}.{mode_annotation}{geo_note}"
    )

    return RiskEvaluationResponse(
        riskScore=final_score,
        severity=severity,
        recommendedAction=recommended_action,
        triggeredFactors=factors,
        triggeredReasons=reasons,
        evaluatedAt=eval_time.isoformat(),
        isDevelopmentEngine=True,
        explanation=explanation,
    )


def classify_risk(score: int, thresholds: Optional[Dict[str, Any]] = None) -> Tuple[str, str]:
    """
    Maps an integer risk score (0-100) to severity category and enforcement action.
    Default thresholds preserve baseline engine compatibility:
      - 0 - 29: low -> ALLOW
      - 30 - 59: medium -> STEP_UP_CHALLENGE
      - 60 - 84: high -> FLAG_FOR_REVIEW
      - 85 - 100: critical -> BLOCK
    Can be customized via organization security policy thresholds (e.g. auto_block_threshold=80).
    """
    th = thresholds or {}
    auto_block = int(th.get("auto_block_threshold", 85))
    flag_review = int(th.get("flag_threshold", 60))
    step_up = int(th.get("challenge_threshold", 30))

    if score >= auto_block:
        return "critical", "BLOCK"
    elif score >= flag_review:
        return "high", "FLAG_FOR_REVIEW"
    elif score >= step_up:
        return "medium", "STEP_UP_CHALLENGE"
    else:
        return "low", "ALLOW"

