"""
SentinelAuth X — Persistent Security Event & Telemetry Store

Maintains an in-memory audit store for login events and risk assessments,
supporting real-time querying, velocity metrics, impossible-travel calculations,
and rate-limiting abuse protection for failed-login telemetry.
"""

import threading
import uuid
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Tuple


class EventStore:
    def __init__(self):
        self._lock = threading.Lock()
        self._events: List[Dict[str, Any]] = []
        self._assessments: Dict[str, Dict[str, Any]] = {}  # keyed by login_event_id
        # Rate limiting bucket: ip_address -> list of timestamps
        self._rate_limits: Dict[str, List[datetime]] = {}
        self._seed_initial_fixtures()

    def _seed_initial_fixtures(self):
        """
        Populates initial developmental fixtures so the SOC console and charts
        have realistic baseline telemetry immediately on startup.
        """
        now = datetime.now(timezone.utc)
        fixtures = [
            {
                "id": "EVT-DEV-100",
                "organization_id": "org_default_sentinel",
                "user_id": "usr_dev_operator",
                "user_email": "operator@sentinelauth.io",
                "ip_address": "2001:220::1",
                "latitude": 37.0,
                "longitude": 127.5,
                "city": "Unknown",
                "country": "KR",
                "device": {"browser": "Chrome 122", "os": "Windows 11", "deviceType": "desktop"},
                "location": {
                    "city": "Unknown",
                    "country": "KR",
                    "countryCode": "KR",
                    "latitude": 37.0,
                    "longitude": 127.5,
                    "accuracyRadius": 100,
                    "resolutionStatus": "resolved",
                    "provider": "maxmind",
                    "isTestDatabase": True,
                },
                "status": "SUCCESS",
                "timestamp": (now - timedelta(hours=4)).isoformat(),
                "is_simulated": True,
                "risk": {
                    "risk_score": 10,
                    "severity": "low",
                    "recommended_action": "ALLOW",
                    "triggered_factors": [],
                    "triggered_reasons": [],
                    "explanation": "Initial enrolled workstation login in South Korea (MaxMind test fixture IPv6).",
                },
            },
            {
                "id": "EVT-DEV-101",
                "organization_id": "org_default_sentinel",
                "user_id": "usr_dev_operator",
                "user_email": "operator@sentinelauth.io",
                "ip_address": "81.2.69.142",
                "latitude": 51.5142,
                "longitude": -0.0931,
                "city": "London",
                "country": "United Kingdom",
                "device": {"browser": "Chrome 122", "os": "Linux", "deviceType": "desktop"},
                "location": {
                    "city": "London",
                    "country": "United Kingdom",
                    "countryCode": "GB",
                    "latitude": 51.5142,
                    "longitude": -0.0931,
                    "accuracyRadius": 10,
                    "resolutionStatus": "resolved",
                    "provider": "maxmind",
                    "isTestDatabase": True,
                },
                "status": "FLAGGED",
                "timestamp": (now - timedelta(hours=2)).isoformat(),
                "is_simulated": True,
                "risk": {
                    "risk_score": 65,
                    "severity": "high",
                    "recommended_action": "FLAG_FOR_REVIEW",
                    "triggered_factors": [
                        {
                            "id": "FACTOR-GEO-IMPOSSIBLE-TRAVEL",
                            "name": "Impossible Travel Anomaly",
                            "description": "Rapid physical displacement from Milton, US to London, GB within 2 hours (~3,850 km/h).",
                            "impactScore": 45,
                            "category": "GEO_IMPOSSIBLE_TRAVEL",
                        },
                        {
                            "id": "FACTOR-DEV-UNRECOGNIZED",
                            "name": "Unrecognized Hardware Identity",
                            "description": "Hardware biometric token or device certificate has not been previously enrolled",
                            "impactScore": 20,
                            "category": "DEVICE_FINGERPRINT",
                        },
                    ],
                    "triggered_reasons": ["Impossible travel anomaly detected (US -> GB)"],
                    "explanation": "Flagged rapid geographic displacement from unfamiliar device (MaxMind test fixture IP).",
                },
            },
            {
                "id": "EVT-DEV-102",
                "organization_id": "org_default_sentinel",
                "user_id": "usr_dev_admin",
                "user_email": "admin@sentinelauth.io",
                "ip_address": "89.160.20.112",
                "latitude": 58.4167,
                "longitude": 15.6167,
                "city": "Linköping",
                "country": "Sweden",
                "device": {"browser": "Chrome 123", "os": "Windows 11", "deviceType": "desktop"},
                "location": {
                    "city": "Linköping",
                    "country": "Sweden",
                    "countryCode": "SE",
                    "latitude": 58.4167,
                    "longitude": 15.6167,
                    "accuracyRadius": 76,
                    "resolutionStatus": "resolved",
                    "provider": "maxmind",
                    "isTestDatabase": True,
                },
                "status": "SUCCESS",
                "timestamp": (now - timedelta(hours=1)).isoformat(),
                "is_simulated": True,
                "risk": {
                    "risk_score": 10,
                    "severity": "low",
                    "recommended_action": "ALLOW",
                    "triggered_factors": [],
                    "triggered_reasons": [],
                    "explanation": "Nominal authentication from enrolled workstation in Linköping, SE (MaxMind test fixture IP).",
                },
            },
        ]

        for item in fixtures:
            risk = item.pop("risk")
            evt_id = item["id"]
            self._events.append(item)
            self._assessments[evt_id] = {
                "id": f"RSK-{evt_id}",
                "organization_id": item.get("organization_id"),
                "login_event_id": evt_id,
                "created_at": item["timestamp"],
                "is_simulated": True,
                **risk,
            }

    def record_login_event(
        self,
        user_email: str,
        user_id: Optional[str],
        ip_address: str,
        device: Dict[str, Any],
        location: Dict[str, Any],
        status: str,
        risk_score: int,
        severity: str,
        recommended_action: str,
        triggered_factors: List[Dict[str, Any]],
        triggered_reasons: List[str],
        explanation: str,
        organization_id: Optional[str] = None,
        is_simulated: bool = False,
        timestamp: Optional[str] = None,
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """
        Persists a security login event and its accompanying risk assessment.
        """
        event_id = f"EVT-{uuid.uuid4().hex[:8].upper()}"
        ts = timestamp or datetime.now(timezone.utc).isoformat()

        lat = location.get("latitude")
        lon = location.get("longitude")
        city = location.get("city", "Unknown")
        country = location.get("country", "Unknown")

        event_record = {
            "id": event_id,
            "organization_id": organization_id or "org_default_sentinel",
            "user_id": user_id,
            "user_email": user_email.lower().strip(),
            "ip_address": ip_address,
            "latitude": lat,
            "longitude": lon,
            "city": city,
            "country": country,
            "device": device,
            "location": location,
            "status": status,
            "timestamp": ts,
            "is_simulated": is_simulated,
        }

        assessment_record = {
            "id": f"RSK-{event_id}",
            "organization_id": organization_id or "org_default_sentinel",
            "login_event_id": event_id,
            "risk_score": risk_score,
            "severity": severity,
            "recommended_action": recommended_action,
            "triggered_factors": triggered_factors,
            "triggered_reasons": triggered_reasons,
            "explanation": explanation,
            "created_at": ts,
            "is_simulated": is_simulated,
        }

        with self._lock:
            # Prepend so newest events appear first
            self._events.insert(0, event_record)
            self._assessments[event_id] = assessment_record

        return event_record, assessment_record

    def get_recent_failed_attempts(self, user_email: str, window_minutes: int = 15) -> int:
        """
        Counts failed authentication attempts for this user identity within the sliding time window.
        """
        normalized_email = user_email.lower().strip()
        cutoff = datetime.now(timezone.utc) - timedelta(minutes=window_minutes)
        count = 0

        with self._lock:
            for event in self._events:
                if event.get("user_email") == normalized_email and event.get("status") in ("FAILED", "BLOCKED"):
                    try:
                        ts = datetime.fromisoformat(event["timestamp"])
                        if ts >= cutoff:
                            count += 1
                    except (ValueError, TypeError):
                        pass
        return count

    def get_last_successful_login(self, user_email: str) -> Optional[Dict[str, Any]]:
        """
        Retrieves the most recent prior successful login event for this user.
        """
        normalized_email = user_email.lower().strip()
        with self._lock:
            for event in self._events:
                if event.get("user_email") == normalized_email and event.get("status") == "SUCCESS":
                    return event
        return None

    def get_last_event_for_user(self, user_email: str) -> Optional[Dict[str, Any]]:
        """
        Retrieves the most recent prior event of any status for this user.
        """
        normalized_email = user_email.lower().strip()
        with self._lock:
            for event in self._events:
                if event.get("user_email") == normalized_email:
                    return event
        return None

    def get_known_countries_for_user(self, user_email: str) -> List[str]:
        """
        Returns list of countries previously observed in successful logins for this user.
        """
        normalized_email = user_email.lower().strip()
        countries = set()
        with self._lock:
            for event in self._events:
                if event.get("user_email") == normalized_email and event.get("status") == "SUCCESS":
                    c = event.get("country")
                    if c and c.strip().upper() not in ("UNKNOWN", "PRIVATE", "UNAVAILABLE"):
                        countries.add(c.strip().upper())
        return list(countries)

    def list_events(
        self,
        limit: int = 50,
        filter_user: Optional[str] = None,
        filter_org: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        Returns merged login events with risk assessment details.
        """
        output = []
        with self._lock:
            for event in self._events:
                if filter_user and event.get("user_email") != filter_user.lower().strip():
                    continue
                if filter_org and event.get("organization_id") != filter_org:
                    continue

                event_id = event["id"]
                assessment = self._assessments.get(event_id, {})

                output.append({
                    "id": event_id,
                    "timestamp": event["timestamp"],
                    "organization_id": event.get("organization_id"),
                    "userId": event.get("user_id"),
                    "userEmail": event.get("user_email"),
                    "ipAddress": event.get("ip_address"),
                    "location": event.get("location") or {"city": event.get("city"), "country": event.get("country")},
                    "device": event.get("device") or {},
                    "status": event.get("status"),
                    "riskScore": assessment.get("risk_score", 10),
                    "severity": assessment.get("severity", "low"),
                    "recommendedAction": assessment.get("recommended_action", "ALLOW"),
                    "enforcedAction": "BLOCK" if event.get("status") == "BLOCKED" else ("STEP_UP_CHALLENGE" if event.get("status") == "CHALLENGED" else ("FLAG_FOR_REVIEW" if event.get("status") == "FLAGGED" else "ALLOW")),
                    "triggeredFactors": assessment.get("triggered_factors", []),
                    "triggeredReasons": assessment.get("triggered_reasons", []),
                    "explanation": assessment.get("explanation", ""),
                    "resolved": assessment.get("recommended_action") == "ALLOW",
                    "isSimulated": event.get("is_simulated", False),
                })
                if len(output) >= limit:
                    break
        return output

    def get_metrics(self, organization_id: Optional[str] = None) -> Dict[str, Any]:
        """
        Calculates aggregate security metrics over persisted events.
        """
        with self._lock:
            events = [
                e for e in self._events
                if not organization_id or e.get("organization_id") == organization_id
            ]
            total_logins = len(events)
            high_risk = 0
            blocked = 0
            scores = []
            distribution = {"low": 0, "medium": 0, "high": 0, "critical": 0}

            for event in events:
                event_id = event["id"]
                assessment = self._assessments.get(event_id, {})
                score = assessment.get("risk_score", 10)
                sev = assessment.get("severity", "low")
                action = assessment.get("recommended_action", "ALLOW")

                scores.append(score)
                if sev in distribution:
                    distribution[sev] += 1
                if sev in ("high", "critical"):
                    high_risk += 1
                if action == "BLOCK" or event.get("status") == "BLOCKED":
                    blocked += 1

            avg_score = round(sum(scores) / len(scores), 1) if scores else 10.0

            # Generate recent 7-day trend
            today = datetime.now(timezone.utc).date()
            daily_buckets: Dict[str, Dict[str, int]] = {}
            for day_offset in range(6, -1, -1):
                day_str = (today - timedelta(days=day_offset)).strftime("%b %d")
                daily_buckets[day_str] = {"total": 0, "flagged": 0, "blocked": 0}

            for event in events:
                try:
                    ts = datetime.fromisoformat(event["timestamp"]).date()
                    day_str = ts.strftime("%b %d")
                    if day_str in daily_buckets:
                        daily_buckets[day_str]["total"] += 1
                        event_id = event["id"]
                        assessment = self._assessments.get(event_id, {})
                        sev = assessment.get("severity", "low")
                        action = assessment.get("recommended_action", "ALLOW")
                        if sev in ("medium", "high", "critical"):
                            daily_buckets[day_str]["flagged"] += 1
                        if action == "BLOCK" or event.get("status") == "BLOCKED":
                            daily_buckets[day_str]["blocked"] += 1
                except (ValueError, TypeError):
                    pass

            recent_trend = [
                {"date": k, "total": v["total"], "flagged": v["flagged"], "blocked": v["blocked"]}
                for k, v in daily_buckets.items()
            ]

            return {
                "totalLogins": total_logins,
                "highRiskLogins": high_risk,
                "blockedLogins": blocked,
                "activePolicies": 2,
                "averageRiskScore": avg_score,
                "riskDistribution": distribution,
                "recentTrend": recent_trend,
                "isDevelopmentFixtures": any(e.get("is_simulated") for e in self._events),
                "liveEventsCount": sum(1 for e in self._events if not e.get("is_simulated")),
            }

    def check_rate_limit(self, ip_address: str, max_requests: int = 25, window_seconds: int = 60) -> bool:
        """
        In-memory rate-limiter to protect unauthenticated telemetry endpoints.
        Returns True if request is allowed, False if exceeded.
        """
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(seconds=window_seconds)

        with self._lock:
            timestamps = self._rate_limits.setdefault(ip_address, [])
            # Purge expired timestamps
            valid_ts = [ts for ts in timestamps if ts >= cutoff]
            if len(valid_ts) >= max_requests:
                self._rate_limits[ip_address] = valid_ts
                return False
            valid_ts.append(now)
            self._rate_limits[ip_address] = valid_ts
            return True

    def get_event_by_id(self, event_id: str) -> Optional[Dict[str, Any]]:
        """Find an in-memory event by ID."""
        with self._lock:
            for evt in self._events:
                if str(evt.get("id")) == str(event_id):
                    return dict(evt)
        return None


# Global event store singleton
event_store = EventStore()
