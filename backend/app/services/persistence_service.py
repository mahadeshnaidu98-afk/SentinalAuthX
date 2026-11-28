"""
Persistence Service for SentinelAuth X.
Coordinates atomic database transactions across repositories, provides rate limiting,
formats domain responses for frontend contracts, and manages development seed fixtures.
"""

import threading
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Tuple
from sqlalchemy import select, and_, desc
from sqlalchemy.orm import selectinload
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import LoginEventDB, RiskAssessmentDB
from app.repositories.login_event_repository import LoginEventRepository
from app.repositories.risk_assessment_repository import RiskAssessmentRepository


class PersistenceService:
    """Coordinates high-level business persistence and historical security analysis."""

    def __init__(self):
        # Sliding-window rate-limiter for unauthenticated endpoints
        self._rate_limits: Dict[str, List[datetime]] = {}
        self._lock = threading.Lock()

    def check_rate_limit(self, ip_address: str, max_requests: int = 30, window_seconds: int = 60) -> bool:
        """
        In-memory rate limiter to protect unauthenticated telemetry endpoints from DoS.
        Returns True if request is allowed, False if exceeded.
        """
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(seconds=window_seconds)

        with self._lock:
            timestamps = self._rate_limits.setdefault(ip_address, [])
            valid_ts = [ts for ts in timestamps if ts >= cutoff]
            if len(valid_ts) >= max_requests:
                self._rate_limits[ip_address] = valid_ts
                return False
            valid_ts.append(now)
            self._rate_limits[ip_address] = valid_ts
            return True

    async def get_historical_risk_context(
        self,
        db: AsyncSession,
        user_email: str,
        organization_id: Optional[str] = None,
    ) -> Tuple[Optional[Dict[str, Any]], List[str], int]:
        """
        Retrieves user historical context (last event, known countries, recent failure velocity)
        from PostgreSQL.
        """
        last_event = await LoginEventRepository.get_last_event_for_user(
            db=db,
            user_email=user_email,
            organization_id=organization_id,
        )
        known_countries = await LoginEventRepository.get_known_countries_for_user(
            db=db,
            user_email=user_email,
            organization_id=organization_id,
        )
        recent_failures = await LoginEventRepository.get_recent_failed_attempts(
            db=db,
            user_email=user_email,
            window_minutes=15,
            organization_id=organization_id,
        )
        return last_event, known_countries, recent_failures

    async def record_login_telemetry(
        self,
        db: AsyncSession,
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
        protected_app_id: Optional[str] = None,
        is_simulated: bool = False,
        timestamp: Optional[datetime] = None,
        custom_event_id: Optional[str] = None,
    ) -> Tuple[LoginEventDB, RiskAssessmentDB]:
        """
        Persists a login event and linked risk assessment atomically.
        If risk assessment insertion fails, the transaction is rolled back.
        """
        # 1. Create Login Event
        event = await LoginEventRepository.create_login_event(
            db=db,
            user_email=user_email,
            user_id=user_id,
            ip_address=ip_address,
            device=device,
            location=location,
            status=status,
            organization_id=organization_id,
            protected_app_id=protected_app_id,
            is_simulated=is_simulated,
            timestamp=timestamp,
            custom_id=custom_event_id,
        )

        # 2. Create Risk Assessment linked to Login Event
        assessment = await RiskAssessmentRepository.create_risk_assessment(
            db=db,
            login_event_id=event.id,
            risk_score=risk_score,
            severity=severity,
            recommended_action=recommended_action,
            triggered_factors=triggered_factors,
            explanation=explanation,
            organization_id=organization_id,
            is_simulated=is_simulated,
            created_at=event.timestamp,
        )

        await db.commit()
        await db.refresh(event)
        await db.refresh(assessment)
        return event, assessment

    async def get_risk_events(
        self,
        db: AsyncSession,
        limit: int = 50,
        filter_user_email: Optional[str] = None,
        organization_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        Retrieves persisted security events merged with risk assessments,
        formatted precisely for the frontend RiskEvent contract.
        """
        query = (
            select(LoginEventDB)
            .options(selectinload(LoginEventDB.risk_assessment))
            .order_by(desc(LoginEventDB.timestamp))
        )
        conditions = []
        if organization_id:
            conditions.append(LoginEventDB.organization_id == organization_id)
        if filter_user_email:
            conditions.append(LoginEventDB.user_email == filter_user_email.strip().lower())

        if conditions:
            query = query.where(and_(*conditions))

        query = query.limit(limit)
        result = await db.execute(query)
        events = result.scalars().all()

        output = []
        for evt in events:
            assessment = evt.risk_assessment
            risk_score = assessment.risk_score if assessment else 10
            severity = assessment.severity if assessment else "low"
            action = assessment.recommended_action if assessment else "ALLOW"
            factors = assessment.triggered_factors if assessment else []
            explanation = assessment.explanation if assessment else ""

            output.append({
                "id": evt.id,
                "timestamp": evt.timestamp.isoformat() if evt.timestamp else datetime.now(timezone.utc).isoformat(),
                "userId": evt.user_id,
                "userEmail": evt.user_email or "Unknown User",
                "ipAddress": evt.ip_address or "127.0.0.1",
                "location": evt.location or {"city": evt.city or "Unknown", "country": evt.country_code or "Unknown"},
                "device": evt.device or {},
                "status": evt.status,
                "riskScore": risk_score,
                "severity": severity,
                "recommendedAction": action,
                "enforcedAction": "BLOCK" if evt.status == "BLOCKED" else ("STEP_UP_CHALLENGE" if evt.status == "CHALLENGED" else ("FLAG_FOR_REVIEW" if evt.status == "FLAGGED" else "ALLOW")),
                "triggeredFactors": factors,
                "triggeredReasons": [f.get("name", "") for f in factors if isinstance(f, dict)],
                "explanation": explanation,
                "resolved": action == "ALLOW",
                "isSimulated": evt.is_simulated,
            })

        return output

    async def get_login_activities(
        self,
        db: AsyncSession,
        limit: int = 50,
        organization_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        Retrieves login activities formatted for the frontend LoginActivity stream.
        """
        events = await self.get_risk_events(db=db, limit=limit, organization_id=organization_id)
        activities = []
        for evt in events:
            loc = evt.get("location") or {}
            city = loc.get("city") or "Unknown"
            country = loc.get("country") or "Unknown"

            dev = evt.get("device") or {}
            browser = dev.get("browser") or "Client"
            os_name = dev.get("os") or "OS"

            activities.append({
                "id": evt["id"],
                "userEmail": evt["userEmail"],
                "ipAddress": evt["ipAddress"],
                "location": f"{city}, {country}",
                "device": f"{browser} ({os_name})",
                "status": evt["status"],
                "riskScore": evt["riskScore"],
                "timestamp": evt["timestamp"],
                "isSimulated": evt.get("isSimulated", False),
            })
        return activities

    async def get_dashboard_metrics(
        self,
        db: AsyncSession,
        organization_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Calculates dashboard summary metrics and trends from PostgreSQL."""
        return await RiskAssessmentRepository.get_metrics(db=db, organization_id=organization_id)

    async def seed_development_fixtures_if_empty(self, db: AsyncSession):
        """
        In developmental mode, seeds initial baseline fixtures if the database
        has zero events, ensuring the dashboard charts have realistic baseline telemetry.
        All seeded records have is_simulated=True.
        """
        count = await LoginEventRepository.count_login_events(db=db)
        if count > 0:
            return

        now = datetime.now(timezone.utc)
        fixtures = [
            {
                "id": "EVT-DEV-100",
                "user_id": "usr_dev_operator",
                "user_email": "operator@sentinelauth.io",
                "ip_address": "192.168.1.100",
                "device": {"browser": "Chrome 122", "os": "Windows 11", "deviceType": "desktop"},
                "location": {"city": "Seoul", "country": "KR", "latitude": 37.5665, "longitude": 126.9780},
                "status": "SUCCESS",
                "risk_score": 10,
                "severity": "low",
                "recommended_action": "ALLOW",
                "triggered_factors": [],
                "explanation": "Initial enrolled workstation login in Seoul.",
                "timestamp": now - timedelta(hours=4),
            },
            {
                "id": "EVT-DEV-101",
                "user_id": "usr_dev_operator",
                "user_email": "operator@sentinelauth.io",
                "ip_address": "198.51.100.42",
                "device": {"browser": "Chrome 122", "os": "Linux", "deviceType": "desktop"},
                "location": {"city": "Frankfurt", "country": "DE", "latitude": 50.1109, "longitude": 8.6821},
                "status": "FLAGGED",
                "risk_score": 65,
                "severity": "high",
                "recommended_action": "FLAG_FOR_REVIEW",
                "triggered_factors": [
                    {
                        "id": "FACTOR-IP-VPN",
                        "name": "Anonymization Proxy / VPN Detected",
                        "description": "Client IP belongs to a known commercial VPN exit node or Tor relay",
                        "impactScore": 35,
                        "category": "IP_REPUTATION",
                    },
                    {
                        "id": "FACTOR-DEV-UNRECOGNIZED",
                        "name": "Unrecognized Hardware Identity",
                        "description": "Hardware biometric token or device certificate has not been previously enrolled",
                        "impactScore": 20,
                        "category": "DEVICE_FINGERPRINT",
                    },
                ],
                "explanation": "Flagged proxy connection from unfamiliar IP subnet.",
                "timestamp": now - timedelta(hours=2),
            },
            {
                "id": "EVT-DEV-102",
                "user_id": "usr_dev_admin",
                "user_email": "admin@sentinelauth.io",
                "ip_address": "192.168.1.10",
                "device": {"browser": "Chrome 123", "os": "Windows 11", "deviceType": "desktop"},
                "location": {"city": "Seoul", "country": "KR", "latitude": 37.5665, "longitude": 126.9780},
                "status": "SUCCESS",
                "risk_score": 10,
                "severity": "low",
                "recommended_action": "ALLOW",
                "triggered_factors": [],
                "explanation": "Nominal authentication from enrolled workstation.",
                "timestamp": now - timedelta(hours=1),
            },
        ]

        for item in fixtures:
            await self.record_login_telemetry(
                db=db,
                user_email=item["user_email"],
                user_id=item["user_id"],
                ip_address=item["ip_address"],
                device=item["device"],
                location=item["location"],
                status=item["status"],
                risk_score=item["risk_score"],
                severity=item["severity"],
                recommended_action=item["recommended_action"],
                triggered_factors=item["triggered_factors"],
                triggered_reasons=[f["name"] for f in item["triggered_factors"]],
                explanation=item["explanation"],
                is_simulated=True,
                timestamp=item["timestamp"],
                custom_event_id=item["id"],
            )

    async def get_risk_event_audit_detail(
        self,
        db: AsyncSession,
        event_id: str,
        organization_id: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """
        Retrieves detailed risk event and associated audit logs & security alerts.
        Enforces organization tenant boundaries if specified.
        """
        from app.repositories.login_event_repository import LoginEventRepository
        from app.repositories.audit_log_repository import AuditLogRepository
        from app.repositories.alert_repository import AlertRepository

        event = await LoginEventRepository.get_login_event_by_id(
            db=db,
            event_id=event_id,
            organization_id=organization_id,
        )
        if not event:
            return None

        assessment = event.risk_assessment
        risk_score = assessment.risk_score if assessment else 10
        severity = assessment.severity if assessment else "low"
        recommended_action = assessment.recommended_action if assessment else "ALLOW"
        triggered_factors = assessment.triggered_factors if assessment else []
        explanation = assessment.explanation if assessment else ""

        # Query associated audit logs
        audit_logs_db = await AuditLogRepository.get_audit_logs_for_event(
            db=db,
            event_id=str(event.id),
            organization_id=organization_id,
        )
        audit_logs = [
            {
                "id": str(log.id),
                "action": log.action,
                "resourceType": log.resource_type,
                "actorId": str(log.actor_id) if log.actor_id else None,
                "details": log.details or {},
                "timestamp": log.timestamp.isoformat() if log.timestamp else None,
            }
            for log in audit_logs_db
        ]

        # Query associated alerts
        alerts_db = await AlertRepository.get_alerts_for_event(
            db=db,
            event_id=str(event.id),
            organization_id=organization_id,
        )
        alerts = [
            {
                "id": str(a.id),
                "alertType": a.alert_type,
                "severity": a.severity,
                "title": a.title,
                "description": a.description,
                "status": a.status,
                "isResolved": a.is_resolved,
                "createdAt": a.created_at.isoformat() if a.created_at else None,
            }
            for a in alerts_db
        ]

        # Enforced action maps directly to the enforcement policy applied
        enforced_action = recommended_action
        if event.status == "BLOCKED":
            enforced_action = "BLOCK"
        elif event.status == "CHALLENGED":
            enforced_action = "STEP_UP_CHALLENGE"
        elif event.status == "FLAGGED":
            enforced_action = "FLAG_FOR_REVIEW"
        elif event.status == "SUCCESS":
            enforced_action = "ALLOW"

        return {
            "eventId": str(event.id),
            "id": str(event.id),
            "timestamp": event.timestamp.isoformat() if event.timestamp else datetime.now(timezone.utc).isoformat(),
            "userId": str(event.user_id) if event.user_id else None,
            "userEmail": event.user_email or "Unknown",
            "organizationId": str(event.organization_id) if event.organization_id else None,
            "ipAddress": event.ip_address or "127.0.0.1",
            "location": event.location or {"city": event.city or "Unknown", "country": event.country_code or "Unknown"},
            "device": event.device or {"browser": "Unknown", "os": "Unknown", "deviceType": "desktop"},
            "status": event.status,
            "decision": event.status,
            "riskScore": risk_score,
            "severity": severity,
            "recommendedAction": recommended_action,
            "enforcedAction": enforced_action,
            "triggeredFactors": triggered_factors,
            "triggeredReasons": [f.get("name", "") for f in triggered_factors if isinstance(f, dict)],
            "explanation": explanation,
            "resolved": event.status == "SUCCESS" or recommended_action == "ALLOW",
            "isSimulated": event.is_simulated,
            "auditLogs": audit_logs,
            "alerts": alerts,
        }


# Global persistence service singleton
persistence_service = PersistenceService()
