"""
Alert Service for SentinelAuth X.
Monitors risk assessment evaluations, triggers automated security alerts,
and manages alert resolution workflows.
"""

from typing import Any, Dict, List, Optional
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import SecurityAlertDB
from app.repositories.alert_repository import AlertRepository
from app.repositories.audit_log_repository import AuditLogRepository


class AlertService:
    """Manages high-severity security alerts and incident triage."""

    @staticmethod
    async def evaluate_and_create_alerts(
        db: AsyncSession,
        organization_id: str,
        login_event_id: Optional[str],
        user_email: str,
        risk_score: int,
        severity: str,
        recommended_action: str,
        triggered_factors: List[Dict[str, Any]],
    ) -> List[SecurityAlertDB]:
        """
        Inspects risk evaluation results and automatically generates security alerts
        for high-risk or policy-violating attempts.
        """
        alerts: List[SecurityAlertDB] = []

        factor_ids = [f.get("id", "") for f in triggered_factors]

        # 1. Critical score or blocked attempt
        if risk_score >= 80 or recommended_action == "BLOCK":
            alert = await AlertRepository.create_alert(
                db=db,
                organization_id=organization_id,
                user_email=user_email,
                alert_type="CRITICAL_RISK",
                severity="critical",
                title=f"Critical Risk Login Blocked ({risk_score}/100)",
                description=f"Automated policy blocked authentication attempt for {user_email}. Score: {risk_score}.",
                login_event_id=login_event_id,
            )
            alerts.append(alert)
        elif (60 <= risk_score < 80) or recommended_action == "FLAG_FOR_REVIEW":
            alert = await AlertRepository.create_alert(
                db=db,
                organization_id=organization_id,
                user_email=user_email,
                alert_type="POLICY_VIOLATION",
                severity="high",
                title=f"Suspicious Authentication Flagged for Review ({risk_score}/100)",
                description=f"High risk authentication attempt flagged for operator review for {user_email}. Score: {risk_score}.",
                login_event_id=login_event_id,
            )
            alerts.append(alert)

        # 2. Impossible Travel Velocity
        if "FACTOR-GEO-IMPOSSIBLE-TRAVEL" in factor_ids:
            alert = await AlertRepository.create_alert(
                db=db,
                organization_id=organization_id,
                user_email=user_email,
                alert_type="IMPOSSIBLE_TRAVEL",
                severity="high",
                title="Impossible Travel Anomaly Detected",
                description=f"Rapid physical displacement detected for user {user_email} exceeding aircraft velocity thresholds.",
                login_event_id=login_event_id,
            )
            alerts.append(alert)

        # 3. Repeated Brute Force Velocity
        if "FACTOR-VEL-FAILURES" in factor_ids:
            alert = await AlertRepository.create_alert(
                db=db,
                organization_id=organization_id,
                user_email=user_email,
                alert_type="BRUTE_FORCE",
                severity="high",
                title="Consecutive Authentication Failures",
                description=f"Multiple failed login attempts detected in evaluation window for {user_email}.",
                login_event_id=login_event_id,
            )
            alerts.append(alert)

        # 4. Disallowed Country Access
        if "FACTOR-POLICY-GEO-DISALLOWED" in factor_ids:
            alert = await AlertRepository.create_alert(
                db=db,
                organization_id=organization_id,
                user_email=user_email,
                alert_type="POLICY_VIOLATION",
                severity="high",
                title="Disallowed Geographic Origin",
                description=f"Login attempt originating from a country restricted by organization security policy for {user_email}.",
                login_event_id=login_event_id,
            )
            alerts.append(alert)

        return alerts

    @staticmethod
    async def get_alerts(
        db: AsyncSession,
        organization_id: str,
        unresolved_only: bool = False,
        limit: int = 50,
        offset: int = 0,
    ) -> List[SecurityAlertDB]:
        """Retrieves security alerts for an organization."""
        return await AlertRepository.get_alerts(
            db=db,
            organization_id=organization_id,
            unresolved_only=unresolved_only,
            limit=limit,
            offset=offset,
        )

    @staticmethod
    async def resolve_alert(
        db: AsyncSession,
        organization_id: str,
        alert_id: str,
        resolved_by: Optional[str] = None,
    ) -> Optional[SecurityAlertDB]:
        """Resolves a security alert and writes an audit log record."""
        alert = await AlertRepository.resolve_alert(
            db=db,
            alert_id=alert_id,
            organization_id=organization_id,
            resolved_by=resolved_by,
        )
        if alert:
            await AuditLogRepository.record_audit_log(
                db=db,
                organization_id=organization_id,
                actor_id=resolved_by,
                action="RESOLVE_SECURITY_ALERT",
                resource_type="security_alert",
                resource_id=alert_id,
                details={"resolved": True, "alert_type": alert.alert_type},
            )
        return alert
