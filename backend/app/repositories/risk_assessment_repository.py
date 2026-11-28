"""
Risk Assessment Repository for PostgreSQL/SQLAlchemy persistence.
Persists and retrieves risk scores, severity classifications, and aggregate SOC metrics.
"""

from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional
from sqlalchemy import select, func, and_, desc
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import RiskAssessmentDB, LoginEventDB


class RiskAssessmentRepository:
    """Handles persistence and analytical queries for risk assessments."""

    @staticmethod
    async def create_risk_assessment(
        db: AsyncSession,
        login_event_id: str,
        risk_score: int,
        severity: str,
        recommended_action: str,
        triggered_factors: List[Dict[str, Any]],
        explanation: str,
        organization_id: Optional[str] = None,
        is_simulated: bool = False,
        created_at: Optional[datetime] = None,
        custom_id: Optional[str] = None,
    ) -> RiskAssessmentDB:
        """
        Creates and persists a new risk assessment tied to a login event.
        Clamps risk score strictly to 0-100.
        """
        clamped_score = max(0, min(100, int(risk_score)))
        assessment = RiskAssessmentDB(
            id=custom_id or None,
            organization_id=organization_id,
            login_event_id=login_event_id,
            risk_score=clamped_score,
            severity=severity.lower(),
            recommended_action=recommended_action.upper(),
            triggered_factors=triggered_factors or [],
            explanation=explanation,
            is_simulated=is_simulated,
            created_at=created_at or datetime.now(timezone.utc),
        )
        db.add(assessment)
        await db.flush()
        return assessment

    @staticmethod
    async def get_risk_assessment_by_event(
        db: AsyncSession,
        login_event_id: str,
    ) -> Optional[RiskAssessmentDB]:
        """Retrieves the risk assessment linked to a specific login event."""
        query = select(RiskAssessmentDB).where(RiskAssessmentDB.login_event_id == login_event_id)
        result = await db.execute(query)
        return result.scalars().first()

    @staticmethod
    async def get_recent_risk_assessments(
        db: AsyncSession,
        limit: int = 50,
        organization_id: Optional[str] = None,
    ) -> List[RiskAssessmentDB]:
        """Retrieves recent risk assessments ordered newest first."""
        query = select(RiskAssessmentDB).order_by(desc(RiskAssessmentDB.created_at))
        if organization_id:
            query = query.where(RiskAssessmentDB.organization_id == organization_id)
        query = query.limit(limit)
        result = await db.execute(query)
        return list(result.scalars().all())

    @staticmethod
    async def get_metrics(
        db: AsyncSession,
        organization_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Calculates aggregate dashboard metrics from persisted database records.
        """
        # 1. Total events and risk assessments
        events_query = select(LoginEventDB)
        if organization_id:
            events_query = events_query.where(LoginEventDB.organization_id == organization_id)
        events_res = await db.execute(events_query)
        all_events = list(events_res.scalars().all())

        total_logins = len(all_events)
        if total_logins == 0:
            return {
                "totalLogins": 0,
                "highRiskLogins": 0,
                "blockedLogins": 0,
                "activePolicies": 2,
                "averageRiskScore": 10.0,
                "riskDistribution": {"low": 0, "medium": 0, "high": 0, "critical": 0},
                "recentTrend": [],
                "isDevelopmentFixtures": False,
                "liveEventsCount": 0,
            }

        assessments_query = select(RiskAssessmentDB)
        if organization_id:
            assessments_query = assessments_query.where(RiskAssessmentDB.organization_id == organization_id)
        assessments_res = await db.execute(assessments_query)
        all_assessments = {a.login_event_id: a for a in assessments_res.scalars().all() if a.login_event_id}

        high_risk = 0
        blocked = 0
        scores: List[int] = []
        distribution = {"low": 0, "medium": 0, "high": 0, "critical": 0}

        for event in all_events:
            assessment = all_assessments.get(event.id)
            score = assessment.risk_score if assessment else 10
            sev = assessment.severity if assessment else "low"
            action = assessment.recommended_action if assessment else "ALLOW"

            scores.append(score)
            if sev in distribution:
                distribution[sev] += 1
            if sev in ("high", "critical"):
                high_risk += 1
            if action == "BLOCK" or event.status == "BLOCKED":
                blocked += 1

        avg_score = round(sum(scores) / len(scores), 1) if scores else 10.0

        # 7-day trend buckets
        today = datetime.now(timezone.utc).date()
        daily_buckets: Dict[str, Dict[str, int]] = {}
        for day_offset in range(6, -1, -1):
            day_str = (today - timedelta(days=day_offset)).strftime("%b %d")
            daily_buckets[day_str] = {"total": 0, "flagged": 0, "blocked": 0}

        for event in all_events:
            if event.timestamp:
                day_str = event.timestamp.date().strftime("%b %d")
                if day_str in daily_buckets:
                    daily_buckets[day_str]["total"] += 1
                    assessment = all_assessments.get(event.id)
                    sev = assessment.severity if assessment else "low"
                    action = assessment.recommended_action if assessment else "ALLOW"
                    if sev in ("medium", "high", "critical"):
                        daily_buckets[day_str]["flagged"] += 1
                    if action == "BLOCK" or event.status == "BLOCKED":
                        daily_buckets[day_str]["blocked"] += 1

        recent_trend = [
            {"date": k, "total": v["total"], "flagged": v["flagged"], "blocked": v["blocked"]}
            for k, v in daily_buckets.items()
        ]

        has_simulated = any(e.is_simulated for e in all_events)
        live_count = sum(1 for e in all_events if not e.is_simulated)

        return {
            "totalLogins": total_logins,
            "highRiskLogins": high_risk,
            "blockedLogins": blocked,
            "activePolicies": 2,
            "averageRiskScore": avg_score,
            "riskDistribution": distribution,
            "recentTrend": recent_trend,
            "isDevelopmentFixtures": has_simulated,
            "liveEventsCount": live_count,
        }
