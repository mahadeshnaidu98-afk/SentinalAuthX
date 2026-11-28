"""
Security Alert Repository for PostgreSQL/SQLAlchemy persistence.
Manages high-severity alerts, notifications, and alert resolution workflows.
"""

from typing import Any, Dict, List, Optional
from datetime import datetime, timezone
from sqlalchemy import select, and_, desc
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import SecurityAlertDB


class AlertRepository:
    """Handles database persistence and workflows for security alerts."""

    @staticmethod
    async def create_alert(
        db: AsyncSession,
        organization_id: str,
        user_email: str,
        alert_type: str,
        severity: str,
        title: str,
        description: str,
        login_event_id: Optional[str] = None,
    ) -> SecurityAlertDB:
        """Create and persist a new security alert."""
        alert = SecurityAlertDB(
            organization_id=organization_id,
            login_event_id=login_event_id,
            user_email=user_email.strip().lower(),
            alert_type=alert_type.strip().upper(),
            severity=severity.strip().lower(),
            title=title.strip(),
            description=description.strip(),
            status="new",
            is_resolved=False,
            created_at=datetime.now(timezone.utc),
        )
        db.add(alert)
        await db.flush()
        return alert

    @staticmethod
    async def get_alerts(
        db: AsyncSession,
        organization_id: str,
        unresolved_only: bool = False,
        limit: int = 50,
        offset: int = 0,
    ) -> List[SecurityAlertDB]:
        """Fetch security alerts for an organization, newest first."""
        conditions = [SecurityAlertDB.organization_id == organization_id]
        if unresolved_only:
            conditions.append(SecurityAlertDB.is_resolved.is_(False))

        stmt = (
            select(SecurityAlertDB)
            .where(and_(*conditions))
            .order_by(desc(SecurityAlertDB.created_at))
            .offset(offset)
            .limit(limit)
        )
        result = await db.execute(stmt)
        return list(result.scalars().all())

    @staticmethod
    async def get_alerts_for_event(
        db: AsyncSession,
        event_id: str,
        organization_id: Optional[str] = None,
    ) -> List[SecurityAlertDB]:
        """Fetch security alerts associated with a specific login event."""
        conditions = [SecurityAlertDB.login_event_id == str(event_id)]
        if organization_id:
            conditions.append(SecurityAlertDB.organization_id == str(organization_id))
        stmt = (
            select(SecurityAlertDB)
            .where(and_(*conditions))
            .order_by(desc(SecurityAlertDB.created_at))
        )
        result = await db.execute(stmt)
        return list(result.scalars().all())

    @staticmethod
    async def get_alert_by_id(
        db: AsyncSession,
        alert_id: str,
        organization_id: str,
    ) -> Optional[SecurityAlertDB]:
        """Fetch a specific alert by ID within an organization."""
        stmt = select(SecurityAlertDB).where(
            and_(
                SecurityAlertDB.id == alert_id,
                SecurityAlertDB.organization_id == organization_id,
            )
        )
        result = await db.execute(stmt)
        return result.scalars().first()

    @staticmethod
    async def resolve_alert(
        db: AsyncSession,
        alert_id: str,
        organization_id: str,
        resolved_by: Optional[str] = None,
        notes: Optional[str] = None,
    ) -> Optional[SecurityAlertDB]:
        """Resolve an existing security alert."""
        alert = await AlertRepository.get_alert_by_id(db, alert_id, organization_id)
        if not alert:
            return None

        alert.is_resolved = True
        alert.status = "resolved"
        alert.resolved_by = resolved_by
        alert.resolved_at = datetime.now(timezone.utc)
        if notes:
            alert.resolution_notes = notes
        await db.flush()
        return alert

    @staticmethod
    async def assign_alert(
        db: AsyncSession,
        alert_id: str,
        organization_id: str,
        assigned_to: str,
        notes: Optional[str] = None,
    ) -> Optional[SecurityAlertDB]:
        """Assign an alert to an analyst and transition to 'investigating'."""
        alert = await AlertRepository.get_alert_by_id(db, alert_id, organization_id)
        if not alert:
            return None

        alert.assigned_to = assigned_to
        alert.status = "investigating"
        if notes:
            alert.resolution_notes = notes
        await db.flush()
        return alert

    @staticmethod
    async def dismiss_alert(
        db: AsyncSession,
        alert_id: str,
        organization_id: str,
        notes: Optional[str] = None,
    ) -> Optional[SecurityAlertDB]:
        """Dismiss an alert as false-positive or non-actionable."""
        alert = await AlertRepository.get_alert_by_id(db, alert_id, organization_id)
        if not alert:
            return None

        alert.is_resolved = True
        alert.status = "dismissed"
        alert.resolved_at = datetime.now(timezone.utc)
        if notes:
            alert.resolution_notes = notes
        await db.flush()
        return alert
