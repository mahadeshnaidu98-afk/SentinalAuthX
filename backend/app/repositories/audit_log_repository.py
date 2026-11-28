"""
Audit Log Repository for PostgreSQL/SQLAlchemy persistence.
Manages immutable administrative and security audit events.
"""

from typing import Any, Dict, List, Optional
from datetime import datetime, timezone
from sqlalchemy import select, and_, desc
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import AuditLogDB


class AuditLogRepository:
    """Handles recording and querying tenant-isolated audit log entries."""

    @staticmethod
    async def record_audit_log(
        db: AsyncSession,
        organization_id: Optional[str],
        action: str,
        resource_type: str,
        actor_id: Optional[str] = None,
        resource_id: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> AuditLogDB:
        """
        Record an immutable audit log entry.
        Note: The underlying PostgreSQL table has a trigger preventing UPDATE/DELETE.
        """
        entry = AuditLogDB(
            organization_id=organization_id,
            actor_id=actor_id,
            action=action.strip().upper(),
            resource_type=resource_type.strip().lower(),
            resource_id=str(resource_id) if resource_id else None,
            details=details or {},
            timestamp=datetime.now(timezone.utc),
        )
        db.add(entry)
        await db.flush()
        return entry

    create_audit_log = record_audit_log

    @staticmethod
    async def get_audit_logs(
        db: AsyncSession,
        organization_id: str,
        limit: int = 50,
        offset: int = 0,
        resource_type: Optional[str] = None,
    ) -> List[AuditLogDB]:
        """Fetch audit log entries for an organization in reverse chronological order."""
        conditions = [AuditLogDB.organization_id == organization_id]
        if resource_type:
            conditions.append(AuditLogDB.resource_type == resource_type.strip().lower())

        stmt = (
            select(AuditLogDB)
            .where(and_(*conditions))
            .order_by(desc(AuditLogDB.timestamp))
            .offset(offset)
            .limit(limit)
        )
        result = await db.execute(stmt)
        return list(result.scalars().all())

    @staticmethod
    async def get_audit_logs_for_event(
        db: AsyncSession,
        event_id: str,
        organization_id: Optional[str] = None,
    ) -> List[AuditLogDB]:
        """Fetch audit log entries associated with a specific login event."""
        conditions = [
            AuditLogDB.resource_id == str(event_id),
            AuditLogDB.resource_type == "login_event",
        ]
        if organization_id:
            conditions.append(AuditLogDB.organization_id == str(organization_id))
        stmt = (
            select(AuditLogDB)
            .where(and_(*conditions))
            .order_by(desc(AuditLogDB.timestamp))
        )
        result = await db.execute(stmt)
        return list(result.scalars().all())
