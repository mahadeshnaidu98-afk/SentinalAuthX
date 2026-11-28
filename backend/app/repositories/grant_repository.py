"""
Grant Repository for PostgreSQL/SQLAlchemy persistence.
Manages cryptographically issued SentinelAuth authorization grants and lifecycle revocation.
"""

from datetime import datetime, timezone
from typing import Optional, List
from sqlalchemy import select, and_, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import SentinelGrantDB


class GrantRepository:
    """Handles database persistence and revocation tracking for SentinelAuth authorization grants."""

    @staticmethod
    async def create_grant(
        db: AsyncSession,
        grant_id: str,
        organization_id: str,
        user_id: str,
        login_event_id: Optional[str],
        session_binding: str,
        risk_score: int,
        recommended_action: str,
        expires_at: datetime,
    ) -> SentinelGrantDB:
        """Persists a new active SentinelAuth authorization grant."""
        grant = SentinelGrantDB(
            id=grant_id,
            organization_id=organization_id,
            user_id=user_id,
            login_event_id=login_event_id,
            session_binding=session_binding,
            risk_score=risk_score,
            recommended_action=recommended_action,
            status="APPROVED",
            expires_at=expires_at,
            created_at=datetime.now(timezone.utc),
        )
        db.add(grant)
        await db.commit()
        await db.refresh(grant)
        return grant

    @staticmethod
    async def get_grant(
        db: AsyncSession,
        grant_id: str,
        organization_id: Optional[str] = None,
    ) -> Optional[SentinelGrantDB]:
        """Retrieves a grant by ID with optional tenant scope."""
        conditions = [SentinelGrantDB.id == grant_id]
        if organization_id:
            conditions.append(SentinelGrantDB.organization_id == organization_id)

        stmt = select(SentinelGrantDB).where(and_(*conditions))
        result = await db.execute(stmt)
        return result.scalars().first()

    @staticmethod
    async def revoke_grant(
        db: AsyncSession,
        grant_id: str,
        organization_id: Optional[str] = None,
    ) -> bool:
        """Revokes an active authorization grant immediately."""
        conditions = [SentinelGrantDB.id == grant_id]
        if organization_id:
            conditions.append(SentinelGrantDB.organization_id == organization_id)

        stmt = select(SentinelGrantDB).where(and_(*conditions))
        result = await db.execute(stmt)
        grant = result.scalars().first()
        if not grant:
            return False

        grant.status = "REVOKED"
        grant.revoked_at = datetime.now(timezone.utc)
        await db.commit()
        return True

    @staticmethod
    async def revoke_user_grants(
        db: AsyncSession,
        user_id: str,
        organization_id: Optional[str] = None,
    ) -> int:
        """Revokes all active grants for a user (e.g. on logout or membership revocation)."""
        conditions = [
            SentinelGrantDB.user_id == user_id,
            SentinelGrantDB.status == "APPROVED",
        ]
        if organization_id:
            conditions.append(SentinelGrantDB.organization_id == organization_id)

        stmt = select(SentinelGrantDB).where(and_(*conditions))
        result = await db.execute(stmt)
        grants = list(result.scalars().all())
        now = datetime.now(timezone.utc)
        for g in grants:
            g.status = "REVOKED"
            g.revoked_at = now

        if grants:
            await db.commit()
        return len(grants)
