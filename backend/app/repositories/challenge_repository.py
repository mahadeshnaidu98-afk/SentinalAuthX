"""
Challenge Repository for PostgreSQL/SQLAlchemy persistence.
Manages step-up authentication challenges, attempts, verification status, and expiration.
"""

from datetime import datetime, timezone, timedelta
from typing import Optional
from sqlalchemy import select, and_, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import AuthChallengeDB


class ChallengeRepository:
    """Handles database persistence for MFA and step-up authentication challenges."""

    @staticmethod
    async def create_challenge(
        db: AsyncSession,
        organization_id: str,
        user_id: str,
        login_event_id: Optional[str],
        secret: str,
        challenge_type: str = "TOTP",
        expires_in_seconds: int = 300,
        max_attempts: int = 3,
    ) -> AuthChallengeDB:
        """Creates and commits a new step-up authentication challenge."""
        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(seconds=expires_in_seconds)

        challenge = AuthChallengeDB(
            organization_id=organization_id,
            user_id=user_id,
            login_event_id=login_event_id,
            challenge_type=challenge_type,
            secret=secret,
            expires_at=expires_at,
            attempts=0,
            max_attempts=max_attempts,
            is_verified=False,
            is_consumed=False,
            created_at=now,
        )
        db.add(challenge)
        await db.commit()
        await db.refresh(challenge)
        return challenge

    @staticmethod
    async def get_challenge(
        db: AsyncSession,
        challenge_id: str,
        organization_id: Optional[str] = None,
    ) -> Optional[AuthChallengeDB]:
        """Fetches a challenge by ID, strictly enforcing tenant isolation when organization_id is provided."""
        conditions = [AuthChallengeDB.id == challenge_id]
        if organization_id:
            conditions.append(AuthChallengeDB.organization_id == organization_id)

        stmt = select(AuthChallengeDB).where(and_(*conditions))
        result = await db.execute(stmt)
        return result.scalars().first()

    @staticmethod
    async def record_attempt(
        db: AsyncSession,
        challenge: AuthChallengeDB,
    ) -> int:
        """Increments failed attempt count and commits."""
        challenge.attempts += 1
        await db.commit()
        await db.refresh(challenge)
        return challenge.attempts

    @staticmethod
    async def mark_verified(
        db: AsyncSession,
        challenge: AuthChallengeDB,
    ) -> None:
        """Marks challenge as verified and consumed."""
        challenge.is_verified = True
        challenge.is_consumed = True
        await db.commit()
        await db.refresh(challenge)
