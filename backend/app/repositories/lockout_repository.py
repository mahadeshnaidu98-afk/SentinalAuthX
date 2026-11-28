"""
Account Lockout Repository for PostgreSQL/SQLAlchemy persistence.
Protects against credential stuffing and brute-force MFA guessing with timed account lockouts.
"""

from typing import Optional, Tuple
from datetime import datetime, timezone, timedelta
from sqlalchemy import select, and_
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import AccountLockoutDB


class LockoutRepository:
    """Handles failed attempt tracking and account lockout enforcement."""

    DEFAULT_MAX_FAILURES = 5
    DEFAULT_LOCKOUT_MINUTES = 15

    @classmethod
    async def is_account_locked(
        cls,
        db: AsyncSession,
        organization_id: str,
        user_id: str,
    ) -> Tuple[bool, Optional[datetime], int]:
        """
        Checks if the account is currently locked.
        Returns: (is_locked, locked_until, failed_attempts)
        """
        stmt = select(AccountLockoutDB).where(
            and_(
                AccountLockoutDB.organization_id == organization_id,
                AccountLockoutDB.user_id == user_id,
            )
        )
        result = await db.execute(stmt)
        record = result.scalar_one_or_none()
        if not record:
            return False, None, 0

        now = datetime.now(timezone.utc)
        locked_until = record.locked_until
        if locked_until is not None and locked_until.tzinfo is None:
            locked_until = locked_until.replace(tzinfo=timezone.utc)

        if locked_until and locked_until > now:
            return True, locked_until, record.failed_attempts

        # If lockout window has expired, reset attempts
        if locked_until and locked_until <= now:
            record.failed_attempts = 0
            record.locked_until = None
            record.updated_at = now
            db.add(record)
            await db.flush()

        return False, None, record.failed_attempts

    @classmethod
    async def record_failure(
        cls,
        db: AsyncSession,
        organization_id: str,
        user_id: str,
        user_email: str,
        max_failures: int = DEFAULT_MAX_FAILURES,
        lockout_minutes: int = DEFAULT_LOCKOUT_MINUTES,
    ) -> Tuple[bool, int, Optional[datetime]]:
        """
        Records a failed attempt.
        If failed attempts reaches max_failures, locks the account for lockout_minutes.
        Returns: (is_now_locked, total_failures, locked_until)
        """
        now = datetime.now(timezone.utc)
        stmt = select(AccountLockoutDB).where(
            and_(
                AccountLockoutDB.organization_id == organization_id,
                AccountLockoutDB.user_id == user_id,
            )
        )
        result = await db.execute(stmt)
        record = result.scalar_one_or_none()

        if not record:
            record = AccountLockoutDB(
                organization_id=organization_id,
                user_id=user_id,
                user_email=user_email,
                failed_attempts=1,
                locked_until=None,
                created_at=now,
                updated_at=now,
            )
            db.add(record)
            await db.flush()
            return False, 1, None

        # Check if already locked
        locked_until = record.locked_until
        if locked_until is not None and locked_until.tzinfo is None:
            locked_until = locked_until.replace(tzinfo=timezone.utc)
        if locked_until and locked_until > now:
            return True, record.failed_attempts, locked_until

        record.failed_attempts += 1
        record.user_email = user_email
        record.updated_at = now

        if record.failed_attempts >= max_failures:
            record.locked_until = now + timedelta(minutes=lockout_minutes)
            db.add(record)
            await db.flush()
            return True, record.failed_attempts, record.locked_until

        db.add(record)
        await db.flush()
        return False, record.failed_attempts, None

    @classmethod
    async def reset_failures(
        cls,
        db: AsyncSession,
        organization_id: str,
        user_id: str,
    ) -> None:
        """Resets failed attempts and unlocks account upon successful authentication."""
        stmt = select(AccountLockoutDB).where(
            and_(
                AccountLockoutDB.organization_id == organization_id,
                AccountLockoutDB.user_id == user_id,
            )
        )
        result = await db.execute(stmt)
        record = result.scalar_one_or_none()
        if record:
            record.failed_attempts = 0
            record.locked_until = None
            record.updated_at = datetime.now(timezone.utc)
            db.add(record)
            await db.flush()
