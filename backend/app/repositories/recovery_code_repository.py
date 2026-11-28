"""
MFA Recovery Code Repository for PostgreSQL/SQLAlchemy persistence.
Manages emergency single-use recovery codes for MFA bypass and recovery.
"""

import hashlib
import secrets
from typing import List, Optional, Tuple
from datetime import datetime, timezone
from sqlalchemy import select, and_, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import MFARecoveryCodeDB


class RecoveryCodeRepository:
    """Handles storage, hashing, and single-use consumption of emergency recovery codes."""

    NUM_RECOVERY_CODES = 10

    @staticmethod
    def hash_code(code: str) -> str:
        """Computes a SHA-256 digest of a recovery code (case-insensitive, normalized)."""
        clean = code.strip().upper().replace("-", "").replace(" ", "")
        return hashlib.sha256(clean.encode("utf-8")).hexdigest()

    @classmethod
    def generate_recovery_codes(cls, count: int = NUM_RECOVERY_CODES) -> List[str]:
        """Generates formatted random recovery codes (e.g., 'A1B2-C3D4')."""
        codes = []
        for _ in range(count):
            p1 = secrets.token_hex(2).upper()
            p2 = secrets.token_hex(2).upper()
            codes.append(f"{p1}-{p2}")
        return codes

    @classmethod
    async def save_recovery_codes(
        cls,
        db: AsyncSession,
        organization_id: str,
        user_id: str,
        codes: List[str],
    ) -> List[MFARecoveryCodeDB]:
        """Hashes and persists a batch of recovery codes for a user."""
        now = datetime.now(timezone.utc)
        records = []
        for c in codes:
            code_hash = cls.hash_code(c)
            rec = MFARecoveryCodeDB(
                organization_id=organization_id,
                user_id=user_id,
                code_hash=code_hash,
                is_used=False,
                created_at=now,
            )
            db.add(rec)
            records.append(rec)
        await db.flush()
        return records

    @classmethod
    async def verify_and_consume_code(
        cls,
        db: AsyncSession,
        organization_id: str,
        user_id: str,
        raw_code: str,
    ) -> bool:
        """
        Verifies if raw_code matches an unused recovery code for this user.
        If valid, marks it as used and returns True.
        """
        code_hash = cls.hash_code(raw_code)
        stmt = select(MFARecoveryCodeDB).where(
            and_(
                MFARecoveryCodeDB.organization_id == organization_id,
                MFARecoveryCodeDB.user_id == user_id,
                MFARecoveryCodeDB.code_hash == code_hash,
                MFARecoveryCodeDB.is_used.is_(False),
            )
        )
        result = await db.execute(stmt)
        record = result.scalar_one_or_none()
        if not record:
            return False

        record.is_used = True
        record.used_at = datetime.now(timezone.utc)
        db.add(record)
        await db.flush()
        return True

    @staticmethod
    async def get_remaining_codes_count(
        db: AsyncSession,
        organization_id: str,
        user_id: str,
    ) -> int:
        """Returns the count of remaining unused recovery codes."""
        stmt = select(MFARecoveryCodeDB).where(
            and_(
                MFARecoveryCodeDB.organization_id == organization_id,
                MFARecoveryCodeDB.user_id == user_id,
                MFARecoveryCodeDB.is_used.is_(False),
            )
        )
        result = await db.execute(stmt)
        return len(result.scalars().all())
