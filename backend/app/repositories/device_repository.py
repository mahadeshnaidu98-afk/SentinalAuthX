"""
Device Repository for PostgreSQL/SQLAlchemy persistence.
Manages trusted devices, device fingerprint registrations, and trust revocation.
"""

from typing import Any, Dict, List, Optional
from datetime import datetime, timezone
from sqlalchemy import select, and_, desc
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import TrustedDeviceDB


class DeviceRepository:
    """Handles database persistence and lookups for trusted user devices."""

    @staticmethod
    async def get_user_devices(
        db: AsyncSession,
        organization_id: str,
        user_id: Optional[str] = None,
        limit: int = 50,
    ) -> List[TrustedDeviceDB]:
        """Fetch devices for an organization, optionally filtered by user_id."""
        conditions = [TrustedDeviceDB.organization_id == organization_id]
        if user_id:
            conditions.append(TrustedDeviceDB.user_id == user_id)

        stmt = (
            select(TrustedDeviceDB)
            .where(and_(*conditions))
            .order_by(desc(TrustedDeviceDB.last_used_at))
            .limit(limit)
        )
        result = await db.execute(stmt)
        return list(result.scalars().all())

    @staticmethod
    async def get_device_by_id(
        db: AsyncSession,
        device_record_id: str,
        organization_id: str,
    ) -> Optional[TrustedDeviceDB]:
        """Fetch a specific device record by database ID (tenant isolated)."""
        stmt = select(TrustedDeviceDB).where(
            and_(
                TrustedDeviceDB.id == device_record_id,
                TrustedDeviceDB.organization_id == organization_id,
            )
        )
        result = await db.execute(stmt)
        return result.scalars().first()

    @staticmethod
    async def get_device_by_fingerprint(
        db: AsyncSession,
        organization_id: str,
        device_id: str,
        user_id: Optional[str] = None,
    ) -> Optional[TrustedDeviceDB]:
        """Fetch a device record by fingerprint within an organization."""
        conditions = [
            TrustedDeviceDB.organization_id == organization_id,
            TrustedDeviceDB.device_id == device_id,
        ]
        if user_id:
            conditions.append(TrustedDeviceDB.user_id == user_id)

        stmt = select(TrustedDeviceDB).where(and_(*conditions))
        result = await db.execute(stmt)
        return result.scalars().first()

    @staticmethod
    async def is_device_trusted(
        db: AsyncSession,
        organization_id: str,
        device_id: str,
        user_id: Optional[str] = None,
    ) -> bool:
        """Check if a device fingerprint is actively trusted."""
        device = await DeviceRepository.get_device_by_fingerprint(
            db=db,
            organization_id=organization_id,
            device_id=device_id,
            user_id=user_id,
        )
        return bool(device and device.is_trusted)

    @staticmethod
    async def register_or_update_device(
        db: AsyncSession,
        organization_id: str,
        device_id: str,
        device_name: str,
        browser: str,
        os: str,
        ip_address: Optional[str] = None,
        user_id: Optional[str] = None,
        is_trusted: bool = True,
    ) -> TrustedDeviceDB:
        """Register a new device or update last_used_at / IP of an existing device."""
        existing = await DeviceRepository.get_device_by_fingerprint(
            db=db,
            organization_id=organization_id,
            device_id=device_id,
            user_id=user_id,
        )

        now = datetime.now(timezone.utc)
        if existing:
            existing.device_name = device_name
            existing.browser = browser
            existing.os = os
            existing.ip_address = ip_address or existing.ip_address
            existing.last_used_at = now
            await db.flush()
            return existing

        new_device = TrustedDeviceDB(
            organization_id=organization_id,
            user_id=user_id,
            device_id=device_id,
            device_name=device_name,
            browser=browser,
            os=os,
            ip_address=ip_address,
            is_trusted=is_trusted,
            last_used_at=now,
            created_at=now,
        )
        db.add(new_device)
        await db.flush()
        return new_device

    @staticmethod
    async def revoke_device(
        db: AsyncSession,
        device_record_id: str,
        organization_id: str,
    ) -> bool:
        """Revoke trust for a device by record ID."""
        device = await DeviceRepository.get_device_by_id(db, device_record_id, organization_id)
        if not device:
            return False
        device.is_trusted = False
        device.last_used_at = datetime.now(timezone.utc)
        await db.flush()
        return True
