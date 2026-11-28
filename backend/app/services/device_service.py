"""
Device Service for SentinelAuth X.
Provides privacy-preserving hardware fingerprinting, device enrollment,
and trust verification.
"""

import hashlib
from typing import Any, Dict, List, Optional
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import TrustedDeviceDB
from app.repositories.device_repository import DeviceRepository
from app.repositories.audit_log_repository import AuditLogRepository


class DeviceService:
    """Coordinates hardware identification and device trust lifecycle."""

    _in_memory_trusted_devices: set[tuple[str, str, str]] = set()

    @staticmethod
    def generate_device_fingerprint(
        browser: str,
        os: str,
        device_type: str = "desktop",
        user_identifier: Optional[str] = None,
    ) -> str:
        """
        Generates a deterministic, privacy-preserving SHA-256 device fingerprint.
        Never embeds PII directly into the hash.
        """
        raw_token = f"{browser.strip().lower()}|{os.strip().lower()}|{device_type.strip().lower()}|{user_identifier or ''}"
        digest = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        return f"DEV-{digest[:16].upper()}"

    @staticmethod
    def _is_valid_device_field(value: Any) -> bool:
        """Validates that a device descriptor field is a clean, non-placeholder string."""
        if not isinstance(value, str):
            return False
        cleaned = value.strip()
        if not cleaned or len(cleaned) > 128:
            return False
        if cleaned.lower() in ("unknown", "none", "null", "n/a"):
            return False
        if any(ord(ch) < 32 for ch in cleaned):
            return False
        return True

    @staticmethod
    async def resolve_gate_device_trust(
        db: Optional[AsyncSession],
        organization_id: Optional[str],
        user_id: Optional[str],
        device_dict: Optional[Dict[str, Any]],
    ) -> bool:
        """
        Authoritatively resolves whether the current user/organization device is
        persisted as trusted in PostgreSQL. Never trusts client-supplied flags,
        missing descriptors, malformed inputs, or cross-user/cross-tenant records.
        """
        if not organization_id or not user_id or not isinstance(device_dict, dict):
            return False

        browser = device_dict.get("browser")
        os_name = device_dict.get("os")
        device_type = device_dict.get("deviceType", device_dict.get("device_type", "desktop"))

        if not (
            DeviceService._is_valid_device_field(browser)
            and DeviceService._is_valid_device_field(os_name)
            and DeviceService._is_valid_device_field(device_type)
        ):
            return False

        fingerprint = DeviceService.generate_device_fingerprint(
            browser=str(browser),
            os=str(os_name),
            device_type=str(device_type),
            user_identifier=str(user_id),
        )
        if db is None:
            return (str(organization_id), str(user_id), fingerprint) in DeviceService._in_memory_trusted_devices
        return await DeviceRepository.is_device_trusted(
            db=db,
            organization_id=str(organization_id),
            device_id=fingerprint,
            user_id=str(user_id),
        )

    @staticmethod
    async def check_device_trust(
        db: AsyncSession,
        organization_id: str,
        device_id: str,
        user_id: Optional[str] = None,
    ) -> bool:
        """Checks if a device is recognized and marked trusted."""
        return await DeviceRepository.is_device_trusted(
            db=db,
            organization_id=organization_id,
            device_id=device_id,
            user_id=user_id,
        )

    @staticmethod
    async def register_or_update_device(
        db: AsyncSession,
        organization_id: str,
        device_dict: Dict[str, Any],
        ip_address: Optional[str] = None,
        user_id: Optional[str] = None,
        is_trusted: bool = True,
        custom_device_id: Optional[str] = None,
    ) -> TrustedDeviceDB:
        """Registers a newly observed device or updates an existing device record."""
        browser = device_dict.get("browser", "Standard Client")
        os = device_dict.get("os", "Unknown OS")
        device_type = device_dict.get("deviceType", device_dict.get("device_type", "desktop"))

        fingerprint = custom_device_id or DeviceService.generate_device_fingerprint(
            browser=browser,
            os=os,
            device_type=device_type,
            user_identifier=user_id,
        )
        device_name = f"{browser} on {os}"

        return await DeviceRepository.register_or_update_device(
            db=db,
            organization_id=organization_id,
            device_id=fingerprint,
            device_name=device_name,
            browser=browser,
            os=os,
            ip_address=ip_address,
            user_id=user_id,
            is_trusted=is_trusted,
        )

    @staticmethod
    async def list_devices(
        db: AsyncSession,
        organization_id: str,
        user_id: Optional[str] = None,
        limit: int = 50,
    ) -> List[TrustedDeviceDB]:
        """Lists registered devices for an organization."""
        return await DeviceRepository.get_user_devices(
            db=db,
            organization_id=organization_id,
            user_id=user_id,
            limit=limit,
        )

    @staticmethod
    async def revoke_device(
        db: AsyncSession,
        organization_id: str,
        device_record_id: str,
        actor_id: Optional[str] = None,
    ) -> bool:
        """Revokes trust for a device and records an audit log entry."""
        success = await DeviceRepository.revoke_device(
            db=db,
            device_record_id=device_record_id,
            organization_id=organization_id,
        )
        if success:
            await AuditLogRepository.record_audit_log(
                db=db,
                organization_id=organization_id,
                actor_id=actor_id,
                action="REVOKE_DEVICE_TRUST",
                resource_type="trusted_device",
                resource_id=device_record_id,
                details={"revoked": True},
            )
        return success
