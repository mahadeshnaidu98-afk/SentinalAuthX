"""
Policy Service for SentinelAuth X.
Manages organization security policies, configuration thresholds,
enforcement modes, and audit logging.
"""

from typing import Any, Dict, List, Optional
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import SecurityPolicyDB
from app.repositories.policy_repository import PolicyRepository
from app.repositories.audit_log_repository import AuditLogRepository


class PolicyService:
    """Coordinates policy persistence and tenant-level enforcement rules."""

    @staticmethod
    async def get_organization_policies(
        db: AsyncSession,
        organization_id: str,
        enabled_only: bool = False,
    ) -> List[SecurityPolicyDB]:
        """Lists all security policies for an organization."""
        return await PolicyRepository.get_organization_policies(
            db=db,
            organization_id=organization_id,
            enabled_only=enabled_only,
        )

    @staticmethod
    async def get_active_policy(
        db: AsyncSession,
        organization_id: str,
    ) -> Optional[SecurityPolicyDB]:
        """
        Retrieves the active security policy for an organization.
        Returns the first enabled policy.
        """
        policies = await PolicyRepository.get_organization_policies(
            db=db,
            organization_id=organization_id,
            enabled_only=True,
        )
        return policies[0] if policies else None

    @staticmethod
    async def create_policy(
        db: AsyncSession,
        organization_id: str,
        name: str,
        description: Optional[str] = None,
        enforcement_mode: str = "ENFORCE",
        configuration: Optional[Dict[str, Any]] = None,
        is_enabled: bool = True,
        actor_id: Optional[str] = None,
    ) -> SecurityPolicyDB:
        """Creates a new policy and records an immutable audit log."""
        policy = await PolicyRepository.create_policy(
            db=db,
            organization_id=organization_id,
            name=name,
            description=description,
            enforcement_mode=enforcement_mode,
            configuration=configuration,
            is_enabled=is_enabled,
            created_by=actor_id,
        )
        await AuditLogRepository.record_audit_log(
            db=db,
            organization_id=organization_id,
            actor_id=actor_id,
            action="CREATE_SECURITY_POLICY",
            resource_type="security_policy",
            resource_id=policy.id,
            details={"name": policy.name, "enforcement_mode": policy.enforcement_mode},
        )
        return policy

    @staticmethod
    async def update_policy(
        db: AsyncSession,
        organization_id: str,
        policy_id: str,
        name: Optional[str] = None,
        description: Optional[str] = None,
        enforcement_mode: Optional[str] = None,
        configuration: Optional[Dict[str, Any]] = None,
        is_enabled: Optional[bool] = None,
        actor_id: Optional[str] = None,
    ) -> Optional[SecurityPolicyDB]:
        """Updates a policy and records an immutable audit log."""
        policy = await PolicyRepository.update_policy(
            db=db,
            policy_id=policy_id,
            organization_id=organization_id,
            name=name,
            description=description,
            enforcement_mode=enforcement_mode,
            configuration=configuration,
            is_enabled=is_enabled,
        )
        if policy:
            await AuditLogRepository.record_audit_log(
                db=db,
                organization_id=organization_id,
                actor_id=actor_id,
                action="UPDATE_SECURITY_POLICY",
                resource_type="security_policy",
                resource_id=policy_id,
                details={"enforcement_mode": policy.enforcement_mode, "is_enabled": policy.is_enabled},
            )
        return policy

    @staticmethod
    async def toggle_policy(
        db: AsyncSession,
        organization_id: str,
        policy_id: str,
        is_enabled: bool,
        actor_id: Optional[str] = None,
    ) -> Optional[SecurityPolicyDB]:
        """Toggles a policy enabled/disabled state and records an audit log."""
        policy = await PolicyRepository.toggle_policy(
            db=db,
            policy_id=policy_id,
            organization_id=organization_id,
            is_enabled=is_enabled,
        )
        if policy:
            await AuditLogRepository.record_audit_log(
                db=db,
                organization_id=organization_id,
                actor_id=actor_id,
                action="TOGGLE_SECURITY_POLICY",
                resource_type="security_policy",
                resource_id=policy_id,
                details={"is_enabled": is_enabled},
            )
        return policy

    @staticmethod
    async def delete_policy(
        db: AsyncSession,
        organization_id: str,
        policy_id: str,
        actor_id: Optional[str] = None,
    ) -> bool:
        """Deletes a policy and records an audit log."""
        success = await PolicyRepository.delete_policy(
            db=db,
            policy_id=policy_id,
            organization_id=organization_id,
        )
        if success:
            await AuditLogRepository.record_audit_log(
                db=db,
                organization_id=organization_id,
                actor_id=actor_id,
                action="DELETE_SECURITY_POLICY",
                resource_type="security_policy",
                resource_id=policy_id,
                details={"deleted": True},
            )
        return success
