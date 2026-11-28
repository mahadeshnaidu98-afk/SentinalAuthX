"""
Policy Repository for PostgreSQL/SQLAlchemy persistence.
Manages organization security policies, configuration rules, and enforcement modes.
"""

from typing import Any, Dict, List, Optional
from datetime import datetime, timezone
from sqlalchemy import select, and_, desc
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import SecurityPolicyDB


class PolicyRepository:
    """Handles database persistence and queries for security policies."""

    @staticmethod
    async def get_organization_policies(
        db: AsyncSession,
        organization_id: str,
        enabled_only: bool = False,
    ) -> List[SecurityPolicyDB]:
        """Fetch all policies for an organization, optionally filtered by enabled status."""
        conditions = [SecurityPolicyDB.organization_id == organization_id]
        if enabled_only:
            conditions.append(SecurityPolicyDB.is_enabled.is_(True))

        stmt = (
            select(SecurityPolicyDB)
            .where(and_(*conditions))
            .order_by(desc(SecurityPolicyDB.created_at))
        )
        result = await db.execute(stmt)
        return list(result.scalars().all())

    @staticmethod
    async def get_policy_by_id(
        db: AsyncSession,
        policy_id: str,
        organization_id: str,
    ) -> Optional[SecurityPolicyDB]:
        """Fetch a specific policy by ID within an organization (tenant isolated)."""
        stmt = select(SecurityPolicyDB).where(
            and_(
                SecurityPolicyDB.id == policy_id,
                SecurityPolicyDB.organization_id == organization_id,
            )
        )
        result = await db.execute(stmt)
        return result.scalars().first()

    @staticmethod
    async def create_policy(
        db: AsyncSession,
        organization_id: str,
        name: str,
        description: Optional[str] = None,
        enforcement_mode: str = "ENFORCE",
        configuration: Optional[Dict[str, Any]] = None,
        is_enabled: bool = True,
        created_by: Optional[str] = None,
    ) -> SecurityPolicyDB:
        """Create and persist a new security policy."""
        policy = SecurityPolicyDB(
            organization_id=organization_id,
            name=name.strip(),
            description=description.strip() if description else None,
            enforcement_mode=enforcement_mode.upper(),
            configuration=configuration or {},
            is_enabled=is_enabled,
            created_by=created_by,
        )
        db.add(policy)
        await db.flush()
        return policy

    @staticmethod
    async def update_policy(
        db: AsyncSession,
        policy_id: str,
        organization_id: str,
        name: Optional[str] = None,
        description: Optional[str] = None,
        enforcement_mode: Optional[str] = None,
        configuration: Optional[Dict[str, Any]] = None,
        is_enabled: Optional[bool] = None,
    ) -> Optional[SecurityPolicyDB]:
        """Update an existing security policy within an organization."""
        policy = await PolicyRepository.get_policy_by_id(db, policy_id, organization_id)
        if not policy:
            return None

        if name is not None:
            policy.name = name.strip()
        if description is not None:
            policy.description = description.strip()
        if enforcement_mode is not None:
            policy.enforcement_mode = enforcement_mode.upper()
        if configuration is not None:
            policy.configuration = configuration
        if is_enabled is not None:
            policy.is_enabled = is_enabled

        policy.updated_at = datetime.now(timezone.utc)
        await db.flush()
        return policy

    @staticmethod
    async def toggle_policy(
        db: AsyncSession,
        policy_id: str,
        organization_id: str,
        is_enabled: bool,
    ) -> Optional[SecurityPolicyDB]:
        """Quickly enable or disable a security policy."""
        return await PolicyRepository.update_policy(
            db=db,
            policy_id=policy_id,
            organization_id=organization_id,
            is_enabled=is_enabled,
        )

    @staticmethod
    async def delete_policy(
        db: AsyncSession,
        policy_id: str,
        organization_id: str,
    ) -> bool:
        """Delete a security policy."""
        policy = await PolicyRepository.get_policy_by_id(db, policy_id, organization_id)
        if not policy:
            return False
        await db.delete(policy)
        await db.flush()
        return True
