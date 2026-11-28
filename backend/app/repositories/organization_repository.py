"""
Organization Repository for SentinelAuth X.
Provides multi-tenant membership lookup, verification, and role resolution.
Enforces tenant isolation by verifying user-to-organization authorization on every database query.
"""

from typing import List, Optional
import uuid
from sqlalchemy import select, and_, delete, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import OrganizationMemberDB, OrganizationDB
from app.db.session import is_postgresql_session


class OrganizationRepository:
    """Handles database queries for organization membership and authorization verification."""

    @staticmethod
    async def get_user_organizations(db: AsyncSession, user_id: str) -> List[str]:
        """Returns all organization IDs that the specified user belongs to."""
        if is_postgresql_session(db):
            try:
                parsed_uid = str(uuid.UUID(str(user_id)))
            except ValueError:
                return []
            res = await db.execute(
                text("SELECT organization_id FROM public.get_user_organizations_internal(CAST(:user_id AS uuid))"),
                {"user_id": parsed_uid},
            )
            return [str(row[0]) for row in res.fetchall()]

        query = (
            select(OrganizationMemberDB.organization_id)
            .where(OrganizationMemberDB.user_id == str(user_id))
        )
        result = await db.execute(query)
        return [str(row[0]) for row in result.all()]

    @staticmethod
    async def is_user_in_organization(
        db: AsyncSession,
        user_id: str,
        organization_id: str,
    ) -> bool:
        """
        Validates whether a user identity is currently an active member of the specified organization.
        Returns False immediately if the membership record has been revoked or removed.
        """
        if not user_id or not organization_id:
            return False

        query = (
            select(OrganizationMemberDB.id)
            .where(
                and_(
                    OrganizationMemberDB.user_id == str(user_id),
                    OrganizationMemberDB.organization_id == str(organization_id),
                )
            )
            .limit(1)
        )
        result = await db.execute(query)
        return result.scalar() is not None

    @staticmethod
    async def get_user_role(
        db: AsyncSession,
        user_id: str,
        organization_id: str,
    ) -> Optional[str]:
        """Returns the user's role ('owner', 'admin', 'analyst', 'viewer') in the specified organization."""
        if not user_id or not organization_id:
            return None

        query = (
            select(OrganizationMemberDB.role)
            .where(
                and_(
                    OrganizationMemberDB.user_id == str(user_id),
                    OrganizationMemberDB.organization_id == str(organization_id),
                )
            )
            .limit(1)
        )
        result = await db.execute(query)
        role = result.scalar()
        return str(role) if role else None

    @staticmethod
    async def add_member(
        db: AsyncSession,
        organization_id: str,
        user_id: str,
        role: str = "analyst",
    ) -> OrganizationMemberDB:
        """Adds a user to an organization."""
        member = OrganizationMemberDB(
            organization_id=str(organization_id),
            user_id=str(user_id),
            role=role.lower(),
        )
        db.add(member)
        await db.flush()
        return member

    @staticmethod
    async def remove_member(
        db: AsyncSession,
        organization_id: str,
        user_id: str,
    ) -> bool:
        """Removes a user from an organization, revoking access immediately."""
        stmt = delete(OrganizationMemberDB).where(
            and_(
                OrganizationMemberDB.organization_id == str(organization_id),
                OrganizationMemberDB.user_id == str(user_id),
            )
        )
        result = await db.execute(stmt)
        await db.flush()
        return result.rowcount > 0
