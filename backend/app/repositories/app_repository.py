"""
Protected Application Repository for PostgreSQL/SQLAlchemy persistence.
Manages registered client applications, client credentials, and callback whitelist.
"""

import secrets
import hashlib
from typing import Any, Dict, List, Optional
from datetime import datetime, timezone
from sqlalchemy import select, and_, desc, delete, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import ProtectedAppDB
from app.db.session import is_postgresql_session


class AppRepository:
    """Handles database persistence and queries for protected applications."""

    @staticmethod
    def hash_client_secret(client_secret: str) -> str:
        """Computes a SHA-256 digest of the client secret for storage."""
        return hashlib.sha256(client_secret.encode("utf-8")).hexdigest()

    @staticmethod
    def verify_client_secret(client_secret: str, client_secret_hash: str) -> bool:
        """Verifies a raw client secret against the stored SHA-256 hash."""
        computed = hashlib.sha256(client_secret.encode("utf-8")).hexdigest()
        return secrets.compare_digest(computed, client_secret_hash)

    @staticmethod
    def generate_client_credentials() -> tuple[str, str]:
        """Generates a secure client_id and raw client_secret."""
        client_id = f"sentinel_app_{secrets.token_urlsafe(16)}"
        client_secret = f"sec_{secrets.token_urlsafe(32)}"
        return client_id, client_secret

    @classmethod
    async def create_app(
        cls,
        db: AsyncSession,
        organization_id: str,
        name: str,
        app_type: str = "web_app",
        allowed_callback_urls: Optional[List[str]] = None,
        created_by: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> tuple[ProtectedAppDB, str]:
        """
        Creates and persists a new protected application.
        Returns the DB model instance and the plaintext client_secret (only returned once).
        """
        client_id, client_secret = cls.generate_client_credentials()
        secret_hash = cls.hash_client_secret(client_secret)
        now = datetime.now(timezone.utc)

        app = ProtectedAppDB(
            organization_id=organization_id,
            name=name.strip(),
            app_type=app_type.strip(),
            app_metadata=metadata or {},
            client_id=client_id,
            client_secret_hash=secret_hash,
            allowed_callback_urls=allowed_callback_urls or [],
            is_active=True,
            created_by=created_by,
            created_at=now,
            updated_at=now,
        )
        db.add(app)
        await db.flush()
        return app, client_secret

    @staticmethod
    async def get_app_by_client_id(
        db: AsyncSession,
        client_id: str,
    ) -> Optional[ProtectedAppDB]:
        """Look up a protected app by client_id."""
        if is_postgresql_session(db) and not db.info.get("tenant_context"):
            res = await db.execute(
                text(
                    "SELECT id, organization_id, name, app_type, client_id, "
                    "client_secret_hash, allowed_callback_urls, is_active "
                    "FROM public.oauth_lookup_client_internal(:client_id)"
                ),
                {"client_id": client_id},
            )
            row = res.fetchone()
            if not row:
                return None
            return ProtectedAppDB(
                id=str(row[0]),
                organization_id=str(row[1]),
                name=row[2],
                app_type=row[3],
                client_id=row[4],
                client_secret_hash=row[5],
                allowed_callback_urls=list(row[6] or []),
                is_active=bool(row[7]),
            )

        stmt = select(ProtectedAppDB).where(ProtectedAppDB.client_id == client_id)
        result = await db.execute(stmt)
        return result.scalar_one_or_none()

    @staticmethod
    async def get_app_by_id(
        db: AsyncSession,
        organization_id: str,
        app_id: str,
    ) -> Optional[ProtectedAppDB]:
        """Look up a protected app by organization_id and id."""
        stmt = select(ProtectedAppDB).where(
            and_(
                ProtectedAppDB.organization_id == organization_id,
                ProtectedAppDB.id == app_id,
            )
        )
        result = await db.execute(stmt)
        return result.scalar_one_or_none()

    @staticmethod
    async def list_apps(
        db: AsyncSession,
        organization_id: str,
        include_inactive: bool = False,
    ) -> List[ProtectedAppDB]:
        """List all protected apps registered under an organization."""
        conditions = [ProtectedAppDB.organization_id == organization_id]
        if not include_inactive:
            conditions.append(ProtectedAppDB.is_active.is_(True))

        stmt = select(ProtectedAppDB).where(and_(*conditions)).order_by(desc(ProtectedAppDB.created_at))
        result = await db.execute(stmt)
        return list(result.scalars().all())

    @staticmethod
    async def delete_app(
        db: AsyncSession,
        organization_id: str,
        app_id: str,
    ) -> bool:
        """Deactivates and deletes an application from an organization."""
        stmt = select(ProtectedAppDB).where(
            and_(
                ProtectedAppDB.organization_id == organization_id,
                ProtectedAppDB.id == app_id,
            )
        )
        result = await db.execute(stmt)
        app = result.scalar_one_or_none()
        if not app:
            return False

        await db.delete(app)
        await db.flush()
        return True
