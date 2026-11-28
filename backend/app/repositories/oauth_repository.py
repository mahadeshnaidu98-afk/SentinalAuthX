"""
OAuth 2.0 PKCE Authorization Code Repository for PostgreSQL/SQLAlchemy persistence.
Manages single-use authorization codes with cryptographically bound PKCE challenges.
"""

import secrets
from typing import Optional
from datetime import datetime, timezone, timedelta
from sqlalchemy import select, and_, update, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import OAuthAuthorizationCodeDB
from app.db.session import is_postgresql_session


class OAuthRepository:
    """Handles storage and lifecycle of OAuth authorization codes."""

    DEFAULT_CODE_LIFESPAN_SECONDS = 600  # 10 minutes

    @staticmethod
    def generate_authorization_code() -> str:
        """Generates a high-entropy URL-safe authorization code."""
        return f"authcode_{secrets.token_urlsafe(32)}"

    @classmethod
    async def create_code(
        cls,
        db: AsyncSession,
        client_id: str,
        organization_id: str,
        user_id: str,
        redirect_uri: str,
        code_challenge: str,
        code_challenge_method: str = "S256",
        session_binding: str = "unbound",
        risk_score: int = 0,
        recommended_action: str = "ALLOW",
        login_event_id: Optional[str] = None,
        lifespan_seconds: int = DEFAULT_CODE_LIFESPAN_SECONDS,
    ) -> OAuthAuthorizationCodeDB:
        """Creates a single-use authorization code bound to PKCE parameters."""
        code = cls.generate_authorization_code()
        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(seconds=lifespan_seconds)

        record = OAuthAuthorizationCodeDB(
            code=code,
            client_id=client_id,
            organization_id=organization_id,
            user_id=user_id,
            redirect_uri=redirect_uri,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            session_binding=session_binding,
            risk_score=risk_score,
            recommended_action=recommended_action,
            login_event_id=login_event_id,
            is_consumed=False,
            expires_at=expires_at,
            created_at=now,
        )
        db.add(record)
        await db.flush()
        return record

    @staticmethod
    async def get_code(
        db: AsyncSession,
        code: str,
    ) -> Optional[OAuthAuthorizationCodeDB]:
        """Fetch authorization code record by code."""
        if is_postgresql_session(db) and not db.info.get("tenant_context"):
            res = await db.execute(
                text(
                    "SELECT id, code, client_id, organization_id, user_id, redirect_uri, "
                    "code_challenge, code_challenge_method, session_binding, risk_score, "
                    "recommended_action, login_event_id, is_consumed, expires_at "
                    "FROM public.oauth_lookup_code_internal(:code)"
                ),
                {"code": code},
            )
            row = res.fetchone()
            if not row:
                return None
            return OAuthAuthorizationCodeDB(
                id=str(row[0]),
                code=row[1],
                client_id=row[2],
                organization_id=str(row[3]),
                user_id=str(row[4]),
                redirect_uri=row[5],
                code_challenge=row[6],
                code_challenge_method=row[7],
                session_binding=row[8],
                risk_score=int(row[9]),
                recommended_action=row[10],
                login_event_id=str(row[11]) if row[11] else None,
                is_consumed=bool(row[12]),
                expires_at=row[13],
            )

        stmt = select(OAuthAuthorizationCodeDB).where(OAuthAuthorizationCodeDB.code == code)
        result = await db.execute(stmt)
        return result.scalar_one_or_none()

    @staticmethod
    async def mark_consumed(
        db: AsyncSession,
        code_record: OAuthAuthorizationCodeDB,
    ) -> OAuthAuthorizationCodeDB:
        """Marks the authorization code as consumed (single-use)."""
        stmt = (
            update(OAuthAuthorizationCodeDB)
            .where(OAuthAuthorizationCodeDB.code == code_record.code)
            .values(is_consumed=True)
        )
        await db.execute(stmt)
        code_record.is_consumed = True
        await db.flush()
        return code_record
