"""
Login Event Repository for PostgreSQL/SQLAlchemy persistence.
Provides secure, parameterized queries for login event insertion, retrieval,
velocity calculations, and historical geographic queries.
"""

from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Tuple
from sqlalchemy import select, func, and_, desc
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import LoginEventDB, RiskAssessmentDB


class LoginEventRepository:
    """Handles database persistence and historical queries for login events."""

    @staticmethod
    async def create_login_event(
        db: AsyncSession,
        user_email: str,
        user_id: Optional[str],
        ip_address: str,
        device: Dict[str, Any],
        location: Dict[str, Any],
        status: str,
        organization_id: Optional[str] = None,
        protected_app_id: Optional[str] = None,
        is_simulated: bool = False,
        timestamp: Optional[datetime] = None,
        custom_id: Optional[str] = None,
    ) -> LoginEventDB:
        """
        Creates and persists a new login event.
        Never persists passwords, tokens, or raw secrets.
        """
        lat = location.get("latitude") if isinstance(location, dict) else None
        lon = location.get("longitude") if isinstance(location, dict) else None
        city = location.get("city") if isinstance(location, dict) else None
        country = location.get("country") if isinstance(location, dict) else None

        event = LoginEventDB(
            id=custom_id or None,
            organization_id=organization_id,
            protected_app_id=protected_app_id,
            user_id=user_id,
            user_email=user_email.strip().lower() if user_email else None,
            ip_address=ip_address,
            latitude=float(lat) if lat is not None else None,
            longitude=float(lon) if lon is not None else None,
            city=str(city) if city else None,
            country_code=str(country).upper() if country else None,
            device=device or {},
            location=location or {},
            status=status.upper(),
            is_simulated=is_simulated,
            timestamp=timestamp or datetime.now(timezone.utc),
        )
        db.add(event)
        await db.flush()
        return event

    @staticmethod
    async def get_login_events(
        db: AsyncSession,
        limit: int = 50,
        offset: int = 0,
        organization_id: Optional[str] = None,
        filter_user_email: Optional[str] = None,
    ) -> List[LoginEventDB]:
        """Retrieves paginated login events ordered newest first."""
        query = select(LoginEventDB).order_by(desc(LoginEventDB.timestamp))

        conditions = []
        if organization_id:
            conditions.append(LoginEventDB.organization_id == organization_id)
        if filter_user_email:
            conditions.append(LoginEventDB.user_email == filter_user_email.strip().lower())

        if conditions:
            query = query.where(and_(*conditions))

        query = query.limit(limit).offset(offset)
        result = await db.execute(query)
        return list(result.scalars().all())

    @staticmethod
    async def get_login_event_by_id(
        db: AsyncSession,
        event_id: str,
        organization_id: Optional[str] = None,
    ) -> Optional[LoginEventDB]:
        """Fetch a single login event by ID with eager risk_assessment loading."""
        from sqlalchemy.orm import selectinload
        stmt = (
            select(LoginEventDB)
            .options(selectinload(LoginEventDB.risk_assessment))
            .where(LoginEventDB.id == str(event_id))
        )
        if organization_id:
            stmt = stmt.where(LoginEventDB.organization_id == str(organization_id))
        result = await db.execute(stmt)
        return result.scalars().first()

    @staticmethod
    async def get_user_login_history(
        db: AsyncSession,
        user_email: str,
        limit: int = 50,
        organization_id: Optional[str] = None,
    ) -> List[LoginEventDB]:
        """Retrieves login history for a specific user identity."""
        return await LoginEventRepository.get_login_events(
            db=db,
            limit=limit,
            organization_id=organization_id,
            filter_user_email=user_email,
        )

    @staticmethod
    async def get_last_event_for_user(
        db: AsyncSession,
        user_email: str,
        organization_id: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """
        Retrieves the single most recent prior event for a user identity.
        Returns serialized dict for Haversine velocity calculations.
        """
        normalized_email = user_email.strip().lower()
        query = (
            select(LoginEventDB)
            .where(LoginEventDB.user_email == normalized_email)
            .order_by(desc(LoginEventDB.timestamp))
            .limit(1)
        )
        if organization_id:
            query = query.where(LoginEventDB.organization_id == organization_id)

        result = await db.execute(query)
        event = result.scalars().first()
        if not event:
            return None

        return {
            "id": event.id,
            "latitude": event.latitude,
            "longitude": event.longitude,
            "city": event.city,
            "country": event.country_code,
            "timestamp": event.timestamp.isoformat() if event.timestamp else None,
            "status": event.status,
            "ip_address": event.ip_address,
        }

    @staticmethod
    async def get_known_countries_for_user(
        db: AsyncSession,
        user_email: str,
        organization_id: Optional[str] = None,
    ) -> List[str]:
        """
        Returns distinct country codes observed in successful logins for this user.
        """
        normalized_email = user_email.strip().lower()
        query = (
            select(LoginEventDB.country_code)
            .where(
                and_(
                    LoginEventDB.user_email == normalized_email,
                    LoginEventDB.status == "SUCCESS",
                    LoginEventDB.country_code.isnot(None),
                )
            )
            .distinct()
        )
        if organization_id:
            query = query.where(LoginEventDB.organization_id == organization_id)

        result = await db.execute(query)
        countries = [
            str(r[0]).strip().upper()
            for r in result.all()
            if r[0] and str(r[0]).strip().upper() not in ("UNKNOWN", "PRIVATE", "UNAVAILABLE")
        ]
        return countries

    @staticmethod
    async def get_recent_failed_attempts(
        db: AsyncSession,
        user_email: str,
        window_minutes: int = 15,
        organization_id: Optional[str] = None,
    ) -> int:
        """
        Counts failed authentication attempts for this user identity within sliding time window.
        """
        normalized_email = user_email.strip().lower()
        cutoff = datetime.now(timezone.utc) - timedelta(minutes=window_minutes)

        conditions = [
            LoginEventDB.user_email == normalized_email,
            LoginEventDB.status.in_(["FAILED", "BLOCKED"]),
            LoginEventDB.timestamp >= cutoff,
        ]
        if organization_id:
            conditions.append(LoginEventDB.organization_id == organization_id)

        query = select(func.count(LoginEventDB.id)).where(and_(*conditions))
        result = await db.execute(query)
        return int(result.scalar() or 0)

    @staticmethod
    async def count_login_events(
        db: AsyncSession,
        organization_id: Optional[str] = None,
    ) -> int:
        """Returns total login event count."""
        query = select(func.count(LoginEventDB.id))
        if organization_id:
            query = query.where(LoginEventDB.organization_id == organization_id)
        result = await db.execute(query)
        return int(result.scalar() or 0)

    @staticmethod
    async def get_login_velocity(
        db: AsyncSession,
        user_email: str,
        window_minutes: int = 5,
        organization_id: Optional[str] = None,
    ) -> int:
        """Returns total login attempts for a user within a short sliding time window."""
        normalized_email = user_email.strip().lower()
        cutoff = datetime.now(timezone.utc) - timedelta(minutes=window_minutes)

        conditions = [
            LoginEventDB.user_email == normalized_email,
            LoginEventDB.timestamp >= cutoff,
        ]
        if organization_id:
            conditions.append(LoginEventDB.organization_id == organization_id)

        query = select(func.count(LoginEventDB.id)).where(and_(*conditions))
        result = await db.execute(query)
        return int(result.scalar() or 0)
