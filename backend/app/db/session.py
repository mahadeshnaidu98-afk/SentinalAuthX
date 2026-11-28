"""
Database session management, engine pooling, least-privilege verification,
and transaction-local tenant context management for SentinelAuth X.
Supports PostgreSQL (via asyncpg) and SQLite (via aiosqlite for isolated testing).
"""

import logging
import os
import uuid
from typing import Any, AsyncGenerator, Dict, Optional, Tuple
from urllib.parse import urlparse

from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

logger = logging.getLogger("sentinelauth.db")

PRIVILEGED_DB_ROLES = frozenset({
    "postgres",
    "supabase_admin",
    "service_role",
    "rdsadmin",
    "azure_superuser",
})


def _load_env_if_present() -> None:
    """Loads backend/.env into os.environ if variables are not already defined."""
    if os.getenv("APP_ENV") == "test" or os.getenv("PYTEST_CURRENT_TEST"):
        return
    from pathlib import Path
    candidates = [
        Path(__file__).resolve().parent.parent.parent / ".env",
        Path.cwd() / "backend" / ".env",
        Path.cwd() / ".env",
    ]
    for p in candidates:
        if p.is_file():
            try:
                for line in p.read_text(encoding="utf-8").splitlines():
                    line = line.strip()
                    if line and not line.startswith("#") and "=" in line:
                        k, v = line.split("=", 1)
                        k, v = k.strip(), v.strip().strip('"').strip("'")
                        if k and k not in os.environ:
                            os.environ[k] = v
            except Exception:
                pass
            break


_load_env_if_present()


def _is_dev_or_test_env() -> bool:
    env = os.getenv("APP_ENV", os.getenv("ENVIRONMENT", "development")).strip().lower()
    return env in ("development", "dev", "test", "testing", "local")


def get_persistence_mode() -> str:
    return os.getenv("PERSISTENCE_MODE", "memory").strip().lower()


def get_configured_database_url() -> Optional[str]:
    """
    Returns the active database connection string.
    Prefers RUNTIME_DATABASE_URL (dedicated restricted sentinel_api role) over DATABASE_URL.
    Never falls back to hardcoded defaults.
    """
    runtime_url = os.getenv("RUNTIME_DATABASE_URL")
    if runtime_url and runtime_url.strip():
        return runtime_url.strip()
    url = os.getenv("DATABASE_URL")
    if url and url.strip():
        return url.strip()
    return None


def is_database_configured() -> bool:
    return bool(get_configured_database_url())


def extract_database_role_from_url(url: str) -> Optional[str]:
    """
    Extracts the base PostgreSQL role name from a connection URL without exposing credentials.
    Handles Supabase pooler usernames of the form '<role>.<project_ref>'.
    """
    if not url or "sqlite" in url.lower():
        return None
    try:
        normalized = url.replace("postgresql+asyncpg://", "postgresql://").replace("postgres://", "postgresql://")
        parsed = urlparse(normalized)
        username = parsed.username
        if not username:
            return None
        # Supabase Supavisor encodes '<role>.<project_ref>'
        if "." in username:
            return username.split(".", 1)[0].strip().lower()
        return username.strip().lower()
    except Exception:
        return None


def is_privileged_database_role(role_name: Optional[str]) -> bool:
    """Returns True if role_name is a known privileged / BYPASSRLS database role."""
    if not role_name:
        return False
    return role_name.strip().lower() in PRIVILEGED_DB_ROLES


def validate_runtime_database_configuration() -> None:
    """
    Validates database configuration before serving production traffic.
    - Refuses to boot in production when PERSISTENCE_MODE=postgres without a database URL.
    - Refuses to use SQLite in production postgres mode.
    - Refuses to connect using privileged BYPASSRLS roles ('postgres', 'service_role', etc.)
      in production runtime mode.
    """
    if _is_dev_or_test_env():
        return

    if get_persistence_mode() != "postgres":
        return

    raw_url = get_configured_database_url()
    if not raw_url:
        raise RuntimeError(
            "CRITICAL SECURITY CONFIGURATION ERROR: RUNTIME_DATABASE_URL or DATABASE_URL must be configured "
            "when PERSISTENCE_MODE=postgres in production. Refusing to fall back to in-memory persistence."
        )

    if "sqlite" in raw_url.lower():
        raise RuntimeError(
            "CRITICAL SECURITY CONFIGURATION ERROR: SQLite is not permitted in production with PERSISTENCE_MODE=postgres."
        )

    role_name = extract_database_role_from_url(raw_url)
    if is_privileged_database_role(role_name):
        raise RuntimeError(
            f"CRITICAL SECURITY CONFIGURATION ERROR: Production runtime database URL uses privileged role '{role_name}'. "
            "Privileged BYPASSRLS roles are forbidden for runtime API traffic. "
            "Configure RUNTIME_DATABASE_URL or DATABASE_URL with the restricted 'sentinel_api' role."
        )


def normalize_database_url(url: str) -> str:
    """
    Normalizes standard PostgreSQL URLs (e.g. from Supabase dashboard)
    into an asyncpg-compatible SQLAlchemy URL.
    """
    trimmed = url.strip()
    if trimmed.startswith("postgres://"):
        trimmed = "postgresql+asyncpg://" + trimmed[len("postgres://"):]
    elif trimmed.startswith("postgresql://") and not trimmed.startswith("postgresql+asyncpg://"):
        trimmed = "postgresql+asyncpg://" + trimmed[len("postgresql://"):]

    if "sslmode=require" in trimmed:
        trimmed = trimmed.replace("sslmode=require", "ssl=require")

    return trimmed


# Register global SQLAlchemy transaction hook for mid-request commit re-application
@event.listens_for(Session, "after_begin")
def _reapply_tenant_context_after_begin(session: Session, transaction: Any, connection: Any) -> None:
    """
    Re-applies transaction-local tenant context whenever SQLAlchemy starts a new transaction
    on a managed PostgreSQL session (e.g. following mid-request commits).
    """
    if not session.info.get("_sentinel_pg_managed"):
        return
    ctx: Optional[Tuple[str, str]] = session.info.get("tenant_context")
    if ctx and ctx[0] and ctx[1]:
        connection.execute(
            text("SELECT public.set_tenant_context(CAST(:user_id AS uuid), CAST(:org_id AS uuid))"),
            {"user_id": str(ctx[0]), "org_id": str(ctx[1])},
        )


# Engine and Session Factory Singletons
_engine: Optional[AsyncEngine] = None
_session_factory: Optional[async_sessionmaker[AsyncSession]] = None


def get_engine() -> Optional[AsyncEngine]:
    global _engine, _session_factory
    if _engine is not None:
        return _engine

    raw_url = get_configured_database_url()
    if not raw_url:
        return None

    db_url = normalize_database_url(raw_url)
    pool_size = int(os.getenv("DATABASE_POOL_SIZE", "5"))
    max_overflow = int(os.getenv("DATABASE_MAX_OVERFLOW", "5"))
    pool_timeout = int(os.getenv("DATABASE_POOL_TIMEOUT", "30"))
    connect_timeout = int(os.getenv("DATABASE_CONNECT_TIMEOUT", "10"))

    engine_kwargs: Dict[str, Any] = {
        "echo": False,
    }

    if "sqlite" in db_url:
        engine_kwargs["connect_args"] = {"check_same_thread": False}
        if ":memory:" in db_url:
            engine_kwargs["poolclass"] = StaticPool
    else:
        connect_args: Dict[str, Any] = {
            "timeout": connect_timeout,
            "command_timeout": 30,
        }
        if ":6543" in db_url:
            connect_args["statement_cache_size"] = 0
            connect_args["prepared_statement_cache_size"] = 0

        engine_kwargs.update({
            "pool_size": pool_size,
            "max_overflow": max_overflow,
            "pool_timeout": pool_timeout,
            "pool_pre_ping": True,
            "connect_args": connect_args,
        })

    _engine = create_async_engine(db_url, **engine_kwargs)
    _session_factory = async_sessionmaker(
        bind=_engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autocommit=False,
        autoflush=False,
    )
    return _engine


def get_session_factory() -> Optional[async_sessionmaker[AsyncSession]]:
    global _session_factory
    if _session_factory is None:
        get_engine()
    return _session_factory


def reset_engine() -> None:
    """Resets engine singletons (useful for test isolation)."""
    global _engine, _session_factory
    _engine = None
    _session_factory = None


async def close_database() -> None:
    """Closes all connection pools gracefully on application shutdown."""
    global _engine, _session_factory
    if _engine is not None:
        await _engine.dispose()
        _engine = None
        _session_factory = None


def is_postgresql_session(session: Optional[AsyncSession]) -> bool:
    """Returns True if the given AsyncSession is backed by PostgreSQL."""
    if session is None:
        return False
    try:
        bind = session.get_bind()
        return bind is not None and bind.dialect.name == "postgresql"
    except Exception:
        return False


async def get_db() -> AsyncGenerator[Optional[AsyncSession], None]:
    """
    FastAPI dependency yielding an async database session.
    In production postgres mode, fails closed if the database engine is unavailable.
    Only yields None in development/test modes when no database is configured.
    """
    factory = get_session_factory()
    if factory is None:
        if not _is_dev_or_test_env() and get_persistence_mode() == "postgres":
            raise RuntimeError(
                "Database unavailable: PERSISTENCE_MODE=postgres requires a valid DATABASE_URL or RUNTIME_DATABASE_URL."
            )
        yield None
        return

    async with factory() as session:
        is_pg = is_postgresql_session(session)
        if is_pg:
            session.info["_sentinel_pg_managed"] = True
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
        finally:
            session.info.pop("tenant_context", None)
            session.info.pop("_sentinel_pg_managed", None)
            if is_pg:
                await clear_session_tenant_context(session)
                try:
                    await session.rollback()
                except Exception:
                    pass
            await session.close()


async def set_session_tenant_context(
    session: Optional[AsyncSession],
    user_id: str,
    org_id: Optional[str],
) -> None:
    """
    Establishes transaction-local tenant context for RLS evaluation under restricted database roles.
    Fails closed (raises AuthenticationError) if membership validation in PostgreSQL fails
    or if user_id / org_id are missing or invalid UUIDs on PostgreSQL.
    """
    if session is None or not is_postgresql_session(session):
        return

    from app.auth import AuthenticationError

    if not user_id or not org_id:
        await clear_session_tenant_context(session)
        raise AuthenticationError(
            "Both authenticated user ID and organization ID are required to establish tenant context.",
            error_code="missing_tenant_context",
            status_code=403,
        )

    try:
        parsed_user = str(uuid.UUID(str(user_id)))
        parsed_org = str(uuid.UUID(str(org_id)))
    except ValueError as exc:
        await clear_session_tenant_context(session)
        raise AuthenticationError(
            "Invalid UUID format for tenant context.",
            error_code="invalid_tenant_context",
            status_code=403,
        ) from exc

    try:
        # Execute first before caching in session.info so unauthorized calls fail closed
        await session.execute(
            text("SELECT public.set_tenant_context(CAST(:user_id AS uuid), CAST(:org_id AS uuid))"),
            {"user_id": parsed_user, "org_id": parsed_org},
        )
        session.info["tenant_context"] = (parsed_user, parsed_org)
    except Exception as exc:
        session.info.pop("tenant_context", None)
        await clear_session_tenant_context(session)
        raise AuthenticationError(
            "Forbidden: Tenant context validation failed against PostgreSQL membership records.",
            error_code="tenant_context_denied",
            status_code=403,
        ) from exc


async def clear_session_tenant_context(session: Optional[AsyncSession]) -> None:
    """Explicitly clears transaction-local tenant context for connection pooling hygiene."""
    if session is None:
        return
    session.info.pop("tenant_context", None)
    if not is_postgresql_session(session):
        return
    try:
        await session.execute(text("SELECT public.clear_tenant_context()"))
    except Exception:
        pass


async def verify_live_database_least_privilege() -> Dict[str, Any]:
    """
    Verifies the active PostgreSQL session role and confirms NOBYPASSRLS status.
    Raises RuntimeError in production if the connected role possesses BYPASSRLS or SUPERUSER.
    """
    factory = get_session_factory()
    if factory is None:
        raise RuntimeError("Database factory is not initialized.")

    async with factory() as session:
        if not is_postgresql_session(session):
            return {"role": "sqlite", "bypassRls": False, "superUser": False, "leastPrivilegeEnforced": True}

        result = await session.execute(
            text("SELECT current_user, r.rolbypassrls, r.rolsuper FROM pg_roles r WHERE r.rolname = current_user")
        )
        row = result.fetchone()
        if not row:
            raise RuntimeError("Unable to inspect current PostgreSQL role privileges.")

        role_name = str(row[0])
        bypass_rls = bool(row[1])
        is_super = bool(row[2])
        least_priv = (not bypass_rls) and (not is_super)

        if not _is_dev_or_test_env() and not least_priv:
            raise RuntimeError(
                f"CRITICAL SECURITY CONFIGURATION ERROR: Connected PostgreSQL role '{role_name}' has "
                f"rolbypassrls={bypass_rls}, rolsuper={is_super}. Production requires a NOBYPASSRLS role ('sentinel_api')."
            )

        return {
            "role": role_name,
            "bypassRls": bypass_rls,
            "superUser": is_super,
            "leastPrivilegeEnforced": least_priv,
        }


async def check_database_health() -> Dict[str, Any]:
    """
    Executes a lightweight query to verify database connectivity and least-privilege posture.
    Never exposes credentials or sensitive connection details.
    """
    if not is_database_configured():
        return {
            "status": "unconfigured",
            "persistenceMode": get_persistence_mode(),
            "detail": "DATABASE_URL environment variable is not defined",
        }

    factory = get_session_factory()
    if factory is None:
        return {
            "status": "disconnected",
            "persistenceMode": get_persistence_mode(),
            "detail": "Failed to initialize engine factory",
        }

    try:
        async with factory() as session:
            if is_postgresql_session(session):
                result = await session.execute(
                    text(
                        "SELECT version(), current_user, current_database(), "
                        "COALESCE((SELECT r.rolbypassrls FROM pg_roles r WHERE r.rolname = current_user), true), "
                        "COALESCE((SELECT r.rolsuper FROM pg_roles r WHERE r.rolname = current_user), false)"
                    )
                )
                row = result.fetchone()
                if row:
                    v_str = str(row[0])
                    ver_tokens = v_str.split()
                    ver = f"{ver_tokens[0]} {ver_tokens[1]}" if len(ver_tokens) >= 2 else v_str
                    bypass_rls = bool(row[3])
                    is_super = bool(row[4])
                    return {
                        "status": "connected",
                        "persistenceMode": "postgres",
                        "version": ver,
                        "databaseRole": row[1],
                        "currentDatabase": row[2],
                        "bypassRls": bypass_rls,
                        "leastPrivilegeEnforced": (not bypass_rls) and (not is_super),
                        "detail": "Nominal PostgreSQL connection"
                        if not bypass_rls
                        else "WARNING: Connected role holds BYPASSRLS privilege",
                    }
            else:
                await session.execute(text("SELECT 1"))
                return {
                    "status": "connected",
                    "persistenceMode": "sqlite",
                    "databaseRole": "sqlite",
                    "bypassRls": False,
                    "leastPrivilegeEnforced": True,
                    "detail": "Nominal SQLite test connection",
                }
            return {
                "status": "degraded",
                "persistenceMode": get_persistence_mode(),
                "detail": "Empty ping response",
            }
    except Exception as exc:
        return {
            "status": "error",
            "persistenceMode": get_persistence_mode(),
            "detail": f"Connection error: {type(exc).__name__}",
        }
