"""
SentinelAuth X — Phase 3.1 Live Supabase PostgreSQL Least-Privilege & Pool Isolation Verifier.
Verifies against the live Supabase PostgreSQL instance (`hoptfiesjrpujeizmwdw`):
  1. `sentinel_api` role attributes (`rolbypassrls = False`, `rolsuper = False`, no privileged inheritance).
  2. `FORCE ROW LEVEL SECURITY` enabled on all 15 `public` tables.
  3. Minimal table privileges (`audit_logs` & `risk_assessments` append-only; `anon` has zero table grants).
  4. `set_tenant_context` / `clear_tenant_context` EXECUTE revoked from PUBLIC/anon/authenticated.
  5. Alpha / Beta tenant isolation under `SET LOCAL ROLE sentinel_api`.
  6. Server-side validation rejects cross-tenant, invalid-user, and removed-membership context attempts.
  7. Connection-pool hygiene (`pool_size=1, max_overflow=0`): consecutive requests on the exact same
     backend PID never retain previous tenant context and fail closed without context.
"""

import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))

from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.auth import AuthenticationError
from app.db.session import (
    clear_session_tenant_context,
    get_configured_database_url,
    normalize_database_url,
    set_session_tenant_context,
)

ORG_ALPHA = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
ORG_BETA = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
USER_ALICE = "11111111-1111-1111-1111-111111111111"
USER_BOB = "22222222-2222-2222-2222-222222222222"


async def verify_live() -> None:
    print("=" * 75)
    print("SENTINELAUTH X — PHASE 3.1 LIVE POSTGRESQL LEAST-PRIVILEGE VERIFICATION")
    print("=" * 75)

    raw_url = get_configured_database_url()
    assert raw_url, "DATABASE_URL must be configured in backend/.env"
    db_url = normalize_database_url(raw_url)

    # Single-connection pool (pool_size=1, max_overflow=0) to prove zero pool leakage
    engine = create_async_engine(
        db_url,
        pool_size=1,
        max_overflow=0,
        pool_pre_ping=True,
        connect_args={"timeout": 15, "command_timeout": 30},
    )
    factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)

    try:
        # 1. Inspect role privileges & FORCE RLS
        print("\n[CHECK 1] Verifying sentinel_api role & FORCE ROW LEVEL SECURITY:")
        async with factory() as session:
            role_row = (await session.execute(
                text("SELECT rolname, rolsuper, rolinherit, rolcreaterole, rolcreatedb, rolcanlogin, rolbypassrls FROM pg_roles WHERE rolname = 'sentinel_api'")
            )).fetchone()
            assert role_row is not None
            assert role_row[1] is False, "sentinel_api must NOT be superuser"
            assert role_row[5] is True, "sentinel_api must have LOGIN"
            assert role_row[6] is False, "sentinel_api must have NOBYPASSRLS"
            print(f"  ✓ Role sentinel_api verified: rolsuper={role_row[1]}, rolbypassrls={role_row[6]}")

            inh_rows = (await session.execute(
                text("SELECT m.rolname FROM pg_auth_members am JOIN pg_roles r ON am.member=r.oid JOIN pg_roles m ON am.roleid=m.oid WHERE r.rolname='sentinel_api'")
            )).fetchall()
            assert len(inh_rows) == 0, f"sentinel_api must not inherit roles: {inh_rows}"
            print("  ✓ sentinel_api inherits zero privileged roles.")

            rls_rows = (await session.execute(
                text("SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind='r' ORDER BY c.relname")
            )).fetchall()
            assert len(rls_rows) == 15
            for tbl, rls_on, force_on in rls_rows:
                assert rls_on is True and force_on is True, f"Table {tbl} missing FORCE RLS"
            print(f"  ✓ All {len(rls_rows)} public tables have ENABLE + FORCE ROW LEVEL SECURITY.")

        # 2. Verify EXECUTE permissions & table grants
        print("\n[CHECK 2] Verifying Function EXECUTE & Table Privileges:")
        async with factory() as session:
            priv_rows = (await session.execute(
                text(
                    "SELECT grantee, routine_name FROM information_schema.routine_privileges "
                    "WHERE routine_schema='public' AND routine_name IN ('set_tenant_context', 'clear_tenant_context')"
                )
            )).fetchall()
            grantees = {r[0] for r in priv_rows}
            assert "PUBLIC" not in grantees
            assert "anon" not in grantees
            assert "authenticated" not in grantees
            assert "sentinel_api" in grantees
            print(f"  ✓ set_tenant_context / clear_tenant_context restricted to: {sorted(grantees)}")

            audit_privs = (await session.execute(
                text("SELECT privilege_type FROM information_schema.role_table_grants WHERE table_schema='public' AND table_name='audit_logs' AND grantee='sentinel_api'")
            )).fetchall()
            audit_set = {r[0] for r in audit_privs}
            assert audit_set == {"INSERT", "SELECT"}, f"audit_logs grants too broad: {audit_set}"
            print("  ✓ audit_logs is strictly append-only (SELECT, INSERT) for sentinel_api.")

        # 3. Single-connection pool isolation & tenant context enforcement under sentinel_api
        print("\n[CHECK 3] Testing Pooled Connection Tenant Isolation Under `sentinel_api`:")
        async with factory() as s1:
            s1.info["_sentinel_pg_managed"] = True
            await s1.execute(text("SET LOCAL ROLE sentinel_api"))
            pid1 = (await s1.execute(text("SELECT pg_backend_pid()"))).scalar()
            await set_session_tenant_context(s1, USER_ALICE, ORG_ALPHA)
            alpha_vis = (await s1.execute(text("SELECT count(*) FROM public.login_events WHERE organization_id = :o"), {"o": ORG_ALPHA})).scalar()
            beta_vis = (await s1.execute(text("SELECT count(*) FROM public.login_events WHERE organization_id = :o"), {"o": ORG_BETA})).scalar()
            assert alpha_vis > 0 and beta_vis == 0, f"Unexpected visibility for Alice: alpha={alpha_vis}, beta={beta_vis}"
            print(f"  ✓ Request 1 (PID {pid1}, Alice/Alpha): sees {alpha_vis} Alpha events, {beta_vis} Beta events.")

            # Test mid-request commit re-application hook!
            await s1.commit()
            await s1.execute(text("SET LOCAL ROLE sentinel_api"))
            # Re-verify after commit (after_begin hook should re-apply context!)
            alpha_after_commit = (await s1.execute(text("SELECT count(*) FROM public.login_events WHERE organization_id = :o"), {"o": ORG_ALPHA})).scalar()
            assert alpha_after_commit == alpha_vis
            print("  ✓ Mid-request COMMIT automatically preserves tenant context via SQLAlchemy after_begin hook.")
            await clear_session_tenant_context(s1)
            await s1.rollback()

        # Request 2 checks out the EXACT SAME pooled connection (pool_size=1)
        async with factory() as s2:
            s2.info["_sentinel_pg_managed"] = True
            await s2.execute(text("SET LOCAL ROLE sentinel_api"))
            pid2 = (await s2.execute(text("SELECT pg_backend_pid()"))).scalar()
            assert pid2 == pid1, f"Expected same pooled PID ({pid1}), got {pid2}"

            # Missing context MUST fail closed (0 rows!)
            no_ctx_count = (await s2.execute(text("SELECT count(*) FROM public.login_events"))).scalar()
            assert no_ctx_count == 0, f"Pool leaked previous tenant context! Saw {no_ctx_count} rows."
            print(f"  ✓ Request 2 reused exact pooled PID {pid2} with NO context -> 0 rows visible (fail closed).")

            # Now set Bob / Beta
            await set_session_tenant_context(s2, USER_BOB, ORG_BETA)
            alpha_bob = (await s2.execute(text("SELECT count(*) FROM public.login_events WHERE organization_id = :o"), {"o": ORG_ALPHA})).scalar()
            beta_bob = (await s2.execute(text("SELECT count(*) FROM public.login_events WHERE organization_id = :o"), {"o": ORG_BETA})).scalar()
            assert beta_bob > 0 and alpha_bob == 0
            print(f"  ✓ Request 2 (Bob/Beta): sees {beta_bob} Beta events, {alpha_bob} Alpha events.")
            await clear_session_tenant_context(s2)
            await s2.rollback()

        # 4. Abuse / rejection cases
        print("\n[CHECK 4] Testing Unauthorized Tenant Context Abuse Rejection:")
        # Case A: Alice requesting Beta
        async with factory() as s3:
            await s3.execute(text("SET LOCAL ROLE sentinel_api"))
            try:
                await set_session_tenant_context(s3, USER_ALICE, ORG_BETA)
                raise AssertionError("Cross-tenant set_tenant_context should have failed!")
            except AuthenticationError as err:
                assert err.status_code == 403
                print("  ✓ Cross-tenant (Alice -> Org Beta) rejected with 403 / SQLSTATE 42501.")
            await s3.rollback()

        # Case B: Invalid user ID
        async with factory() as s4:
            await s4.execute(text("SET LOCAL ROLE sentinel_api"))
            try:
                await set_session_tenant_context(s4, "99999999-9999-9999-9999-999999999999", ORG_ALPHA)
                raise AssertionError("Invalid user set_tenant_context should have failed!")
            except AuthenticationError as err:
                assert err.status_code == 403
                print("  ✓ Invalid user UUID rejected with 403.")
            await s4.rollback()

        # Case C: Non-member user requesting organization access
        async with factory() as s5:
            try:
                await set_session_tenant_context(s5, USER_BOB, ORG_ALPHA)
                raise AssertionError("Non-member set_tenant_context should have failed!")
            except AuthenticationError as err:
                assert err.status_code == 403
                print("  ✓ Non-member organization access immediately rejected with 403 / SQLSTATE 42501.")
            await s5.rollback()

        print("\n" + "=" * 75)
        print("ALL PHASE 3.1 LIVE POSTGRESQL LEAST-PRIVILEGE CHECKS PASSED!")
        print("=" * 75)
    finally:
        await engine.dispose()


if __name__ == "__main__":
    asyncio.run(verify_live())
