"""
Applies Phase 3.1 RLS, Least-Privilege, and Tenant Context Hardening migration
to the configured Supabase PostgreSQL database without exposing credentials.
"""

import asyncio
from pathlib import Path
import asyncpg


def get_db_url() -> str:
    env_file = Path("backend/.env")
    if not env_file.exists():
        raise RuntimeError("backend/.env not found")
    for line in env_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line.startswith("DATABASE_URL="):
            raw = line.split("DATABASE_URL=", 1)[1].strip().strip('"').strip("'")
            if raw.startswith("postgresql+asyncpg://"):
                return raw.replace("postgresql+asyncpg://", "postgresql://", 1)
            return raw
    raise RuntimeError("DATABASE_URL not found in backend/.env")


async def main() -> None:
    import sys
    db_url = get_db_url()
    target = sys.argv[1] if len(sys.argv) > 1 else "supabase/migrations/20261125041000_phase3_1_sentinel_api_schema_and_uid_fix.sql"
    migration_file = Path(target)
    sql = migration_file.read_text(encoding="utf-8")

    print("Connecting to PostgreSQL...")
    conn = await asyncpg.connect(db_url, ssl="require")
    try:
        print(f"Applying migration {migration_file.name}...")
        async with conn.transaction():
            await conn.execute(sql)
        print("Migration applied successfully.")
    finally:
        await conn.close()


if __name__ == "__main__":
    asyncio.run(main())
