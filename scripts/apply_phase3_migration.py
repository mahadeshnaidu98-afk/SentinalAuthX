import asyncio
import os
from pathlib import Path
import asyncpg

def get_db_url():
    env_file = Path("backend/.env")
    if not env_file.exists():
        raise RuntimeError("backend/.env not found")
    for line in env_file.read_text().splitlines():
        line = line.strip()
        if line.startswith("DATABASE_URL="):
            raw = line.split("DATABASE_URL=", 1)[1].strip().strip('"').strip("'")
            if raw.startswith("postgresql+asyncpg://"):
                return raw.replace("postgresql+asyncpg://", "postgresql://", 1)
            return raw
    raise RuntimeError("DATABASE_URL not found in backend/.env")

async def main():
    db_url = get_db_url()
    migration_file = Path("supabase/migrations/20261125030000_phase3_production_hardening.sql")
    sql = migration_file.read_text()
    
    print("Connecting to database...")
    conn = await asyncpg.connect(db_url, ssl="require")
    try:
        print("Executing migration...")
        await conn.execute(sql)
        print("Migration applied successfully!")
    finally:
        await conn.close()

if __name__ == "__main__":
    asyncio.run(main())
