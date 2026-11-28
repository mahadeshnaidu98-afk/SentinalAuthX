import os
import pytest
from app.auth import DEFAULT_DEV_JWT_SECRET

# Ensure unit and integration tests run in test environment mode
os.environ["APP_ENV"] = "test"
os.environ["SUPABASE_JWT_SECRET"] = DEFAULT_DEV_JWT_SECRET
os.environ["PERSISTENCE_MODE"] = "memory"
os.environ.pop("DATABASE_URL", None)
