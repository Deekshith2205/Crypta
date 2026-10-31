"""Database Foundation & Configuration Tests.
Phase 5 - Step 1: Database Foundation & Configuration
"""

import os
from pathlib import Path
import pytest
from sqlalchemy import text
from sqlalchemy.engine import make_url, Engine
from sqlalchemy.orm import Session, DeclarativeBase

from app.db import (
    Base,
    engine,
    SessionLocal,
    get_db,
    get_database_url,
    create_db_engine,
    DEFAULT_DATABASE_URL,
)


def test_base_import_and_metadata():
    """Test 1: Base can be imported and exposes clean DeclarativeBase metadata."""
    assert issubclass(Base, DeclarativeBase)
    assert hasattr(Base, "metadata")
    # In Step 2, the 8 Phase 5 domain tables are registered
    assert len(Base.metadata.tables) >= 8


def test_sqlite_engine_creation():
    """Test 2: SQLite engine can be created with correct dialect configuration."""
    test_engine = create_db_engine("sqlite:///:memory:")
    assert isinstance(test_engine, Engine)
    assert test_engine.dialect.name == "sqlite"


def test_in_memory_database_connection():
    """Test 3: In-memory SQLite database connects and executes queries successfully."""
    mem_engine = create_db_engine("sqlite:///:memory:")
    assert mem_engine.dialect.name == "sqlite"
    with mem_engine.connect() as conn:
        result = conn.execute(text("SELECT 1 AS alive"))
        row = result.fetchone()
        assert row is not None
        assert row[0] == 1


def test_session_lifecycle():
    """Test 4: Session lifecycle - open, query, commit, and close cleanly."""
    mem_engine = create_db_engine("sqlite:///:memory:")
    from sqlalchemy.orm import sessionmaker
    test_session_factory = sessionmaker(autocommit=False, autoflush=False, bind=mem_engine)

    session: Session = test_session_factory()
    try:
        val = session.execute(text("SELECT 42")).scalar()
        assert val == 42
        session.commit()
    finally:
        session.close()

    assert not session.is_active or session.get_transaction() is None


def test_fastapi_dependency_compatibility():
    """Test 5: get_db() dependency yields a functional session and closes it reliably."""
    gen = get_db()
    session = next(gen)
    assert isinstance(session, Session)

    try:
        val = session.execute(text("SELECT 100")).scalar()
        assert val == 100
    finally:
        # Simulate FastAPI context exit (generator resumption)
        try:
            next(gen)
        except StopIteration:
            pass  # Expected generator termination

    # Verify session closed
    assert not session.is_active or session.get_transaction() is None


def test_postgresql_url_parsing():
    """Test 6: PostgreSQL URLs are parsed into components without requiring an active PostgreSQL instance."""
    pg_url = "postgresql+psycopg://audit_user:SecurePassword123@localhost:5432/quantumshield_prod"
    parsed = make_url(pg_url)

    assert parsed.drivername == "postgresql+psycopg"
    assert parsed.username == "audit_user"
    assert parsed.password == "SecurePassword123"
    assert parsed.host == "localhost"
    assert parsed.port == 5432
    assert parsed.database == "quantumshield_prod"

    # Also test standard postgresql:// scheme
    std_pg = make_url("postgresql://app_admin:Secret@pg-server.internal:5432/qshield_audit")
    assert std_pg.drivername == "postgresql"
    assert std_pg.username == "app_admin"
    assert std_pg.host == "pg-server.internal"
    assert std_pg.database == "qshield_audit"


def test_database_url_environment_resolution(monkeypatch):
    """Test 7: get_database_url respects DATABASE_URL environment variable and default fallback."""
    # When unset
    monkeypatch.delenv("DATABASE_URL", raising=False)
    assert get_database_url() == DEFAULT_DATABASE_URL

    # When set to custom PostgreSQL URL
    custom_url = "postgresql://user:pass@dbserver:5432/custom_quantum"
    monkeypatch.setenv("DATABASE_URL", custom_url)
    assert get_database_url() == custom_url

    # When set to in-memory SQLite
    monkeypatch.setenv("DATABASE_URL", "sqlite:///:memory:")
    assert get_database_url() == "sqlite:///:memory:"


def test_alembic_configuration_and_env():
    """Test 8: Alembic env.py is configured to read target_metadata from Base.metadata."""
    env_path = Path("backend/alembic/env.py")
    if not env_path.exists():
        env_path = Path("alembic/env.py")
    assert env_path.exists(), "alembic/env.py must exist"

    content = env_path.read_text(encoding="utf-8")
    assert "target_metadata = Base.metadata" in content
    assert "from app.db.base import Base" in content
    assert "get_database_url" in content


def test_alembic_command_execution(monkeypatch):
    """Test 9: Alembic CLI runner can inspect database revisions without error."""
    from alembic.config import Config
    from alembic import command

    # Set in-memory database so no local file is created
    monkeypatch.setenv("DATABASE_URL", "sqlite:///:memory:")

    ini_path = "backend/alembic.ini" if os.path.exists("backend/alembic.ini") else "alembic.ini"
    alembic_cfg = Config(ini_path)
    # command.current verifies current revision on the configured database
    command.current(alembic_cfg)
