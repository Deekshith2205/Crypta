"""Database Engine & Session Management for QuantumShield.
Phase 5 - Persistent Banking Assessment Platform
"""

import os
from typing import Generator, Optional, Any, Dict
from sqlalchemy import create_engine, Engine
from sqlalchemy.orm import sessionmaker, Session
from sqlalchemy.pool import StaticPool

DEFAULT_DATABASE_URL: str = "sqlite:///./quantumshield.db"


def get_database_url() -> str:
    """
    Resolves the database connection URL:
    1. Reads environment variable DATABASE_URL if configured.
    2. Falls back to default local SQLite database (sqlite:///./quantumshield.db).
    """
    return os.environ.get("DATABASE_URL", DEFAULT_DATABASE_URL).strip()


def create_db_engine(
    database_url: Optional[str] = None,
    echo: bool = False,
    **kwargs: Any,
) -> Engine:
    """
    Constructs an SQLAlchemy 2.x Engine configured appropriately for the target dialect.
    
    Supports:
    - PostgreSQL (Production target, e.g. postgresql:// or postgresql+psycopg://)
    - SQLite file database (Local development)
    - SQLite in-memory (Isolated testing with StaticPool)
    """
    url = database_url or get_database_url()
    engine_kwargs: Dict[str, Any] = {"echo": echo}

    if url.startswith("sqlite"):
        # SQLite specific options
        connect_args = kwargs.pop("connect_args", {})
        connect_args["check_same_thread"] = False
        connect_args.setdefault("timeout", 30.0)
        engine_kwargs["connect_args"] = connect_args

        # Use StaticPool for in-memory SQLite to maintain state across connections in tests
        if ":memory:" in url:
            engine_kwargs["poolclass"] = StaticPool
    else:
        # PostgreSQL / Production pooling configuration
        engine_kwargs["pool_pre_ping"] = kwargs.pop("pool_pre_ping", True)

    engine_kwargs.update(kwargs)
    return create_engine(url, **engine_kwargs)


# Application-level engine instance (lazily connects on first execute/connection)
engine: Engine = create_db_engine()

# Configured session factory for application transactions
SessionLocal: sessionmaker[Session] = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine,
)


def get_db() -> Generator[Session, None, None]:
    """
    FastAPI dependency that yields a managed SQLAlchemy session.
    Guarantees session cleanup upon request termination.
    """
    db: Session = SessionLocal()
    try:
        yield db
    finally:
        db.close()

