"""Async SQLAlchemy 2.0 database lifecycle and SQLite WAL configuration."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from sqlalchemy import event, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from sentinel_ai.persistence.models import Base


def _ensure_sqlite_parent_dir(database_url: str) -> None:
    """Create parent directory for local file-based SQLite URLs (Windows-safe)."""
    url = make_url(database_url)
    if not url.drivername.startswith("sqlite"):
        return
    db_path = url.database
    if not db_path or db_path == ":memory:" or db_path.startswith("file:"):
        return
    Path(db_path).expanduser().parent.mkdir(parents=True, exist_ok=True)


def _configure_sqlite_pragmas(dbapi_connection: Any, _connection_record: Any) -> None:
    """Apply WAL mode, busy timeout, FK checks, and explicit transaction control on SQLite."""
    # Disable sqlite3 implicit transactions so SQLAlchemy emits BEGIN / BEGIN IMMEDIATE explicitly
    dbapi_connection.isolation_level = None
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA synchronous=NORMAL")
        cursor.execute("PRAGMA busy_timeout=5000")
        cursor.execute("PRAGMA foreign_keys=ON")
    finally:
        cursor.close()


def _emit_sqlite_begin(conn: Any) -> None:
    """Emit BEGIN IMMEDIATE when requested via execution_options, otherwise BEGIN."""
    if conn.get_execution_options().get("sqlite_immediate", False):
        conn.exec_driver_sql("BEGIN IMMEDIATE")
    else:
        conn.exec_driver_sql("BEGIN")


class DatabaseManager:
    """Owns the async SQLAlchemy engine and session factory for the Domain DB."""

    def __init__(self, database_url: str) -> None:
        self._database_url = database_url
        _ensure_sqlite_parent_dir(database_url)

        is_sqlite = make_url(database_url).drivername.startswith("sqlite")
        connect_args: dict[str, Any] = {"timeout": 5.0} if is_sqlite else {}

        self._engine: AsyncEngine = create_async_engine(
            database_url,
            connect_args=connect_args,
            future=True,
        )
        if is_sqlite:
            event.listen(self._engine.sync_engine, "connect", _configure_sqlite_pragmas)
            event.listen(self._engine.sync_engine, "begin", _emit_sqlite_begin)
        self._is_sqlite = is_sqlite

        self._session_factory: async_sessionmaker[AsyncSession] = async_sessionmaker(
            bind=self._engine,
            class_=AsyncSession,
            expire_on_commit=False,
        )

    @property
    def engine(self) -> AsyncEngine:
        """Return the underlying async engine."""
        return self._engine

    @property
    def session_factory(self) -> async_sessionmaker[AsyncSession]:
        """Return the async session factory."""
        return self._session_factory

    @property
    def is_sqlite(self) -> bool:
        """Return True when backed by SQLite."""
        return self._is_sqlite

    async def init_db(self) -> None:
        """Create Phase 1 tables idempotently on application startup."""
        async with self._engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    async def check_health(self) -> bool:
        """Verify database reachability with a lightweight query."""
        try:
            async with self._engine.connect() as conn:
                await conn.execute(text("SELECT 1"))
            return True
        except Exception:
            return False

    @asynccontextmanager
    async def session(self) -> AsyncIterator[AsyncSession]:
        """Yield a managed AsyncSession."""
        async with self._session_factory() as db_session:
            yield db_session

    @asynccontextmanager
    async def immediate_transaction(self) -> AsyncIterator[AsyncSession]:
        """Yield an AsyncSession inside a serialized BEGIN IMMEDIATE write transaction.

        Commits automatically on clean exit and rolls back on exception.
        """
        async with self._session_factory() as db_session:
            if self._is_sqlite:
                await db_session.connection(execution_options={"sqlite_immediate": True})
            try:
                yield db_session
                await db_session.commit()
            except Exception:
                await db_session.rollback()
                raise

    async def dispose(self) -> None:
        """Close all pooled connections cleanly on shutdown."""
        await self._engine.dispose()


def create_database_manager(database_url: str) -> DatabaseManager:
    """Factory creating a configured DatabaseManager."""
    return DatabaseManager(database_url=database_url)
