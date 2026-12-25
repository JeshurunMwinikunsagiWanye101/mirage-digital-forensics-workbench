"""SQLite persistence layer with parameterized queries and append-only audit logging."""

from __future__ import annotations

import logging
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .config import Settings, get_settings

logger = logging.getLogger("forensics.db")

SCHEMA_PATH = Path(__file__).resolve().with_name("schema.sql")


def utc_now() -> str:
    """Return current UTC time as ISO-8601 string ending in Z."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class Database:
    """Thin, thread-safe-per-connection wrapper around stdlib sqlite3."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()

    @property
    def path(self) -> Path:
        return self.settings.db_path

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_schema(self) -> None:
        schema = SCHEMA_PATH.read_text(encoding="utf-8")
        with self.connection() as conn:
            conn.executescript(schema)
        logger.info("Database schema initialised at %s", self.path)

    def execute(self, query: str, params: tuple[Any, ...] | list[Any] = ()) -> sqlite3.Cursor:
        with self.connection() as conn:
            return conn.execute(query, params)

    def fetchone(self, query: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        with self.connection() as conn:
            row = conn.execute(query, params).fetchone()
            return dict(row) if row else None

    def fetchall(self, query: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        with self.connection() as conn:
            return [dict(row) for row in conn.execute(query, params).fetchall()]

    def audit(
        self,
        conn: sqlite3.Connection,
        *,
        actor: str,
        actor_role: str,
        action: str,
        target_type: str,
        target_id: str = "",
        detail: str = "",
    ) -> None:
        """Append an audit record within an existing transaction."""
        conn.execute(
            """INSERT INTO audit_log
               (timestamp, actor, actor_role, action, target_type, target_id, detail)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (utc_now(), actor, actor_role, action, target_type, str(target_id), detail[:2000]),
        )
