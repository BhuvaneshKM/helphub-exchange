"""Database layer for HelpHub – Neighbourhood Help Exchange.

Supports PostgreSQL (via psycopg2) as the primary production database,
with an optional SQLite fallback mode (when HELPHUB_DB_MODE=sqlite or
DATABASE_URL starts with sqlite:///) for instant local demos and tests.
"""

from __future__ import annotations

import os
import re
import sqlite3
from pathlib import Path
from typing import Any

import psycopg2
from psycopg2.extras import RealDictCursor

BASE_DIR = Path(__file__).resolve().parent
SCHEMA_PATH = BASE_DIR / "schema.sql"


def _postgres_url() -> str:
    return (
        os.environ.get("DATABASE_URL", "").strip()
        or os.environ.get("POSTGRES_URL", "").strip()
    )


def _use_sqlite() -> bool:
    db_mode = os.environ.get("HELPHUB_DB_MODE", "").strip().lower()
    database_url = _postgres_url()
    if db_mode == "sqlite" or database_url.startswith("sqlite:///"):
        return True
    # Graceful ephemeral demo fallback on Vercel when no Postgres env var is attached yet
    if os.environ.get("VERCEL") and not database_url and not os.environ.get("PGHOST"):
        return True
    return False


def _sqlite_path() -> str:
    database_url = _postgres_url()
    if database_url.startswith("sqlite:///"):
        return database_url.removeprefix("sqlite:///")
    if os.environ.get("HELPHUB_SQLITE_PATH"):
        return os.environ["HELPHUB_SQLITE_PATH"]
    if os.environ.get("VERCEL"):
        return "/tmp/helphub_demo.db"
    return str(BASE_DIR / "helphub_demo.db")


class DBConnectionWrapper:
    """Thin wrapper providing unified execute/commit/close across Postgres and SQLite."""

    def __init__(self, conn: Any, is_sqlite: bool = False) -> None:
        self._conn = conn
        self.is_sqlite = is_sqlite

    def _adapt_query(self, query: str) -> str:
        if not self.is_sqlite:
            return query
        # Convert PostgreSQL %s placeholders to SQLite ? placeholders
        adapted = query.replace("%s", "?")
        # Convert PostgreSQL ILIKE to LIKE (SQLite LIKE is case-insensitive for ASCII)
        adapted = re.sub(r"\bILIKE\b", "LIKE", adapted, flags=re.IGNORECASE)
        return adapted

    def fetchone(self, query: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        q = self._adapt_query(query)
        if self.is_sqlite:
            cur = self._conn.execute(q, params)
            row = cur.fetchone()
            return dict(row) if row is not None else None
        with self._conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(q, params)
            row = cur.fetchone()
            return dict(row) if row is not None else None

    def fetchall(self, query: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        q = self._adapt_query(query)
        if self.is_sqlite:
            cur = self._conn.execute(q, params)
            return [dict(r) for r in cur.fetchall()]
        with self._conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(q, params)
            return [dict(r) for r in cur.fetchall()]

    def execute(self, query: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        q = self._adapt_query(query)
        if self.is_sqlite:
            # Handle RETURNING id cleanly in SQLite
            returning_match = re.search(r"\bRETURNING\s+(\w+)\s*;?\s*$", q, flags=re.IGNORECASE)
            if returning_match:
                q_no_ret = q[: returning_match.start()].strip()
                cur = self._conn.execute(q_no_ret, params)
                return {returning_match.group(1): cur.lastrowid}
            self._conn.execute(q, params)
            return None

        with self._conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(q, params)
            if cur.description is not None:
                row = cur.fetchone()
                return dict(row) if row is not None else None
            return None

    def commit(self) -> None:
        self._conn.commit()

    def rollback(self) -> None:
        self._conn.rollback()

    def close(self) -> None:
        self._conn.close()


def get_db_connection() -> DBConnectionWrapper:
    """Create a database connection to PostgreSQL (or SQLite in demo/test mode)."""
    if _use_sqlite():
        db_path = _sqlite_path()
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return DBConnectionWrapper(conn, is_sqlite=True)

    database_url = _postgres_url()
    if database_url:
        conn = psycopg2.connect(database_url)
    else:
        conn = psycopg2.connect(
            host=os.environ.get("PGHOST", "localhost"),
            port=os.environ.get("PGPORT", "5432"),
            dbname=os.environ.get("PGDATABASE", "helphub"),
            user=os.environ.get("PGUSER", "postgres"),
            password=os.environ.get("PGPASSWORD", ""),
        )
    return DBConnectionWrapper(conn, is_sqlite=False)


def init_db() -> None:
    """Initialize tables defined in schema.sql."""
    schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
    db = get_db_connection()
    try:
        if db.is_sqlite:
            # Translate PostgreSQL SERIAL PRIMARY KEY to SQLite INTEGER PRIMARY KEY AUTOINCREMENT
            sqlite_schema = re.sub(
                r"\bSERIAL\s+PRIMARY\s+KEY\b",
                "INTEGER PRIMARY KEY AUTOINCREMENT",
                schema_sql,
                flags=re.IGNORECASE,
            )
            db._conn.executescript(sqlite_schema)
            cols = {row["name"] for row in db._conn.execute("PRAGMA table_info(Users)").fetchall()}
            if "aadhaar_number" not in cols:
                db._conn.execute("ALTER TABLE Users ADD COLUMN aadhaar_number VARCHAR(12)")
            if "aadhaar_verified" not in cols:
                db._conn.execute("ALTER TABLE Users ADD COLUMN aadhaar_verified BOOLEAN NOT NULL DEFAULT 0")
            db._conn.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_aadhaar_number ON Users(aadhaar_number)"
            )
        else:
            with db._conn.cursor() as cur:
                cur.execute(schema_sql)
                cur.execute("ALTER TABLE Users ADD COLUMN IF NOT EXISTS aadhaar_number VARCHAR(12)")
                cur.execute(
                    "ALTER TABLE Users ADD COLUMN IF NOT EXISTS aadhaar_verified BOOLEAN NOT NULL DEFAULT FALSE"
                )
                cur.execute(
                    "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_aadhaar_number ON Users(aadhaar_number)"
                )
        db.commit()
    finally:
        db.close()
