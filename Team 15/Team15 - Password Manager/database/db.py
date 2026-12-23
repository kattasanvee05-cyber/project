from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

import psycopg
from flask import current_app, g
from psycopg.pq import TransactionStatus
from psycopg.rows import dict_row


def get_connection() -> psycopg.Connection:
    """Open a PostgreSQL connection using the configured DATABASE_URL."""
    database_url = current_app.config.get("DATABASE_URL")
    if not database_url:
        raise RuntimeError("DATABASE_URL is not configured.")
    return psycopg.connect(database_url, row_factory=dict_row)


def get_db() -> psycopg.Connection:
    """Reuse one PostgreSQL connection for the current request."""
    if "db" not in g:
        g.db = get_connection()
    return g.db


def close_db(exception: BaseException | None = None) -> None:
    """Close the request-scoped PostgreSQL connection."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db() -> None:
    """Verify PostgreSQL connectivity and apply the additive backup queue migration."""
    migration_path = Path(__file__).resolve().parent / "migrations" / "001_backup_jobs.sql"
    with get_connection() as conn:
        with conn.cursor() as cursor:
            cursor.execute("SELECT 1")
            cursor.fetchone()
        conn.execute(migration_path.read_text(encoding="utf-8"))
        conn.commit()


@contextmanager
def transaction() -> Iterator[psycopg.Connection]:
    """Run database writes atomically on the current request connection."""
    conn = get_db()
    if conn.info.transaction_status != TransactionStatus.IDLE:
        conn.commit()
    with conn.transaction():
        yield conn
