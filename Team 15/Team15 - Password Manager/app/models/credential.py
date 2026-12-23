from __future__ import annotations

from datetime import datetime, timezone

import psycopg

from database.db import get_db


def _write(conn: psycopg.Connection, db: psycopg.Connection | None) -> None:
    if db is None:
        conn.commit()


def list_credentials_for_user(
    user_id: int, db: psycopg.Connection | None = None
) -> list[dict]:
    conn = db or get_db()
    return conn.execute(
        """
        SELECT credential_id, user_id, key_id, encrypted_record, nonce, created_at, updated_at
        FROM credentials
        WHERE user_id = %s
        ORDER BY credential_id DESC
        """,
        (user_id,),
    ).fetchall()


def get_credential_for_user(
    credential_id: int, user_id: int, db: psycopg.Connection | None = None
) -> dict | None:
    conn = db or get_db()
    return conn.execute(
        """
        SELECT credential_id, user_id, key_id, encrypted_record, nonce, created_at, updated_at
        FROM credentials
        WHERE credential_id = %s AND user_id = %s
        """,
        (credential_id, user_id),
    ).fetchone()


def create_credential(
    user_id: int,
    key_id: int,
    encrypted_record: bytes,
    nonce: bytes,
    db: psycopg.Connection | None = None,
) -> int:
    conn = db or get_db()
    now = datetime.now(timezone.utc)
    row = conn.execute(
        """
        INSERT INTO credentials (user_id, key_id, encrypted_record, nonce, created_at, updated_at)
        VALUES (%s, %s, %s, %s, %s, %s)
        RETURNING credential_id
        """,
        (user_id, key_id, encrypted_record, nonce, now, now),
    ).fetchone()
    _write(conn, db)
    return int(row["credential_id"])


def update_credential(
    credential_id: int,
    user_id: int,
    encrypted_record: bytes,
    nonce: bytes,
    db: psycopg.Connection | None = None,
) -> bool:
    conn = db or get_db()
    cursor = conn.execute(
        """
        UPDATE credentials
        SET encrypted_record = %s, nonce = %s, updated_at = %s
        WHERE credential_id = %s AND user_id = %s
        """,
        (encrypted_record, nonce, datetime.now(timezone.utc), credential_id, user_id),
    )
    _write(conn, db)
    return cursor.rowcount > 0


def delete_credential(
    credential_id: int, user_id: int, db: psycopg.Connection | None = None
) -> bool:
    conn = db or get_db()
    cursor = conn.execute(
        "DELETE FROM credentials WHERE credential_id = %s AND user_id = %s",
        (credential_id, user_id),
    )
    _write(conn, db)
    return cursor.rowcount > 0


def replace_all_credentials_in_tx(
    conn: psycopg.Connection,
    user_id: int,
    key_id: int,
    records: list[tuple[bytes, bytes]],
) -> None:
    now = datetime.now(timezone.utc)
    conn.execute("DELETE FROM credentials WHERE user_id = %s", (user_id,))
    if records:
        with conn.cursor() as cursor:
            cursor.executemany(
                """
                INSERT INTO credentials (user_id, key_id, encrypted_record, nonce, created_at, updated_at)
                VALUES (%s, %s, %s, %s, %s, %s)
                """,
                [
                    (user_id, key_id, encrypted_record, nonce, now, now)
                    for encrypted_record, nonce in records
                ],
            )
